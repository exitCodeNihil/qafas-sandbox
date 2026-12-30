//! Dockerfile templates: one rootless BuildKit Job per build, in its own namespace.

use std::time::{Duration, Instant};

use base64::Engine;
use proto::{SnapshotInfo, SnapshotSource};
use serde_json::{json, Value};
use sha2::Digest;

use super::{phase, refusal, Kubernetes, Phase, CALL_TIMEOUT};
use crate::backend::{BoxFut, Sandbox};
use crate::config::K8s;

const DEADLINE: Duration = Duration::from_secs(1800);
/// The Job TTL removes a finished Job whose worker is gone.
const KEEP_SECS: u64 = 600;
const POLL: Duration = Duration::from_secs(1);
const LOG_LINES: usize = 30;
const LOG_CHARS: usize = 2000;
/// Linux limits one environment variable to 128 KiB, and base64 adds a third.
const MAX_DOCKERFILE: usize = 90 * 1024;

/// Use base64, because Kubernetes expands `$(NAME)` and `$$` in a variable.
const SCRIPT: &str = r#"echo "$DOCKERFILE" | base64 -d >/build/Dockerfile || exit 1
[ -z "$BUILDKITD_TOML" ] || echo "$BUILDKITD_TOML" >/tmp/buildkitd.toml
exec buildctl-daemonless.sh "$@""#;

/// Make each build's tag unique, because nodes never pull a tag twice.
fn tag(host: &str, row: &SnapshotInfo) -> String {
    let dockerfile = row.source.dockerfile.as_deref().unwrap_or_default();
    let of = [host, &row.name, &row.created_at, dockerfile].join("\0");
    crate::backend::hex(&sha2::Sha256::digest(of.as_bytes()))[..16].to_string()
}

fn tail(log: &str) -> String {
    let lines: Vec<&str> = log.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    let text = lines[lines.len().saturating_sub(LOG_LINES)..].join("\n");
    text.chars().skip(text.chars().count().saturating_sub(LOG_CHARS)).collect()
}

/// Returns the full repository name, because Docker Hub also accepts short names.
fn split(image: &str) -> (String, Option<&str>) {
    let image = image.split_once("://").map_or(image, |(_, rest)| rest);
    let (name, digest) = image.split_once('@').map_or((image, None), |(n, d)| (n, Some(d)));
    let digest = digest.filter(|d| {
        d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let name = untagged(name);
    let full = match name.split_once('/') {
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => name.to_string(),
        Some(_) => format!("docker.io/{name}"),
        None => format!("docker.io/library/{name}"),
    };
    (full, digest)
}

fn untagged(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => repo,
        _ => name,
    }
}

/// `None` without a digest from the same repository, where the digest is sure to exist.
fn pinned(named: &str, id: &str) -> Option<String> {
    let ((repo, _), (from, digest)) = (split(named), split(id));
    let name = untagged(named.split('@').next().unwrap_or(named));
    digest.filter(|_| repo == from).map(|d| format!("{name}@{d}"))
}

/// Writable mounts that the pod did not request.
fn unasked_mounts(table: &str, work: &[String]) -> Vec<String> {
    const FILES: [&str; 5] =
        ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/termination-log", "/run/.containerenv"];
    const DISKS: [&str; 7] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "overlay"];
    let mut out = Vec::new();
    for line in table.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let [_, at, fs, options, ..] = f[..] else { continue };
        let at = at.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
        let asked = ["/", "/tmp", "/dev/shm"].contains(&at.as_str()) || work.contains(&at) || FILES.contains(&&*at);
        // A volume under these paths is on a disk.
        let system = ["/proc", "/sys", "/dev"].iter().any(|top| super::under(&at, top)) && !DISKS.contains(&fs);
        if options.split(',').any(|o| o == "rw") && !asked && !system {
            out.push(at);
        }
    }
    out
}

pub(super) fn missing(k: &K8s) -> Vec<&'static str> {
    [("SBX_K8S_BUILD_NAMESPACE", &k.build_namespace), ("SBX_K8S_BUILD_REGISTRY", &k.build_registry)]
        .into_iter()
        .filter(|(_, v)| v.is_empty())
        .map(|(name, _)| name)
        .collect()
}

/// Half a configuration is an error, but none is a choice.
pub fn describe(k: &K8s) -> (bool, String) {
    match missing(k)[..] {
        [] => {
            let pull = if k.build_registry_pull.is_empty() { &k.build_registry } else { &k.build_registry_pull };
            let (ns, push) = (&k.build_namespace, &k.build_registry);
            (true, format!("Dockerfile templates build in namespace {ns}, push to {push}, are pulled from {pull}"))
        }
        [one] => (false, format!("Dockerfile templates are refused: {one} is not set")),
        _ => (
            true,
            "from images only; for Dockerfiles set SBX_K8S_BUILD_NAMESPACE and SBX_K8S_BUILD_REGISTRY".to_string(),
        ),
    }
}

impl Kubernetes {
    pub(super) fn why_no_template(&self, source: &SnapshotSource) -> Option<String> {
        if source.sandbox_id.is_some() {
            return Some(
                "Kubernetes cannot make a template from a running sandbox; build it from an image or a Dockerfile"
                    .into(),
            );
        }
        let dockerfile = source.dockerfile.as_ref().filter(|_| source.image.is_none())?;
        let missing = missing(&self.k8s);
        if !missing.is_empty() {
            return Some(format!(
                "this cluster does not build Dockerfile templates: {} not set on its worker; use an image instead",
                missing.join(" and ")
            ));
        }
        (dockerfile.len() > MAX_DOCKERFILE).then(|| {
            format!("the Dockerfile has {} bytes; a build here takes at most {MAX_DOCKERFILE}", dockerfile.len())
        })
    }

    pub(super) fn image_of(&self, row: &SnapshotInfo) -> String {
        let named = self.named_image(row);
        let scanned = row.security.as_ref().and_then(|s| pinned(&named, &s.image_digest));
        scanned.unwrap_or(named)
    }

    fn named_image(&self, row: &SnapshotInfo) -> String {
        if let Some(image) = &row.source.image {
            return image.clone();
        }
        let k = &self.k8s;
        let from = if k.build_registry_pull.is_empty() { &k.build_registry } else { &k.build_registry_pull };
        format!("{from}/{}:{}", row.name, tag(&self.cfg.host_id, row))
    }

    pub(super) async fn verify(&self, row: &SnapshotInfo, sb: &Sandbox) -> anyhow::Result<Option<String>> {
        // The guest agent reads the file, not a program of the image.
        let path = "/fs/read?path=/proc/self/mounts";
        let (status, text) =
            crate::backend::guest_call(&sb.connector, sb.agent_token.as_deref(), "GET", path, &Value::Null).await?;
        let table = text.split_once("\r\n\r\n").map(|(_, body)| body).unwrap_or_default();
        anyhow::ensure!(status == 200 && table.contains(" / "), "the sandbox's mount table is unreadable ({status})");
        let extra = unasked_mounts(table, &self.mounts);
        anyhow::ensure!(
            extra.is_empty(),
            "the image adds a writable volume at {}, outside the sandbox's disk limit: use an image whose Dockerfile \
             has no VOLUME",
            extra.join(", ")
        );

        let pod = self.settle(&crate::backend::kubernetes::pod_name(&sb.id), false).await?;
        let id = pod["status"]["containerStatuses"][0]["imageID"].as_str().unwrap_or_default();
        let named = self.named_image(row);
        let ran = self.image_of(row);
        let pin = pinned(&named, id).or_else(|| split(&ran).1.is_some().then_some(ran));
        if pin.is_none() {
            tracing::warn!(template = %row.name, image = %named, image_id = id,
                           "the node names no digest of this image in its registry; sandboxes run it by its tag");
        }
        Ok(pin)
    }

    /// ponytail: one size and the node's architecture; upgrade: settings, and `--opt platform=`.
    fn build_job(&self, row: &SnapshotInfo) -> Value {
        let k = &self.k8s;
        let tag = tag(&self.cfg.host_id, row);
        let mut output = format!("type=image,name={}/{}:{tag},push=true", k.build_registry, row.name);
        let mut flags = "--oci-worker-no-process-sandbox".to_string();
        let mut toml = String::new();
        if k.build_registry_insecure {
            output += ",registry.insecure=true";
            // For a `FROM` in the same registry.
            flags += " --config /tmp/buildkitd.toml";
            let host = k.build_registry.split('/').next().unwrap_or_default();
            toml = format!("[registry.\"{host}\"]\n  http = true");
        }
        let dockerfile = row.source.dockerfile.as_deref().unwrap_or_default();
        let mut env = vec![
            json!({"name": "DOCKERFILE", "value": base64::engine::general_purpose::STANDARD.encode(dockerfile)}),
            json!({"name": "BUILDKITD_FLAGS", "value": flags}),
            json!({"name": "BUILDKITD_TOML", "value": toml}),
        ];
        let mut mounts = vec![
            json!({"name": "context", "mountPath": "/build"}),
            json!({"name": "buildkitd", "mountPath": "/home/user/.local/share/buildkit"}),
        ];
        let mut volumes = vec![
            json!({"name": "context", "emptyDir": {}}),
            json!({"name": "buildkitd", "emptyDir": {"sizeLimit": "20Gi"}}),
        ];
        if !k.build_push_secret.is_empty() {
            env.push(json!({"name": "DOCKER_CONFIG", "value": "/docker"}));
            mounts.push(json!({"name": "docker", "mountPath": "/docker", "readOnly": true}));
            volumes.push(json!({"name": "docker", "secret": {
                "secretName": k.build_push_secret,
                "items": [{"key": ".dockerconfigjson", "path": "config.json"}],
            }}));
        }
        let mut pod = json!({
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "restartPolicy": "Never",
            "containers": [{
                "name": "buildkit",
                "image": k.build_image,
                "command": ["sh", "-c", SCRIPT, "build"],
                "args": ["build", "--progress=plain", "--frontend", "dockerfile.v0",
                         "--local", "context=/build", "--local", "dockerfile=/build", "--output", output],
                "env": env,
                "securityContext": {
                    "runAsUser": 1000, "runAsGroup": 1000, "runAsNonRoot": true,
                    "seccompProfile": {"type": "Unconfined"},
                    "appArmorProfile": {"type": "Unconfined"},
                },
                "resources": {
                    "requests": {"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "1Gi"},
                    "limits": {"cpu": "2", "memory": "4Gi", "ephemeral-storage": "25Gi"},
                },
                "volumeMounts": mounts,
            }],
            "volumes": volumes,
        });
        if !k.build_push_secret.is_empty() {
            pod["imagePullSecrets"] = json!([{"name": k.build_push_secret}]);
        }
        let name = format!("qafas-build-{tag}");
        let labels = json!({"qafas.dev/role": "build", "qafas.dev/host": self.cfg.host_id, "qafas.dev/build": name});
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": name, "labels": labels, "annotations": {"qafas.dev/template": row.name}},
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": DEADLINE.as_secs(),
                "ttlSecondsAfterFinished": KEEP_SECS,
                "template": {
                    // Kubernetes before 1.30 reads the annotation, not `appArmorProfile`.
                    "metadata": {"labels": labels, "annotations":
                        {"container.apparmor.security.beta.kubernetes.io/buildkit": "unconfined"}},
                    "spec": pod,
                },
            },
        })
    }

    fn jobs(&self) -> String {
        format!("apis/batch/v1/namespaces/{}/jobs", self.k8s.build_namespace)
    }

    fn build_pods(&self) -> String {
        format!("api/v1/namespaces/{}/pods", self.k8s.build_namespace)
    }

    pub(super) async fn build(&self, row: &SnapshotInfo, cancelled: BoxFut<'_, ()>) -> anyhow::Result<()> {
        let job = self.build_job(row);
        let name = job["metadata"]["name"].as_str().unwrap_or_default().to_string();
        tracing::info!(template = %row.name, job = %name, namespace = %self.k8s.build_namespace, "building a template");
        let built = async {
            let (status, body) = self.request("POST", &self.jobs(), Some(&job)).await?;
            if !(200..300).contains(&status) {
                return Err(refusal("create the build Job", status, &body));
            }
            tokio::select! {
                r = self.unless_stopping(self.watch_build(&name)) => r,
                _ = cancelled => anyhow::bail!("the template was deleted while it was building"),
            }
        }
        .await;
        // Without this policy, the Job's pod stays and continues to build.
        let path = format!("{}/{name}?propagationPolicy=Background", self.jobs());
        match self.request("DELETE", &path, None).await {
            Ok((200..=299 | 404, _)) => {}
            // ponytail: no retry; upgrade: retry, though the Job deadline and TTL end it now.
            Ok((status, body)) => {
                tracing::warn!(error = %refusal("delete the build Job", status, &body), job = %name, "build Job left behind")
            }
            Err(e) => tracing::warn!(error = %format!("{e:#}"), job = %name, "build Job left behind"),
        }
        built
    }

    /// `None` when the API cannot answer now.
    async fn look(&self, what: &str, path: &str) -> anyhow::Result<Option<Value>> {
        match self.request("GET", path, None).await {
            Ok((200, body)) => Ok(Some(serde_json::from_slice(&body)?)),
            Ok((status @ 400..=499, body)) if status != 429 => Err(refusal(what, status, &body)),
            _ => Ok(None),
        }
    }

    async fn watch_build(&self, name: &str) -> anyhow::Result<()> {
        let started = Instant::now();
        let (mut seen, mut last) = (false, String::new());
        while started.elapsed() < DEADLINE + 4 * CALL_TIMEOUT {
            let job = self.look("get the build Job", &format!("{}/{name}", self.jobs())).await?;
            let of = format!("{}?labelSelector=qafas.dev/build%3D{name}", self.build_pods());
            let pods = self.look("list the build pods", &of).await?;
            let pod = pods.as_ref().map(|p| &p["items"][0]).filter(|p| p.is_object());
            let ended = |kind: &str| {
                let all = job.as_ref()?["status"]["conditions"].as_array()?;
                all.iter().find(|c| c["type"] == kind && c["status"] == "True")
            };
            if ended("Complete").is_some() {
                return Ok(());
            }
            seen |= pod.is_some();
            match pod.map(phase) {
                Some(Phase::Failed(why)) => anyhow::bail!("the build pod cannot start: {why}"),
                Some(Phase::Unschedulable(why)) => last = format!("no node can take the build pod: {why}"),
                Some(Phase::Waiting(why) | Phase::Exited(why)) => last = why,
                Some(Phase::Running) => last.clear(),
                None => {}
            }
            if let Some(c) = ended("Failed") {
                if c["reason"] == "DeadlineExceeded" {
                    anyhow::bail!("the image build took longer than {} s {last}", DEADLINE.as_secs());
                }
                let log = match pod.and_then(|p| p["metadata"]["name"].as_str()) {
                    Some(pod) => self.build_log(pod).await,
                    None => String::new(),
                };
                let why = if last.is_empty() { c["message"].as_str().unwrap_or_default() } else { &last };
                anyhow::bail!("{}", format!("the image build failed: {why}\n{log}").trim_end());
            }
            if job.is_some() && pods.is_some() && !seen && started.elapsed() >= self.unschedulable_wait {
                anyhow::bail!(
                    "the build Job has no pod: namespace {} refuses it. It needs the Pod Security level \
                     `privileged` and enough quota; see `kubectl -n {0} describe job {name}`",
                    self.k8s.build_namespace
                );
            }
            tokio::time::sleep(POLL).await;
        }
        anyhow::bail!("the image build did not end within {} s {last}", DEADLINE.as_secs())
    }

    async fn build_log(&self, pod: &str) -> String {
        let path = format!("{}/{pod}/log?container=buildkit&tailLines={LOG_LINES}", self.build_pods());
        match self.request("GET", &path, None).await {
            Ok((200, body)) => tail(&String::from_utf8_lossy(&body)),
            Ok((status, body)) => format!("(no log: {})", refusal("read the build log", status, &body)),
            Err(e) => format!("(no log: {e:#})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{backend, fake_cluster_with, running};
    use super::*;

    fn row(dockerfile: &str) -> SnapshotInfo {
        let source = SnapshotSource { dockerfile: Some(dockerfile.into()), ..Default::default() };
        crate::snapshots::new_info("t.1_x", source, 0, false)
    }

    fn settings(k: &mut K8s) {
        (k.build_namespace, k.build_registry) = ("bld".into(), "reg:5000/t".into());
    }

    #[test]
    fn the_job_carries_every_field_the_build_depends_on() {
        let k = backend(|c| settings(c.kubernetes.as_mut().unwrap())).unwrap();
        let row = row("FROM a:1\nRUN echo $$ $(HOME)");
        let tag = tag("east", &row);
        let job = k.build_job(&row);
        assert_eq!(job["metadata"]["name"], format!("qafas-build-{tag}"));
        assert_eq!(job["metadata"]["annotations"]["qafas.dev/template"], "t.1_x");
        let s = &job["spec"];
        assert_eq!(
            (&s["backoffLimit"], &s["activeDeadlineSeconds"], &s["ttlSecondsAfterFinished"]),
            (&json!(0), &json!(1800), &json!(600))
        );
        let annotations = &s["template"]["metadata"]["annotations"];
        assert_eq!(annotations["container.apparmor.security.beta.kubernetes.io/buildkit"], "unconfined");
        let pod = &s["template"]["spec"];
        assert_eq!(
            (&pod["automountServiceAccountToken"], &pod["enableServiceLinks"], &pod["restartPolicy"]),
            (&json!(false), &json!(false), &json!("Never"))
        );
        assert!(pod.get("imagePullSecrets").is_none());
        let c = &pod["containers"][0];
        assert_eq!(c["image"], "moby/buildkit:v0.26.3-rootless");
        assert_eq!(
            c["securityContext"],
            json!({"runAsUser": 1000, "runAsGroup": 1000, "runAsNonRoot": true,
                   "seccompProfile": {"type": "Unconfined"}, "appArmorProfile": {"type": "Unconfined"}})
        );
        assert_eq!(c["resources"]["limits"], json!({"cpu": "2", "memory": "4Gi", "ephemeral-storage": "25Gi"}));
        assert_eq!(
            c["args"],
            json!([
                "build",
                "--progress=plain",
                "--frontend",
                "dockerfile.v0",
                "--local",
                "context=/build",
                "--local",
                "dockerfile=/build",
                "--output",
                format!("type=image,name=reg:5000/t/t.1_x:{tag},push=true")
            ])
        );
        let env = |job: &Value, name: &str| {
            let all = job["spec"]["template"]["spec"]["containers"][0]["env"].as_array().unwrap().clone();
            all.into_iter().find(|e| e["name"] == name).map(|e| e["value"].as_str().unwrap().to_string())
        };
        let sent = base64::engine::general_purpose::STANDARD.decode(env(&job, "DOCKERFILE").unwrap()).unwrap();
        assert_eq!(sent, b"FROM a:1\nRUN echo $$ $(HOME)");
        assert_eq!(env(&job, "BUILDKITD_FLAGS").unwrap(), "--oci-worker-no-process-sandbox");
        assert_eq!((env(&job, "BUILDKITD_TOML").unwrap().as_str(), env(&job, "DOCKER_CONFIG")), ("", None));

        let k = backend(|c| {
            let k = c.kubernetes.as_mut().unwrap();
            settings(k);
            (k.build_registry_insecure, k.build_push_secret) = (true, "push".into());
            k.build_image = "reg:5000/buildkit:1".into();
        })
        .unwrap();
        let job = k.build_job(&row);
        let pod = &job["spec"]["template"]["spec"];
        let c = &pod["containers"][0];
        assert!(c["args"].to_string().contains(",push=true,registry.insecure=true"), "{}", c["args"]);
        assert_eq!(c["image"], "reg:5000/buildkit:1");
        assert!(env(&job, "BUILDKITD_FLAGS").unwrap().ends_with(" --config /tmp/buildkitd.toml"));
        assert_eq!(env(&job, "BUILDKITD_TOML").unwrap(), "[registry.\"reg:5000\"]\n  http = true");
        assert_eq!(env(&job, "DOCKER_CONFIG").as_deref(), Some("/docker"));
        assert_eq!(pod["imagePullSecrets"], json!([{"name": "push"}]));
        assert!(pod["volumes"].as_array().unwrap().contains(&json!({"name": "docker", "secret":
            {"secretName": "push", "items": [{"key": ".dockerconfigjson", "path": "config.json"}]}})));
        assert!(c["volumeMounts"].to_string().contains(r#"{"mountPath":"/docker","name":"docker","readOnly":true}"#));
    }

    #[test]
    fn the_tag_follows_the_dockerfile_and_the_nodes_pull_from_their_own_address() {
        let one = row("FROM a:1");
        let two = SnapshotInfo { source: row("FROM a:2").source, ..one.clone() };
        assert_eq!(tag("east", &one), tag("east", &one.clone()));
        assert_ne!(tag("east", &one), tag("east", &two));
        let again = SnapshotInfo { created_at: "2020-01-01T00:00:00Z".into(), ..one.clone() };
        assert_ne!(tag("east", &one), tag("east", &again), "a node keeps an old tag's image");
        let k = backend(|c| settings(c.kubernetes.as_mut().unwrap())).unwrap();
        assert_eq!(k.image_of(&one), format!("reg:5000/t/t.1_x:{}", tag("east", &one)));
    }

    #[test]
    fn half_a_configuration_is_named_and_a_bad_one_refused() {
        let refused = |f: fn(&mut K8s), dockerfile: &str| {
            let k = backend(|c| f(c.kubernetes.as_mut().unwrap())).unwrap();
            (describe(&k.k8s), k.why_no_template(&row(dockerfile).source))
        };
        let ((ok, line), why) = refused(|_| {}, "FROM a:1");
        assert!(ok && line.contains("SBX_K8S_BUILD_REGISTRY"), "{line}");
        assert!(why.unwrap().contains("SBX_K8S_BUILD_NAMESPACE and SBX_K8S_BUILD_REGISTRY not set"));
        let ((ok, line), why) = refused(|k| k.build_namespace = "bld".into(), "FROM a:1");
        assert!(!ok && line.contains("SBX_K8S_BUILD_REGISTRY is not set"), "{line}");
        assert!(!why.unwrap().contains("NAMESPACE"));
        let ((ok, line), why) = refused(settings, "FROM a:1");
        assert!(ok && why.is_none() && line.contains("namespace bld, push to reg:5000/t"), "{line}");
        assert!(refused(settings, &"x".repeat(MAX_DOCKERFILE + 1)).1.unwrap().contains("at most"));
        let e = backend(|c| c.kubernetes.as_mut().unwrap().build_registry = "http://reg".into()).err().unwrap();
        assert!(e.to_string().contains("SBX_K8S_BUILD_REGISTRY"), "{e}");
    }

    #[test]
    fn an_image_is_pinned_to_the_digest_of_its_own_repository() {
        let d = format!("sha256:{}", "a1".repeat(32));
        for (named, id, want) in [
            ("node:22", format!("docker.io/library/node@{d}"), Some(format!("node@{d}"))),
            ("node:22", format!("docker-pullable://node@{d}"), Some(format!("node@{d}"))),
            ("localhost:30500/t/x:1", format!("localhost:30500/t/x@{d}"), Some(format!("localhost:30500/t/x@{d}"))),
            ("me/x", format!("docker.io/me/x@{d}"), Some(format!("me/x@{d}"))),
            // The node knows it, but the source registry may not.
            ("mirror:5000/node:22", format!("docker.io/library/node@{d}"), None),
            ("x:1", format!("docker://{d}"), None),
            ("x:1", d.clone(), None),
            ("x:1", "docker.io/library/x@sha256:short".into(), None),
            ("x:1", format!("x:1@qafas-{}", proto::VERSION), None),
            ("x:1", String::new(), None),
        ] {
            assert_eq!(pinned(named, &id), want, "{named} {id}");
        }
    }

    #[test]
    fn a_writable_mount_nobody_asked_for_is_named() {
        let work = ["/Users", "/home", "/workspace"].map(String::from);
        let normal = "\
overlay / overlay ro,relatime,lowerdir=/a:/b,upperdir=/c 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /dev tmpfs rw,nosuid,size=65536k,mode=755 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5 0 0
mqueue /dev/mqueue mqueue rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0
cgroup /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec,relatime 0 0
/dev/vda1 /home ext4 rw,relatime 0 0
/dev/vda1 /Users ext4 rw,relatime 0 0
/dev/vda1 /workspace ext4 rw,relatime 0 0
/dev/vda1 /qafas ext4 ro,relatime 0 0
tmpfs /tmp tmpfs rw,relatime,size=1048576k 0 0
/dev/vda1 /etc/hosts ext4 rw,relatime 0 0
/dev/vda1 /dev/termination-log ext4 rw,relatime 0 0
/dev/vda1 /etc/hostname ext4 rw,relatime 0 0
/dev/vda1 /etc/resolv.conf ext4 rw,relatime 0 0
tmpfs /dev/shm tmpfs rw,relatime,size=524288k 0 0
tmpfs /proc/acpi tmpfs ro,relatime 0 0
";
        assert_eq!(unasked_mounts(normal, &work), [""; 0]);
        for (line, at) in [
            ("/dev/vda1 /data ext4 rw,relatime 0 0", "/data"),
            ("/dev/vda1 /my\\040data xfs noatime,rw 0 0", "/my data"),
            ("/dev/vda1 /home/agent/x ext4 rw 0 0", "/home/agent/x"),
            ("/dev/vda1 /tmp/x ext4 rw 0 0", "/tmp/x"),
            ("/dev/vda1 /dev/x ext4 rw 0 0", "/dev/x"),
            ("tmpfs /process tmpfs rw 0 0", "/process"),
        ] {
            assert_eq!(unasked_mounts(&format!("{normal}{line}\n"), &work), [at]);
        }
        assert_eq!(unasked_mounts("/dev/vda1 /data ext4 ro,relatime 0 0", &work), [""; 0]);
    }

    #[test]
    fn the_tail_of_a_log_is_its_end() {
        let log = format!("{}\n\nlast\n", "a line\n".repeat(100));
        assert_eq!(tail(&log).lines().count(), LOG_LINES);
        assert!(tail(&log).ends_with("a line\nlast"));
        assert_eq!(tail(&"\u{e9}".repeat(LOG_CHARS + 5)).chars().count(), LOG_CHARS);
    }

    #[tokio::test]
    async fn a_build_that_cannot_run_says_why_and_leaves_no_job() {
        let waiting = |reason: &str| {
            json!({"metadata": {"name": "build-1"}, "status": {"phase": "Pending", "containerStatuses":
                [{"name": "buildkit", "image": "b", "state": {"waiting": {"reason": reason, "message": "m"}}}]}})
        };
        let late = json!({"conditions": [{"type": "Failed", "status": "True", "reason": "DeadlineExceeded"}]});
        for (pod, status, want) in [
            (None, json!({}), "namespace bld refuses it"),
            (Some(waiting("ErrImagePull")), json!({}), "the build pod cannot start: cannot pull image b"),
            (None, late, "took longer than 1800 s"),
        ] {
            let (k, api) = fake_cluster_with(|_, _| running(), settings, 200).await;
            (api.lock().unwrap().build_pod, api.lock().unwrap().job_status) = (pod, status);
            let e = k.build(&row("FROM a:1"), Box::pin(std::future::pending())).await.unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
            let a = api.lock().unwrap();
            assert_eq!((a.posted_jobs.len(), a.jobs.len()), (1, 0), "{want}");
        }
    }
}
