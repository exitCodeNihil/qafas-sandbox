//! The vm tier on Kubernetes: one pod per sandbox, through the plain REST API.

pub mod build;
mod lease;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::Bytes;
use hmac::Mac;
use http_body_util::{BodyExt, Full};
use serde_json::{json, Value};

use super::{Backend, BoxFut, Connector, Sandbox, Spec, Verb};
use crate::config::{Config, K8s};
use crate::events::{now_rfc3339, HttpClient};
use crate::livetable::LiveRecord;

/// The NetworkPolicy must not allow this port.
pub const CANARY_PORT: u16 = 3127;
const HOME: &str = "/home/agent";
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// The first pull on a node gets about 2 GB.
const READY_WAIT: Duration = Duration::from_secs(600);
/// A destroyed pod takes seconds to free its share of the node.
const UNSCHEDULABLE_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);
/// Retry time for a 429 or 5xx.
const RETRY_FOR: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 15_000 });
/// Keep this inside the shutdown park budget, together with the calls around it.
const GONE_WAIT: Duration = Duration::from_millis(if cfg!(test) { 1000 } else { 20_000 });
const FORCED_WAIT: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 5_000 });
/// A create writes the claim before the sandbox has a record.
const CLAIM_MIN_AGE_SECS: i64 = 600;
const PODS: &str = "pods";
const CLAIMS: &str = "persistentvolumeclaims";
/// Claim annotation: what `start` needs to make the pod again, and its MAC.
const KEPT: &str = "qafas.dev/pod";
const KEPT_MAC: &str = "qafas.dev/pod-mac";

/// `$1` is the worker. Retry both checks, because a policy takes time to reach a new pod.
const PROBE: &str = r#"try() { timeout "${3:-2}" bash -c ': </dev/tcp/$0/$1' "$1" "$2" 2>/dev/null; }
n=0
until try "$1" 3128; do n=$((n+1)); [ $n -ge 30 ] && exit 10; sleep 1; done
n=0 open=0 shut=0
while [ $n -lt 15 ]; do
  if try "$1" 3127 0.3; then open=$((open+1)); shut=0; elif try "$1" 3128; then shut=$((shut+1)); else shut=0; fi
  [ $shut -ge 2 ] && { echo $open >/dev/termination-log; exit 0; }
  n=$((n+1)); sleep 1
done
exit 20"#;

/// Make parents first. The workload can leave a link or a file at a path on a used volume.
const INIT: &str = r#"ip=$1 canary=$2 proxy=$3; shift 3
cp /usr/local/bin/guest-agent /qafas/guest-agent || exit 1
for d; do
  if [ -L "$d" ] || [ ! -d "$d" ]; then rm -f "$d" && mkdir "$d" || exit 1; fi
  chmod u+rwx "$d" 2>/dev/null
done
try() { timeout "${2:-1}" bash -c ': </dev/tcp/$0/$1' "$ip" "$1" 2>/dev/null; }
end=$(($(date +%s)+10)) passes=0
while :; do
  why=10
  if try "$proxy"; then
    if try "$canary" 0.3; then why=20; elif try "$proxy"; then why=0; fi
  fi
  if [ $why = 0 ]; then
    passes=$((passes+1))
    [ $passes -ge 3 ] && exit 0
    sleep 0.2
  else
    passes=0
    [ "$(date +%s)" -ge "$end" ] && break
    sleep 0.5
  fi
done
case $why in
  20) echo "reached $ip:$canary, which the NetworkPolicy must block" >&2 ;;
  10) echo "cannot reach the egress proxy at $ip:$proxy" >&2 ;;
esac
exit $why"#;
const CANARY_REACHED: i64 = 20;

pub struct Kubernetes {
    cfg: Arc<Config>,
    k8s: K8s,
    http: HttpClient,
    pod_ip: IpAddr,
    mounts: Vec<String>,
    /// Pod name to its current address.
    table: super::RelayTable,
    pub pods: Arc<crate::proxy::Pods>,
    /// Includes pods not yet posted. A listed pod that is not here has no owner.
    owned: Mutex<HashMap<String, Option<Instant>>>,
    /// Includes claims not yet posted. A listed claim that is not here has no owner.
    volumes: Mutex<HashSet<String>>,
    /// When true, a claim that is not in `volumes` can still have an owner.
    pub records_missing: AtomicBool,
    lease: lease::Lease,
    dead: Mutex<HashMap<String, Option<String>>>,
    /// Allows one check per pod at a time, and keeps the answer until a new pod.
    looks: Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Option<String>>>>>,
    stopping: tokio::sync::watch::Sender<bool>,
    agent_port: u16,
    unschedulable_wait: Duration,
}

/// The part of a `Spec` that only the claim keeps for a stopped sandbox.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    /// Empty selects the base image of the worker at start time.
    image: String,
    limits: proto::SandboxLimits,
}

#[derive(Debug, PartialEq)]
enum Phase {
    Waiting(String),
    Unschedulable(String),
    Running,
    Exited(String),
    Failed(String),
}

fn phase(pod: &Value) -> Phase {
    let st = &pod["status"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let containers = || {
        ["initContainerStatuses", "containerStatuses"].into_iter().flat_map(|k| st[k].as_array().into_iter().flatten())
    };
    if matches!(st["phase"].as_str(), Some("Failed" | "Succeeded")) {
        let mut why = vec![text(&st["reason"]), text(&st["message"])];
        for c in containers() {
            let t = &c["state"]["terminated"];
            if t["exitCode"].as_i64().is_some_and(|c| c != 0) {
                let message = text(&t["message"]);
                why.push(format!("{} exited {} {} {message}", text(&c["name"]), t["exitCode"], text(&t["reason"])));
            }
        }
        why.retain(|w| !w.is_empty());
        return Phase::Exited(why.join(": ").trim().to_string());
    }
    for c in containers() {
        let (reason, message) = (text(&c["state"]["waiting"]["reason"]), text(&c["state"]["waiting"]["message"]));
        match reason.as_str() {
            "ErrImagePull" | "ImagePullBackOff" | "InvalidImageName" | "ErrImageNeverPull" => {
                return Phase::Failed(format!("cannot pull image {}: {reason}: {message}", text(&c["image"])))
            }
            "CreateContainerConfigError" | "CreateContainerError" => {
                return Phase::Failed(format!("container {}: {reason}: {message}", text(&c["name"])))
            }
            _ => {}
        }
    }
    if st["phase"] == "Running" && st["podIP"].is_string() {
        return Phase::Running;
    }
    let scheduled = st["conditions"].as_array().into_iter().flatten().find(|c| c["type"] == "PodScheduled");
    if let Some(c) = scheduled.filter(|c| c["status"] == "False") {
        return Phase::Unschedulable(text(&c["message"]));
    }
    let waiting = containers().find_map(|c| c["state"]["waiting"]["reason"].as_str());
    Phase::Waiting(format!("{} {}", text(&st["phase"]), waiting.unwrap_or_default()).trim().to_string())
}

fn pace(since: Instant) -> Duration {
    if since.elapsed() < Duration::from_secs(5) {
        return POLL;
    }
    Duration::from_secs(1)
}

/// A claim without a readable creation time is never old.
fn old_enough(claim: &Value, now: i64) -> bool {
    let created = claim["metadata"]["creationTimestamp"].as_str().and_then(unix_secs);
    created.is_some_and(|t| now - t >= CLAIM_MIN_AGE_SECS)
}

/// Parses only the Kubernetes form `2026-12-31T08:00:00Z`, with Hinnant's days-from-civil.
fn unix_secs(ts: &str) -> Option<i64> {
    let n: Vec<i64> = ts.strip_suffix('Z')?.split(['-', 'T', ':']).map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let [y, m, d, h, min, s] = n[..] else { return None };
    let y = if m <= 2 { y - 1 } else { y };
    let (era, doy) = (y.div_euclid(400), (153 * ((m + 9) % 12) + 2) / 5 + d - 1);
    let yoe = y.rem_euclid(400);
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + h * 3600 + min * 60 + s)
}

fn end_reason(pod: &Value) -> Option<String> {
    let st = &pod["status"];
    let main = &st["containerStatuses"][0]["state"]["terminated"]["reason"];
    [&st["reason"], main].into_iter().filter_map(Value::as_str).find(|r| !r.is_empty()).map(String::from)
}

fn refusal(what: &str, status: u16, body: &[u8]) -> anyhow::Error {
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["message"].as_str().map(String::from))
        .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(400).collect());
    anyhow::anyhow!("kubernetes {what}: {status}: {message}")
}

/// The claim has the same name.
pub fn pod_name(id: &str) -> String {
    format!("sbx-{}", id.replace('_', "-"))
}

fn is_plain(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|c| c == ".." || c == ".")
}

fn under(path: &str, root: &str) -> bool {
    path.strip_prefix(root).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn mount_points(roots: &[String]) -> anyhow::Result<Vec<String>> {
    let mut all: Vec<String> = roots.iter().map(|r| r.trim_end_matches('/').to_string()).collect();
    if let Some(bad) = all.iter().position(|r| r.is_empty() || !is_plain(r) || r.contains("//")) {
        anyhow::bail!("SBX_K8S_WORKSPACE_ROOTS: {:?} is not an absolute directory other than /", roots[bad]);
    }
    all.push(HOME.into());
    all.sort();
    let mut out: Vec<String> = Vec::new();
    for r in all {
        if !out.iter().any(|kept| under(&r, kept)) {
            out.push(r);
        }
    }
    Ok(out)
}

fn with_parents<'a>(paths: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in paths {
        let ends = p.match_indices('/').map(|(i, _)| i).skip(1).chain([p.len()]);
        for dir in ends.map(|end| format!("/work{}", &p[..end])) {
            if !out.contains(&dir) {
                out.push(dir);
            }
        }
    }
    out
}

fn is_label_value(v: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    v.len() <= 63 && v.starts_with(alnum) && v.ends_with(alnum) && v.chars().all(|c| alnum(c) || "-_.".contains(c))
}

/// The sandbox can read the guest token, so a short worker token is easy to guess from it.
pub fn check_worker_token(token: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        token.len() >= 32,
        "SBX_TOKEN has {} characters; on Kubernetes it needs at least 32 random ones, e.g. `openssl rand -hex 24`",
        token.len()
    );
    Ok(())
}

pub fn check_host_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_label_value(id),
        "SBX_HOST_ID {id:?} cannot be a pod label: use at most 63 of a-z, 0-9, '.', '_' and '-', with a letter or \
         digit at both ends"
    );
    Ok(())
}

impl Kubernetes {
    pub fn new(cfg: Arc<Config>) -> anyhow::Result<Self> {
        let k8s = cfg.kubernetes.clone().ok_or_else(|| anyhow::anyhow!("SBX_K8S_NAMESPACE is not set"))?;
        anyhow::ensure!(is_label_value(&k8s.namespace), "SBX_K8S_NAMESPACE {:?} is not a namespace", k8s.namespace);
        anyhow::ensure!(
            k8s.cpus > 0.0 && k8s.mem_mib > 0,
            "SBX_K8S_CPUS and SBX_K8S_MEM_MIB must say what this cluster offers"
        );
        anyhow::ensure!((1..=100).contains(&k8s.cpu_request_percent), "SBX_K8S_CPU_REQUEST_PERCENT must be 1 to 100");
        anyhow::ensure!(
            k8s.build_namespace.is_empty() || is_label_value(&k8s.build_namespace),
            "SBX_K8S_BUILD_NAMESPACE {:?} is not a namespace",
            k8s.build_namespace
        );
        for r in [&k8s.build_registry, &k8s.build_registry_pull] {
            anyhow::ensure!(
                !r.contains("://") && !r.contains([',', '"', ' ']),
                "SBX_K8S_BUILD_REGISTRY: {r:?} is not a registry such as registry.example:5000/sandboxes"
            );
        }
        check_host_id(&cfg.host_id)?;
        anyhow::ensure!(!k8s.api_url.is_empty(), "not running in a pod: set SBX_K8S_API_URL");
        let pod_ip = k8s
            .pod_ip
            .parse()
            .map_err(|_| anyhow::anyhow!("SBX_K8S_POD_IP {:?} is not this pod's address", k8s.pod_ip))?;
        let ca = if k8s.api_url.starts_with("https://") { k8s.ca_file.as_str() } else { "" };
        let pods = Arc::new(crate::proxy::Pods::default());
        Ok(Self {
            http: crate::events::http_client_with(crate::tls::client_config(ca)?),
            mounts: mount_points(&k8s.workspace_roots)?,
            pod_ip,
            table: pods.table.clone(),
            pods,
            owned: Default::default(),
            volumes: Default::default(),
            records_missing: Default::default(),
            lease: Default::default(),
            dead: Default::default(),
            looks: Default::default(),
            stopping: tokio::sync::watch::channel(false).0,
            agent_port: proto::GUEST_AGENT_PORT,
            unschedulable_wait: UNSCHEDULABLE_WAIT,
            k8s,
            cfg,
        })
    }

    async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<(u16, Bytes)> {
        self.request(method, &format!("api/v1/namespaces/{}/{path}", self.k8s.namespace), body).await
    }

    /// Retries a 429 or 5xx, and changes nothing without the lease.
    async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<(u16, Bytes)> {
        let started = Instant::now();
        let (mut wait, mut unsure) = (POLL, false);
        loop {
            if method != "GET" {
                self.may_change(RETRY_FOR.saturating_sub(started.elapsed())).await?;
            }
            let left = CALL_TIMEOUT.saturating_sub(started.elapsed());
            let (status, after, reply) = tokio::time::timeout(left, self.exchange(method, path, body))
                .await
                .map_err(|_| anyhow::anyhow!("kubernetes API {} did not answer", self.k8s.api_url))??;
            if unsure && method == "POST" && status == 409 && self.made(path, body, &reply).await {
                return Ok((201, Bytes::new()));
            }
            let pause = after.map_or(wait, |a| a.max(wait));
            if !matches!(status, 429 | 500..=599) || started.elapsed() + pause >= RETRY_FOR {
                return Ok((status, reply));
            }
            unsure |= status != 429;
            tokio::time::sleep(pause).await;
            wait = (wait * 2).min(Duration::from_secs(2));
        }
    }

    /// Whether a 409 after a 5xx means that the first POST made this object.
    async fn made(&self, path: &str, sent: Option<&Value>, reply: &[u8]) -> bool {
        let refused: Value = serde_json::from_slice(reply).unwrap_or_default();
        let Some(meta) = sent.map(|s| &s["metadata"]).filter(|_| refused["reason"] == "AlreadyExists") else {
            return false;
        };
        let at = format!("{path}/{}", meta["name"].as_str().unwrap_or_default());
        let Ok(Ok((200, _, there))) = tokio::time::timeout(CALL_TIMEOUT, self.exchange("GET", &at, None)).await else {
            return false;
        };
        let there: Value = serde_json::from_slice(&there).unwrap_or_default();
        let ours = meta["labels"].as_object().filter(|l| !l.is_empty());
        ours.is_some_and(|l| l.iter().all(|(k, v)| there["metadata"]["labels"][k] == *v))
    }

    async fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> anyhow::Result<(u16, Option<Duration>, Bytes)> {
        // The kubelet rotates the token, so read it each time.
        let token = tokio::fs::read_to_string(&self.k8s.token_file)
            .await
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", self.k8s.token_file))?;
        let req = hyper::Request::builder()
            .method(method)
            .uri(format!("{}/{path}", self.k8s.api_url))
            .header("authorization", format!("Bearer {}", token.trim()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.map(Value::to_string).unwrap_or_default())))?;
        let resp = self.http.request(req).await.map_err(|e| {
            anyhow::Error::from(e).context(format!("kubernetes API {} is not reachable", self.k8s.api_url))
        })?;
        let status = resp.status().as_u16();
        let after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()?.parse().ok());
        Ok((status, after.map(Duration::from_secs), resp.into_body().collect().await?.to_bytes()))
    }

    async fn list(&self, what: &str, query: &str) -> anyhow::Result<Value> {
        let (status, body) = self.call("GET", &format!("{what}?{query}"), None).await?;
        if status != 200 {
            return Err(refusal(&format!("list {what}"), status, &body));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    async fn list_own(&self, what: &str) -> anyhow::Result<Value> {
        let host = &self.cfg.host_id;
        self.list(what, &format!("labelSelector=qafas.dev/role%3Dsandbox,qafas.dev/host%3D{host}")).await
    }

    fn persistent(&self) -> bool {
        !self.k8s.storage_class.is_empty()
    }

    async fn list_claims(&self) -> anyhow::Result<Vec<Value>> {
        if !self.persistent() {
            return Ok(Vec::new());
        }
        let mut list = self.list_own(CLAIMS).await?;
        let mut all = list["items"].as_array_mut().map(std::mem::take).unwrap_or_default();
        all.retain(|c| c["metadata"]["deletionTimestamp"].is_null());
        Ok(all)
    }

    /// A changed claim is not returned but stays held, so no files are deleted.
    pub async fn claims(&self, records: &[LiveRecord]) -> anyhow::Result<HashSet<String>> {
        let ids: HashMap<String, &str> = records.iter().map(|r| (pod_name(&r.id), r.id.as_str())).collect();
        let mut good = HashSet::new();
        for claim in self.list_claims().await? {
            let name = claim["metadata"]["name"].as_str().unwrap_or_default();
            let Some(id) = ids.get(name) else { continue };
            match self.kept(id, &claim) {
                Ok(_) => {
                    good.insert(name.to_string());
                }
                Err(e) => {
                    tracing::error!(sandbox_id = %id, "sandbox not taken back: {e:#}; its files stay until the claim is deleted");
                    self.volumes.lock().unwrap().insert(name.to_string());
                }
            }
        }
        Ok(good)
    }

    pub fn holds(&self, id: &str) -> bool {
        self.volumes.lock().unwrap().contains(&pod_name(id))
    }

    /// Keep claims of moved records, because an operator can want the files.
    pub fn keep_claims(&self, ids: &std::collections::BTreeSet<String>) {
        for id in ids {
            let claim = pod_name(id);
            tracing::warn!(sandbox_id = %id, %claim, "its record is corrupt; a volume claim of this name is never swept");
            self.volumes.lock().unwrap().insert(claim);
        }
    }

    /// Call this before the first `reconcile_pods`.
    pub fn hold(&self, adopt: &[LiveRecord]) {
        self.volumes.lock().unwrap().extend(adopt.iter().map(|r| pod_name(&r.id)));
    }

    pub async fn check(&self) -> anyhow::Result<String> {
        self.list(PODS, "limit=1").await?;
        let k = &self.k8s;
        Ok(format!("{}, namespace {}, offers {} CPUs and {} MiB", k.api_url, k.namespace, k.cpus, k.mem_mib))
    }

    /// The proxy must never connect to these addresses.
    pub async fn own_addresses(&self) -> anyhow::Result<Vec<IpAddr>> {
        let api = self.k8s.api_url.parse::<hyper::Uri>()?.host().unwrap_or_default().to_string();
        let mut out = vec![self.pod_ip];
        for host in [Some(api), std::env::var("KUBERNETES_SERVICE_HOST").ok()].into_iter().flatten() {
            let host = host.trim_matches(['[', ']']);
            let found = tokio::net::lookup_host((host, 443)).await;
            out.extend(found.map_err(|e| anyhow::anyhow!("resolving the kubernetes API {host}: {e}"))?.map(|a| a.ip()));
        }
        Ok(out)
    }

    pub async fn reconcile_pods(&self) -> anyhow::Result<()> {
        let served: Vec<(String, Instant)> =
            self.owned.lock().unwrap().iter().filter_map(|(n, up)| Some((n.clone(), (*up)?))).collect();
        let pods = match self.list_own(PODS).await {
            Ok(p) => p,
            Err(e) => {
                self.dead.lock().unwrap().clear();
                return Err(e);
            }
        };
        let (mut up, mut ended, mut orphans) = (HashSet::new(), HashMap::new(), Vec::new());
        {
            // Read after the list: each pod in the list was claimed before its POST.
            let owned = self.owned.lock().unwrap();
            for pod in pods["items"].as_array().into_iter().flatten() {
                let name = pod["metadata"]["name"].as_str().unwrap_or_default();
                ended.insert(name.to_string(), end_reason(pod));
                // A node drain or a preemption can also delete a pod.
                if !pod["metadata"]["deletionTimestamp"].is_null() {
                    continue;
                }
                if !matches!(phase(pod), Phase::Exited(_)) {
                    up.insert(name.to_string());
                }
                if !owned.contains_key(name) {
                    orphans.push(name.to_string());
                }
            }
        }
        {
            // A pod that stopped since the list request is not dead.
            let owned = self.owned.lock().unwrap();
            *self.dead.lock().unwrap() = served
                .into_iter()
                .filter(|(n, since)| !up.contains(n) && owned.get(n) == Some(&Some(*since)))
                .map(|(n, _)| {
                    let why = ended.remove(&n).flatten();
                    (n, why)
                })
                .collect();
        }
        for name in orphans {
            if self.owned.lock().unwrap().contains_key(&name) {
                continue;
            }
            match self.remove(&name).await {
                Ok(()) => tracing::info!(pod = %name, "removed a pod no sandbox owns"),
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), pod = %name, "could not remove a pod no sandbox owns")
                }
            }
        }
        if self.records_missing.load(Ordering::Relaxed) {
            return Ok(());
        }
        let claims = self.list_claims().await?;
        let mut orphans: Vec<String> = claims
            .iter()
            .filter(|c| old_enough(c, crate::events::now_ms() / 1000))
            .filter_map(|c| c["metadata"]["name"].as_str().map(String::from))
            .collect();
        orphans.retain(|n| !self.volumes.lock().unwrap().contains(n));
        for name in orphans {
            match self.remove_claim(&name).await {
                Ok(()) => tracing::info!(claim = %name, "removed a volume claim no sandbox owns"),
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), claim = %name, "could not remove a claim no sandbox owns")
                }
            }
        }
        Ok(())
    }

    /// Claim a name before its POST, so `reconcile_pods` keeps the pod.
    fn claim(&self, name: &str) -> anyhow::Result<()> {
        match self.owned.lock().unwrap().entry(name.to_string()) {
            std::collections::hash_map::Entry::Occupied(_) => anyhow::bail!("pod {name} already exists"),
            std::collections::hash_map::Entry::Vacant(v) => v.insert(None),
        };
        Ok(())
    }

    /// Do not use this for a name that `post` returned, because that pod is not ours.
    async fn discard(&self, name: &str) {
        if !self.owned.lock().unwrap().contains_key(name) {
            return;
        }
        if let Err(e) = self.remove(name).await {
            tracing::warn!(error = %format!("{e:#}"), pod = %name, "could not remove a pod; the next reconcile tries again");
        }
    }

    /// Returns `false` if there was no object.
    async fn delete(&self, what: &str, name: &str) -> anyhow::Result<bool> {
        let (status, body) = self.call("DELETE", &format!("{what}/{name}"), None).await?;
        if !(200..300).contains(&status) && status != 404 {
            return Err(refusal(&format!("delete {what} {name}"), status, &body));
        }
        Ok(status != 404)
    }

    async fn remove(&self, name: &str) -> anyhow::Result<()> {
        self.table.lock().unwrap().remove(name);
        self.pods.ended.lock().unwrap().remove(name);
        self.looks.lock().unwrap().remove(name);
        self.owned.lock().unwrap().remove(name);
        self.delete(PODS, name).await.map(|_| ())
    }

    /// The cluster deletes the claim only after its pod is gone.
    async fn remove_claim(&self, name: &str) -> anyhow::Result<()> {
        self.volumes.lock().unwrap().remove(name);
        self.delete(CLAIMS, name).await.map(|_| ())
    }

    /// Waits until the pod name and its volume are free.
    async fn end(&self, name: &str) -> anyhow::Result<()> {
        if !self.delete(PODS, name).await? || self.gone(name, GONE_WAIT).await {
            return Ok(());
        }
        tracing::warn!(pod = %name, "a deleted pod is still there, its node may be down; removing it without its node");
        self.delete(PODS, &format!("{name}?gracePeriodSeconds=0")).await?;
        anyhow::ensure!(
            self.gone(name, FORCED_WAIT).await,
            "pod {name} is stuck on a node that does not answer: remove the pod, or bring its node back"
        );
        Ok(())
    }

    async fn gone(&self, name: &str, within: Duration) -> bool {
        let started = Instant::now();
        let gone = async {
            while !matches!(self.call("GET", &format!("{PODS}/{name}"), None).await, Ok((404, _))) {
                tokio::time::sleep(pace(started)).await;
            }
        };
        tokio::time::timeout(within, gone).await.is_ok()
    }

    /// Derived from the worker token, so a restarted worker does not store it.
    fn agent_token(&self, id: &str) -> String {
        super::hex(&self.mac(&format!("agent:{id}")).finalize().into_bytes())
    }

    fn mac(&self, message: &str) -> hmac::Hmac<sha2::Sha256> {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.cfg.token.as_bytes()).expect("any key length");
        mac.update(message.as_bytes());
        mac
    }

    fn kept_mac(&self, id: &str, kept: &str) -> hmac::Hmac<sha2::Sha256> {
        self.mac(&format!("claim:{id}:{kept}"))
    }

    fn kept(&self, id: &str, claim: &Value) -> anyhow::Result<Kept> {
        let name = pod_name(id);
        let of = |key: &str| {
            let v = claim["metadata"]["annotations"][key].as_str();
            v.ok_or_else(|| anyhow::anyhow!("volume claim {name} has no {key} annotation"))
        };
        let (kept, mac) = (of(KEPT)?, of(KEPT_MAC)?);
        let mac = base64::engine::general_purpose::STANDARD.decode(mac).unwrap_or_default();
        self.kept_mac(id, kept).verify_slice(&mac).map_err(|_| {
            anyhow::anyhow!(
                "volume claim {name}: its {KEPT} annotation was changed, or written with another worker token"
            )
        })?;
        serde_json::from_str(kept).map_err(|e| anyhow::anyhow!("volume claim {name}: its {KEPT} annotation: {e}"))
    }

    fn resources(&self, l: &proto::SandboxLimits) -> Value {
        let milli = (l.cpus * 1000.0).round() as u64;
        let request = (milli * self.k8s.cpu_request_percent / 100).max(1);
        let mem = format!("{}Mi", l.mem_mib);
        json!({
            "limits": {"cpu": format!("{milli}m"), "memory": mem},
            "requests": {"cpu": format!("{request}m"), "memory": mem},
        })
    }

    fn pod(&self, id: &str, init: Value, mut main: Value, volumes: Value) -> Value {
        let mut init = init;
        for c in init.as_array_mut().into_iter().flatten().chain([&mut main]) {
            c["imagePullPolicy"] = json!("IfNotPresent");
            c["securityContext"] = json!({
                "allowPrivilegeEscalation": false,
                "readOnlyRootFilesystem": true,
                "capabilities": {"drop": ["ALL"]},
            });
        }
        let mut spec = json!({
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 2,
            // No resolver: only the egress proxy resolves names.
            "dnsPolicy": "None",
            "dnsConfig": {"nameservers": ["127.0.0.1"]},
            "securityContext": {
                "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "runAsNonRoot": true,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "initContainers": init,
            "containers": [main],
            "volumes": volumes,
        });
        if self.persistent() {
            // The default policy changes every file mode on mount: a 0600 key becomes 0660.
            spec["securityContext"]["fsGroupChangePolicy"] = json!("OnRootMismatch");
        }
        if !self.cfg.vm_runtime.is_empty() {
            spec["runtimeClassName"] = json!(self.cfg.vm_runtime);
        }
        if !self.k8s.image_pull_secret.is_empty() {
            spec["imagePullSecrets"] = json!([{"name": self.k8s.image_pull_secret}]);
        }
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": pod_name(id), "labels": self.labels(id)},
            "spec": spec,
        })
    }

    fn labels(&self, id: &str) -> Value {
        json!({"qafas.dev/role": "sandbox", "qafas.dev/host": self.cfg.host_id, "qafas.dev/sandbox": id})
    }

    fn has_claim(&self, spec: &Spec) -> bool {
        self.persistent() && !spec.template.is_empty()
    }

    /// ponytail: over `disk_mib` a pod without a claim is evicted, not ENOSPC; upgrade: a storage class.
    fn work_volume(&self, spec: &Spec) -> Value {
        if self.has_claim(spec) {
            return json!({"name": "work", "persistentVolumeClaim": {"claimName": pod_name(&spec.id)}});
        }
        json!({"name": "work", "emptyDir": {"sizeLimit": format!("{}Mi", spec.limits.disk_mib)}})
    }

    fn image<'a>(&'a self, spec: &'a Spec) -> &'a str {
        if spec.image.is_empty() {
            &self.cfg.template_image
        } else {
            &spec.image
        }
    }

    fn work_claim(&self, spec: &Spec) -> anyhow::Result<Value> {
        // A tool image is not the base image, although its template is `base`.
        let base = spec.template == crate::snapshots::BASE && self.image(spec) == self.cfg.template_image;
        let image = if base { String::new() } else { self.image(spec).to_string() };
        let kept = serde_json::to_string(&Kept { image, limits: spec.limits })?;
        let mac = self.kept_mac(&spec.id, &kept).finalize().into_bytes();
        let mac = base64::engine::general_purpose::STANDARD.encode(mac);
        Ok(json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": pod_name(&spec.id), "labels": self.labels(&spec.id), "annotations": {KEPT: kept, KEPT_MAC: mac}},
            "spec": {
                "storageClassName": self.k8s.storage_class,
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": format!("{}Mi", spec.limits.disk_mib)}},
            },
        }))
    }

    async fn recall(&self, sb: &Sandbox) -> anyhow::Result<Spec> {
        let name = pod_name(&sb.id);
        let (status, body) = self.call("GET", &format!("{CLAIMS}/{name}"), None).await?;
        if status != 200 {
            return Err(refusal(&format!("get the volume claim {name}"), status, &body));
        }
        let claim: Value = serde_json::from_slice(&body)?;
        let kept = self.kept(&sb.id, &claim)?;
        let (l, max) = (kept.limits, &self.cfg.max_limits);
        let limits = proto::SandboxLimits {
            cpus: l.cpus.min(max.cpus),
            mem_mib: l.mem_mib.min(max.mem_mib),
            disk_mib: l.disk_mib.min(max.disk_mib),
            pids: l.pids.min(max.pids),
        };
        Ok(Spec {
            id: sb.id.clone(),
            template: sb.template.clone(),
            workspace_path: sb.workspace_path.clone(),
            egress_allow: Vec::new(),
            image: kept.image,
            snapshot: None,
            env: Default::default(),
            pi_session: String::new(),
            limits,
            trust: Default::default(),
        })
    }

    fn sandbox_pod(&self, spec: &Spec, agent_token: &str) -> Value {
        let image = self.image(spec);
        let proxy = format!("http://{}", SocketAddr::new(self.pod_ip, proto::EGRESS_PROXY_PORT));
        let env = super::sandbox_env(&self.cfg, spec, &proxy, agent_token);
        let env: Vec<Value> =
            env.as_object().into_iter().flatten().map(|(k, v)| json!({"name": k, "value": v})).collect();
        let resources = self.resources(&spec.limits);

        let mut command = vec![
            "sh".to_string(),
            "-c".into(),
            INIT.into(),
            "init".into(),
            self.pod_ip.to_string(),
            CANARY_PORT.to_string(),
            proto::EGRESS_PROXY_PORT.to_string(),
        ];
        command.extend(with_parents(self.mounts.iter().map(String::as_str).chain([HOME])));
        let init = json!([{
            "name": "init",
            "image": self.cfg.template_image,
            "command": command,
            "terminationMessagePolicy": "FallbackToLogsOnError",
            "resources": resources,
            "volumeMounts": [{"name": "agent", "mountPath": "/qafas"}, {"name": "work", "mountPath": "/work"}],
        }]);

        let mut mounts = vec![
            json!({"name": "agent", "mountPath": "/qafas", "readOnly": true}),
            json!({"name": "tmp", "mountPath": "/tmp"}),
            json!({"name": "shm", "mountPath": "/dev/shm"}),
        ];
        mounts.extend(
            self.mounts.iter().map(|m| json!({"name": "work", "mountPath": m, "subPath": m.trim_start_matches('/')})),
        );
        let main = json!({
            "name": "sandbox",
            "image": image,
            "command": ["/qafas/guest-agent"],
            // Not the workspace: the runtime creates a missing directory as root.
            "workingDir": HOME,
            "env": env,
            "ports": [{"containerPort": proto::GUEST_AGENT_PORT}],
            "resources": resources,
            "volumeMounts": mounts,
        });
        // These pages count as pod memory, so both volumes must fit under the limit.
        let l = &spec.limits;
        let tmp = format!("{}Mi", l.disk_mib.min(l.mem_mib / 2).max(1));
        let shm = format!("{}Mi", (l.mem_mib / 4).clamp(1, 512));
        let volumes = json!([
            {"name": "agent", "emptyDir": {"sizeLimit": "128Mi"}},
            {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": tmp}},
            {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": shm}},
            self.work_volume(spec),
        ]);
        self.pod(&spec.id, init, main, volumes)
    }

    async fn post(&self, what: &str, object: &Value) -> anyhow::Result<()> {
        let (status, body) = self.call("POST", what, Some(object)).await?;
        if status == 409 {
            let name = object["metadata"]["name"].as_str().unwrap_or_default();
            self.owned.lock().unwrap().remove(name);
            if what == CLAIMS {
                self.volumes.lock().unwrap().remove(name);
            }
        }
        if !(200..300).contains(&status) {
            return Err(refusal(&format!("create {what}"), status, &body));
        }
        Ok(())
    }

    async fn settle(&self, name: &str, to_exit: bool) -> anyhow::Result<Value> {
        let started = Instant::now();
        let mut unschedulable: Option<Instant> = None;
        let mut last = String::new();
        while started.elapsed() < READY_WAIT {
            let (status, body) = match self.call("GET", &format!("{PODS}/{name}"), None).await {
                Ok(r) => r,
                Err(e) => (0, Bytes::from(format!("{e:#}"))),
            };
            match status {
                200 => {
                    let pod: Value = serde_json::from_slice(&body)?;
                    let now = phase(&pod);
                    if !matches!(now, Phase::Unschedulable(_)) {
                        unschedulable = None;
                    }
                    match now {
                        Phase::Exited(_) => return Ok(pod),
                        Phase::Running if !to_exit => return Ok(pod),
                        Phase::Running => last = "running".into(),
                        Phase::Failed(why) => anyhow::bail!("pod {name}: {why}"),
                        Phase::Unschedulable(why) => {
                            if unschedulable.get_or_insert_with(Instant::now).elapsed() >= self.unschedulable_wait {
                                anyhow::bail!("pod {name}: no node can take it: {why}");
                            }
                            last = why;
                        }
                        Phase::Waiting(why) => last = why,
                    }
                }
                404 => anyhow::bail!("pod {name} was deleted while it was starting"),
                _ => last = format!("API answered {status}: {}", String::from_utf8_lossy(&body)),
            }
            tokio::time::sleep(pace(started)).await;
        }
        anyhow::bail!("pod {name} not ready within {READY_WAIT:?}: {last}")
    }

    fn connector(&self, name: &str) -> Connector {
        Connector::Pod { name: name.to_string(), port: self.agent_port, table: self.table.clone() }
    }

    async fn ready(&self, name: &str) -> anyhow::Result<(Connector, IpAddr)> {
        let pod = self.settle(name, false).await?;
        if let Phase::Exited(why) = phase(&pod) {
            let init = &pod["status"]["initContainerStatuses"][0]["state"]["terminated"];
            if init["exitCode"] == CANARY_REACHED {
                anyhow::bail!("NetworkPolicy is not enforced for this pod: {why}");
            }
            anyhow::bail!("pod {name} ended while starting: {why}");
        }
        let ip: IpAddr = pod["status"]["podIP"].as_str().unwrap_or_default().parse()?;
        {
            // Kubernetes reuses addresses, so remove the old entry.
            let mut table = self.table.lock().unwrap();
            table.retain(|_, held| *held != ip);
            table.insert(name.to_string(), ip);
        }
        self.pods.ended.lock().unwrap().remove(name);
        let connector = self.connector(name);
        super::wait_healthy(&connector, Duration::from_secs(30)).await?;
        let mut owned = self.owned.lock().unwrap();
        if let Some(served) = owned.get_mut(name) {
            *served = Some(Instant::now());
            self.dead.lock().unwrap().remove(name);
            self.looks.lock().unwrap().remove(name);
        }
        drop(owned);
        Ok((connector, ip))
    }

    async fn unless_stopping<T>(
        &self,
        what: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let mut stop = self.stopping.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => anyhow::bail!("qafas is shutting down"),
            r = what => r,
        }
    }

    /// Makes sure that the cluster enforces the NetworkPolicy, and pulls the base image.
    pub async fn probe_network(&self) -> anyhow::Result<()> {
        let id = format!("{}probe", crate::pool::new_id());
        let name = pod_name(&id);
        let small = proto::SandboxLimits { cpus: 0.1, mem_mib: 64, disk_mib: 0, pids: 0 };
        let main = json!({
            "name": "probe",
            "image": self.cfg.template_image,
            "command": ["sh", "-c", PROBE, "probe", self.pod_ip.to_string()],
            "resources": self.resources(&small),
        });
        let mut pod = self.pod(&id, json!([]), main, json!([]));
        pod["metadata"]["labels"]["qafas.dev/probe"] = json!("true");
        tracing::info!(pod = %name, image = %self.cfg.template_image, "checking that NetworkPolicy is enforced");
        self.claim(&name)?;
        *self.pods.seen.lock().unwrap() = Some(HashSet::new());
        let ran = async {
            self.post(PODS, &pod).await?;
            self.settle(&name, true).await
        }
        .await;
        let seen = self.pods.seen.lock().unwrap().take().unwrap_or_default();
        self.discard(&name).await;
        let ran = ran.map_err(|e| e.context("the NetworkPolicy probe did not run"))?;
        let end = &ran["status"]["containerStatuses"][0]["state"]["terminated"];
        let ip = self.pod_ip;
        match end["exitCode"].as_i64() {
            Some(0) => {
                let open: u32 = end["message"].as_str().and_then(|m| m.trim().parse().ok()).unwrap_or(0);
                if open > 0 {
                    tracing::warn!(
                        tries = open,
                        "NetworkPolicy reached the probe pod late: a new pod is open for that long"
                    );
                }
                tracing::info!("NetworkPolicy is enforced");
                match ran["status"]["podIP"].as_str().and_then(|ip| ip.parse::<IpAddr>().ok()) {
                    Some(own) => anyhow::ensure!(
                        seen.contains(&own),
                        "pod source addresses are rewritten on this cluster: the probe pod is {own}, but the egress \
                         proxy saw connections from {seen:?} only. Per-sandbox egress rules cannot work: turn off \
                         source NAT (masquerade) for traffic between pods"
                    ),
                    None => tracing::warn!("the probe pod reported no address; pod source addresses are not checked"),
                }
                Ok(())
            }
            Some(10) => anyhow::bail!(
                "a sandbox pod cannot reach the egress proxy at {ip}:{}: check that SBX_K8S_POD_IP is this pod's \
                 address and that the NetworkPolicy lets sandbox pods open that port",
                proto::EGRESS_PROXY_PORT
            ),
            Some(20) => anyhow::bail!(
                "NetworkPolicy is not enforced: a sandbox pod reached {ip}:{CANARY_PORT}, which the policy must block. \
                 Install the chart's policies and use a cluster network that enforces them"
            ),
            _ => match phase(&ran) {
                Phase::Exited(why) => anyhow::bail!("the NetworkPolicy probe failed: {why}"),
                other => anyhow::bail!("the NetworkPolicy probe failed: {other:?}"),
            },
        }
    }
}

impl Backend for Kubernetes {
    fn name(&self) -> &'static str {
        "kubernetes"
    }

    fn pool_by_workspace(&self) -> bool {
        false
    }

    fn refuse_workspace(&self, path: &str) -> Option<String> {
        if is_plain(path) && self.mounts.iter().any(|m| under(path, m)) {
            return None;
        }
        Some(format!(
            "{path} is not under a workspace root of this cluster ({}); use a directory under one of them, or add \
             its root to SBX_K8S_WORKSPACE_ROOTS",
            self.k8s.workspace_roots.join(", ")
        ))
    }

    fn refuse_template(&self, source: &proto::SnapshotSource) -> Option<String> {
        self.why_no_template(source)
    }

    fn template_image(&self, row: &proto::SnapshotInfo) -> String {
        self.image_of(row)
    }

    fn check_template<'a>(
        &'a self,
        row: &'a proto::SnapshotInfo,
        sb: &'a Sandbox,
    ) -> BoxFut<'a, anyhow::Result<Option<String>>> {
        Box::pin(self.verify(row, sb))
    }

    fn build_template<'a>(
        &'a self,
        row: &'a proto::SnapshotInfo,
        cancelled: BoxFut<'a, ()>,
    ) -> BoxFut<'a, anyhow::Result<()>> {
        Box::pin(self.build(row, cancelled))
    }

    fn peer_ip(&self, sb: &Sandbox) -> Option<IpAddr> {
        self.table.lock().unwrap().get(&pod_name(&sb.id)).copied()
    }

    fn begin_shutdown(&self) {
        self.stopping.send_replace(true);
    }

    fn create(&self, spec: Spec) -> BoxFut<'_, anyhow::Result<Sandbox>> {
        Box::pin(async move {
            let started = Instant::now();
            let created_at = now_rfc3339();
            let name = pod_name(&spec.id);
            let agent_token = self.agent_token(&spec.id);
            let pod = self.sandbox_pod(&spec, &agent_token);
            if *self.stopping.borrow() {
                anyhow::bail!("qafas is shutting down");
            }
            // Check before any claim: the existing volume belongs to another create or a stopped sandbox.
            anyhow::ensure!(!self.holds(&spec.id), "a sandbox {} already has a volume claim", spec.id);
            self.claim(&name)?;
            let has_claim = self.has_claim(&spec);
            if has_claim {
                self.volumes.lock().unwrap().insert(name.clone());
            }
            let up = async {
                // Do not cancel the POST: the pod can appear after its removal.
                if has_claim {
                    self.post(CLAIMS, &self.work_claim(&spec)?).await?;
                }
                self.post(PODS, &pod).await?;
                self.unless_stopping(self.ready(&name)).await
            };
            let (connector, ip) = match up.await {
                Ok(v) => v,
                Err(e) => {
                    self.discard(&name).await;
                    if self.volumes.lock().unwrap().contains(&name) {
                        if let Err(e) = self.remove_claim(&name).await {
                            tracing::warn!(error = %format!("{e:#}"), claim = %name, "could not remove a claim; the next reconcile tries again");
                        }
                    }
                    return Err(e);
                }
            };
            Ok(Sandbox {
                id: spec.id,
                template: spec.template,
                workspace_path: spec.workspace_path,
                connector,
                agent_token: Some(agent_token),
                peer_ip: Some(ip),
                created_at,
                ready_at: Some(now_rfc3339()),
                boot_ms: started.elapsed().as_millis() as u64,
            })
        })
    }

    fn destroy(&self, sb: &Sandbox) -> BoxFut<'_, anyhow::Result<()>> {
        let name = pod_name(&sb.id);
        Box::pin(async move {
            let pod = self.remove(&name).await;
            let has_claim = self.volumes.lock().unwrap().contains(&name);
            let claim = if has_claim { self.remove_claim(&name).await } else { Ok(()) };
            pod.and(claim)
        })
    }

    fn supports_lifecycle(&self, verb: Verb) -> bool {
        self.persistent() && matches!(verb, Verb::Stop | Verb::Start)
    }

    /// The address stays in the table for late egress events.
    fn stop(&self, sb: &Sandbox) -> BoxFut<'_, anyhow::Result<()>> {
        let name = pod_name(&sb.id);
        Box::pin(async move {
            self.end(&name).await?;
            self.pods.ended.lock().unwrap().insert(name.clone());
            self.owned.lock().unwrap().remove(&name);
            Ok(())
        })
    }

    fn start(&self, sb: &Sandbox) -> BoxFut<'_, anyhow::Result<()>> {
        let sb = sb.clone();
        Box::pin(async move {
            if *self.stopping.borrow() {
                anyhow::bail!("qafas is shutting down");
            }
            let name = pod_name(&sb.id);
            let pod = self.sandbox_pod(&self.recall(&sb).await?, &self.agent_token(&sb.id));
            self.end(&name).await?;
            self.owned.lock().unwrap().insert(name.clone(), None);
            let up = async {
                self.post(PODS, &pod).await?;
                self.unless_stopping(self.ready(&name)).await
            };
            if let Err(e) = up.await {
                self.discard(&name).await;
                return Err(e);
            }
            Ok(())
        })
    }

    fn adopt(&self, rec: &LiveRecord) -> Option<Sandbox> {
        let name = pod_name(&rec.id);
        if !self.volumes.lock().unwrap().contains(&name) {
            return None;
        }
        Some(Sandbox {
            id: rec.id.clone(),
            template: rec.template.clone(),
            workspace_path: rec.workspace_path.clone(),
            connector: self.connector(&name),
            agent_token: Some(self.agent_token(&rec.id)),
            peer_ip: None,
            created_at: rec.created_at.clone(),
            ready_at: None,
            boot_ms: 0,
        })
    }

    fn create_sets_limits(&self) -> bool {
        true
    }

    /// ponytail: no in-place resize, which needs more rights; upgrade: `pods/resize` or a warm pool per size.
    fn can_resize(&self) -> bool {
        false
    }

    fn apply_limits(&self, _sb: &Sandbox, _l: &proto::SandboxLimits) -> BoxFut<'_, anyhow::Result<()>> {
        Box::pin(async { anyhow::bail!("a running pod cannot change size") })
    }

    fn usage(&self, sb: &Sandbox) -> BoxFut<'_, Option<proto::SandboxUsage>> {
        let (conn, token) = (sb.connector.clone(), sb.agent_token.clone());
        Box::pin(async move { super::guest_usage(&conn, token.as_deref()).await })
    }

    fn reconcile(&self) -> BoxFut<'_, ()> {
        Box::pin(async move {
            if let Err(e) = self.reconcile_pods().await {
                tracing::warn!(error = %format!("{e:#}"), "could not reconcile this host's pods and claims");
            }
        })
    }

    /// A running sandbox without its pod has lost it.
    fn alive(&self, sb: &Sandbox) -> BoxFut<'_, bool> {
        let name = pod_name(&sb.id);
        let owned = self.owned.lock().unwrap().contains_key(&name);
        let alive = owned && !self.dead.lock().unwrap().contains_key(&name);
        Box::pin(async move { alive })
    }

    /// Does not wait for the pod to go, because its node can be down.
    fn keep_dead(&self, sb: &Sandbox) -> BoxFut<'_, bool> {
        let name = pod_name(&sb.id);
        Box::pin(async move {
            if !self.volumes.lock().unwrap().contains(&name) {
                return false;
            }
            self.pods.ended.lock().unwrap().insert(name.clone());
            self.owned.lock().unwrap().remove(&name);
            if let Err(e) = self.delete(PODS, &name).await {
                tracing::warn!(error = %format!("{e:#}"), pod = %name, "could not remove a dead pod; the next reconcile tries again");
            }
            true
        })
    }

    fn death(&self, sb: &Sandbox) -> Option<String> {
        self.dead.lock().unwrap().get(&pod_name(&sb.id)).cloned().flatten()
    }

    fn why_gone<'a>(&'a self, sb: &'a Sandbox) -> BoxFut<'a, Option<String>> {
        let name = pod_name(&sb.id);
        Box::pin(async move {
            let look = self.looks.lock().unwrap().entry(name.clone()).or_default().clone();
            let look_up = || async {
                let found = tokio::time::timeout(Duration::from_secs(3), self.look_why(&name)).await;
                found.ok().flatten()
            };
            let why = look.get_or_init(look_up).await.clone();
            if why.is_none() {
                // If it did not die, the next failure asks again.
                let mut looks = self.looks.lock().unwrap();
                if looks.get(&name).is_some_and(|l| Arc::ptr_eq(l, &look)) {
                    looks.remove(&name);
                }
            }
            why
        })
    }
}

impl Kubernetes {
    async fn look_why(&self, name: &str) -> Option<String> {
        let unnamed = || "Error".to_string();
        let started = Instant::now();
        loop {
            if let Some(why) = self.dead.lock().unwrap().get(name).cloned() {
                return Some(why.unwrap_or_else(unnamed));
            }
            match self.call("GET", &format!("{PODS}/{name}"), None).await {
                Ok((404, _)) => return None,
                Ok((200, body)) => {
                    let pod: Value = serde_json::from_slice(&body).ok()?;
                    if !pod["metadata"]["deletionTimestamp"].is_null() {
                        return None;
                    }
                    if matches!(phase(&pod), Phase::Exited(_)) {
                        let why = end_reason(&pod);
                        if !matches!(self.owned.lock().unwrap().get(name), Some(Some(_))) {
                            return None;
                        }
                        self.dead.lock().unwrap().insert(name.to_string(), why.clone());
                        return Some(why.unwrap_or_else(unnamed));
                    }
                }
                _ => {}
            }
            tokio::time::sleep(pace(started)).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const LIMITS: proto::SandboxLimits = proto::SandboxLimits { cpus: 2.0, mem_mib: 2048, disk_mib: 1024, pids: 512 };

    fn config(api: &str) -> Config {
        let mut c = Config::resolve(
            toml::from_str("tiers = [\"vm\"]\n[kubernetes]\nnamespace = \"sbx\"\ncpus = 8.0\nmem_mib = 16384\npod_ip = \"10.42.0.9\"")
                .unwrap(),
        );
        (c.token, c.host_id) = ("dev".into(), "east".into());
        c.template_image = "reg/base:1".into();
        c.kubernetes.as_mut().unwrap().api_url = api.into();
        c
    }

    pub(super) fn backend(change: impl FnOnce(&mut Config)) -> anyhow::Result<Kubernetes> {
        let mut c = config("http://127.0.0.1:1");
        change(&mut c);
        Kubernetes::new(Arc::new(c))
    }

    fn spec(id: &str) -> Spec {
        Spec {
            id: id.into(),
            template: "base".into(),
            workspace_path: "/Users/a/p".into(),
            egress_allow: Vec::new(),
            image: String::new(),
            snapshot: None,
            env: Default::default(),
            pi_session: String::new(),
            limits: LIMITS,
            trust: Default::default(),
        }
    }

    #[test]
    fn the_pod_carries_every_boundary_field() {
        let k = backend(|_| {}).unwrap();
        let p = k.sandbox_pod(&Spec { image: "reg/other:2".into(), ..spec("sbx_ab12") }, "tok");
        assert_eq!(p["metadata"]["name"], "sbx-sbx-ab12");
        assert_eq!(
            p["metadata"]["labels"],
            json!({"qafas.dev/role": "sandbox", "qafas.dev/host": "east", "qafas.dev/sandbox": "sbx_ab12"})
        );
        let s = &p["spec"];
        assert_eq!(s["automountServiceAccountToken"], false);
        assert_eq!(s["enableServiceLinks"], false);
        assert_eq!(s["restartPolicy"], "Never");
        assert_eq!(s["terminationGracePeriodSeconds"], 2);
        assert_eq!((&s["dnsPolicy"], &s["dnsConfig"]), (&json!("None"), &json!({"nameservers": ["127.0.0.1"]})));
        assert_eq!(
            s["securityContext"],
            json!({"runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "runAsNonRoot": true,
                   "seccompProfile": {"type": "RuntimeDefault"}})
        );
        for absent in ["runtimeClassName", "imagePullSecrets", "hostNetwork", "hostPID", "hostIPC"] {
            assert!(s.get(absent).is_none(), "{absent}");
        }
        let (init, main) = (&s["initContainers"][0], &s["containers"][0]);
        for c in [init, main] {
            assert_eq!(
                c["securityContext"],
                json!({"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}})
            );
            let same = json!({"cpu": "2000m", "memory": "2048Mi"});
            assert_eq!(c["resources"], json!({"limits": same, "requests": same}), "no overcommit by default");
        }

        assert_eq!((&init["image"], &main["image"]), (&json!("reg/base:1"), &json!("reg/other:2")));
        let command = init["command"].to_string();
        assert!(command.contains("cp /usr/local/bin/guest-agent /qafas/guest-agent"), "{command}");
        for dir in ["/work/home", "/work/Users", "/work/workspace", "/work/home/agent"] {
            assert!(command.contains(&format!("\"{dir}\"")), "{dir} in {command}");
        }
        assert_eq!(init["command"].as_array().unwrap()[4..7], [json!("10.42.0.9"), json!("3127"), json!("3128")]);
        assert_eq!(init["terminationMessagePolicy"], "FallbackToLogsOnError", "its stderr is the reason we report");
        assert_eq!(main["command"], json!(["/qafas/guest-agent"]));
        assert_eq!(main["workingDir"], "/home/agent");

        let env: HashMap<&str, &str> = main["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["name"].as_str().unwrap(), e["value"].as_str().unwrap()))
            .collect();
        for proxy in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert_eq!(env[proxy], "http://10.42.0.9:3128");
        }
        assert_eq!((env["SBX_ID"], env["SBX_AGENT_TOKEN"], env["HOME"]), ("sbx_ab12", "tok", "/home/agent"));
        assert_eq!(env["SBX_WORKSPACE"], "/Users/a/p");

        let mounts = main["volumeMounts"].as_array().unwrap();
        let at = |path: &str| mounts.iter().find(|m| m["mountPath"] == path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(at("/qafas")["readOnly"], true, "the workload cannot replace its agent");
        assert_eq!((&at("/Users")["name"], &at("/Users")["subPath"]), (&json!("work"), &json!("Users")));
        assert_eq!(mounts.len(), 6, "/home/agent is inside /home: {mounts:?}");
        let vols = s["volumes"].as_array().unwrap();
        let vol = |n: &str| &vols.iter().find(|v| v["name"] == n).unwrap()["emptyDir"];
        assert_eq!((&vol("tmp")["medium"], &vol("shm")["medium"]), (&json!("Memory"), &json!("Memory")));
        assert_eq!(*vol("work"), json!({"sizeLimit": "1024Mi"}));
        for (mem_mib, disk_mib, tmp, shm) in
            [(2048, 1024, "1024Mi", "512Mi"), (512, 512, "256Mi", "128Mi"), (8192, 1024, "1024Mi", "512Mi")]
        {
            let small = Spec { limits: proto::SandboxLimits { mem_mib, disk_mib, ..LIMITS }, ..spec("sbx_1") };
            let p = k.sandbox_pod(&small, "t");
            let size = |n: &str| {
                let v = p["spec"]["volumes"].as_array().unwrap().iter().find(|v| v["name"] == n).unwrap();
                v["emptyDir"]["sizeLimit"].as_str().unwrap().to_string()
            };
            assert_eq!((size("tmp").as_str(), size("shm").as_str()), (tmp, shm), "{mem_mib} MiB");
        }
        assert!(!p.to_string().contains("hostPath"));
    }

    #[test]
    fn configuration_reaches_the_pod_and_bad_values_are_refused() {
        let k = backend(|c| {
            c.vm_runtime = "gvisor".into();
            let k = c.kubernetes.as_mut().unwrap();
            (k.image_pull_secret, k.cpu_request_percent) = ("regcred".into(), 25);
            k.workspace_roots = vec!["/srv/".into(), "/srv/deep".into()];
        })
        .unwrap();
        let p = k.sandbox_pod(&spec("sbx_1"), "t");
        assert_eq!(p["spec"]["runtimeClassName"], "gvisor");
        assert_eq!(p["spec"]["imagePullSecrets"], json!([{"name": "regcred"}]));
        let r = &p["spec"]["containers"][0]["resources"];
        assert_eq!((&r["requests"]["cpu"], &r["limits"]["cpu"]), (&json!("500m"), &json!("2000m")));
        assert_eq!(r["requests"]["memory"], r["limits"]["memory"], "memory is never overcommitted");
        assert_eq!(k.mounts, ["/home/agent", "/srv"]);

        let refused = |f: fn(&mut K8s), want: &str| {
            let e = backend(|c| f(c.kubernetes.as_mut().unwrap())).err().expect(want).to_string();
            assert!(e.contains(want), "{e}");
        };
        refused(|k| k.cpus = 0.0, "SBX_K8S_CPUS");
        refused(|k| k.cpu_request_percent = 0, "SBX_K8S_CPU_REQUEST_PERCENT");
        refused(|k| k.pod_ip = String::new(), "SBX_K8S_POD_IP");
        refused(|k| k.workspace_roots = vec!["/".into()], "SBX_K8S_WORKSPACE_ROOTS");
        refused(|k| k.api_url = String::new(), "SBX_K8S_API_URL");
    }

    #[test]
    fn the_host_id_must_be_a_label_value() {
        for ok in ["a", "east", "eu-1.prod_2", &"a".repeat(63)] {
            check_host_id(ok).unwrap();
        }
        for bad in ["", "East", "-a", "a-", "a b", "a/b", "\u{e9}", &"a".repeat(64)] {
            let e = backend(|c| c.host_id = bad.into()).err().expect(bad).to_string();
            assert!(e.contains("SBX_HOST_ID"), "{e}");
        }
    }

    async fn run_script(tag: &str, script: &str, lose: &str, args: &[String]) -> (Option<i32>, String) {
        let count = std::env::temp_dir().join(format!("sbx-k8s-dials-{}-{tag}", std::process::id()));
        // Some development machines have no `timeout`.
        let script = format!(
            "timeout() {{ shift; n=$(($(cat '{0}')+1)); echo $n >'{0}'; case ' {lose} ' in *\" $n \"*) return 1 ;; esac; \"$@\"; }}\n{script}",
            count.display()
        );
        std::fs::write(&count, "0").unwrap();
        let out = tokio::process::Command::new("sh").args(["-c", &script, "sh"]).args(args).output().await.unwrap();
        std::fs::remove_file(&count).unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    async fn ports() -> (tokio::net::TcpListener, String, String) {
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let port = up.local_addr().unwrap().port().to_string();
        (up, port, down.to_string())
    }

    #[tokio::test]
    async fn the_init_script_passes_only_when_the_canary_alone_stays_unreachable() {
        let (_up, up, down) = ports().await;
        let script = INIT.replace("cp /usr/local/bin/guest-agent /qafas/guest-agent", "true").replace("+10", "+3");
        let dir = std::env::temp_dir().join(format!("sbx-k8s-init-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let args = |canary: &str, proxy: &str| {
            vec!["127.0.0.1".into(), canary.to_string(), proxy.to_string(), dir.display().to_string()]
        };
        let (blocked, no_proxy) = ("NetworkPolicy must block", "cannot reach the egress proxy");
        let cases = [
            ("blocked", "", &down, &up, 0, ""),
            ("open", "", &up, &up, 20, blocked),
            ("none", "", &down, &down, 10, no_proxy),
            ("lost1", "1", &up, &up, 20, blocked),
            ("lost2", "2", &up, &up, 20, blocked),
            ("lost25", "2 5", &up, &up, 20, blocked),
            ("flaky", "1 6", &down, &up, 0, ""),
        ];
        let runs = cases.map(|(tag, lose, canary, proxy, ..)| {
            let (script, args) = (&script, args(canary, proxy));
            async move { run_script(tag, script, lose, &args).await }
        });
        for ((got, err), (tag, .., code, says)) in futures_util::future::join_all(runs).await.into_iter().zip(cases) {
            assert_eq!(got, Some(code), "{tag}: {err}");
            assert!(err.contains(says) && (code != 0 || err.is_empty()), "{tag}: {err}");
        }

        let drops =
            script.replace("try() {", &format!("try() {{ [ \"$1\" = {down} ] && sleep \"${{2:-1}}\" && return 1;"));
        let started = Instant::now();
        assert_eq!(run_script("drops", &drops, "", &args(&down, &up)).await.0, Some(0));
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(1200) && took < Duration::from_millis(2500), "{took:?}");

        let (late, port) = (tokio::net::TcpSocket::new_v4().unwrap(), down);
        late.set_reuseaddr(true).unwrap();
        let args = args(&port, &port);
        let (ran, _listener) = tokio::join!(run_script("late", &script, "", &args), async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            late.bind(format!("127.0.0.1:{port}").parse().unwrap()).unwrap();
            late.listen(1024).unwrap()
        });
        assert_eq!(ran.0, Some(20), "nothing for 1.5 s, then everything: {}", ran.1);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_probe_script_does_not_take_a_lost_dial_for_a_blocked_canary() {
        let (_up, up, down) = ports().await;
        for (tag, lose, canary, proxy, code) in [
            ("p-blocked", "", &down, &up, 0),
            ("p-open", "", &up, &up, 20),
            ("p-none", "", &down, &down, 10),
            ("p-lost", "2 3 4 5", &up, &up, 20),
        ] {
            let script = PROBE
                .replace("3127", canary)
                .replace("3128", proxy)
                .replace("sleep 1", "sleep 0.01")
                .replace("/dev/termination-log", "/dev/null");
            let (got, err) = run_script(tag, &script, lose, &["127.0.0.1".into()]).await;
            assert_eq!(got, Some(code), "{tag}: {err}");
        }
    }

    #[test]
    fn a_workspace_outside_the_roots_is_refused_with_the_roots_named() {
        let k = backend(|_| {}).unwrap();
        for ok in ["/home/agent", "/Users/a/p", "/workspace", "/home/x/y z"] {
            assert_eq!(k.refuse_workspace(ok), None, "{ok}");
        }
        for bad in ["/etc", "/homework", "/home/../etc", "/private/tmp/x", "Users/a", ""] {
            let why = k.refuse_workspace(bad).unwrap_or_else(|| panic!("{bad} was accepted"));
            assert!(why.contains("/home, /Users, /workspace"), "{why}");
        }
    }

    /// The vector comes from Python `hmac.new(b"dev", b"agent:sbx_1", sha256)`.
    #[test]
    fn the_agent_token_is_derived_from_the_worker_token_and_the_id() {
        let k = backend(|_| {}).unwrap();
        assert_eq!(k.agent_token("sbx_1"), "02ec89d270a6a402522682b2a46fabcfaebf54db638c907acbc7edf1d5740785");
        assert_ne!(k.agent_token("sbx_1"), k.agent_token("sbx_2"));
        let other = backend(|c| c.token = "x".into()).unwrap();
        assert_ne!(k.agent_token("sbx_1"), other.agent_token("sbx_1"));
    }

    #[derive(Default)]
    pub(crate) struct Api {
        pub pods: HashMap<String, (Value, usize)>,
        pub claims: HashMap<String, Value>,
        calls: Vec<(String, String, String)>,
        failing_deletes: usize,
        lingers: usize,
        busy: usize,
        node_down: Option<bool>,
        no_claims: bool,
        /// The next pod POST returns 500, with or without a pod made.
        lost_post: Option<&'static str>,
        pub posted_jobs: Vec<Value>,
        pub jobs: HashMap<String, Value>,
        pub job_status: Value,
        pub build_pod: Option<Value>,
        pub build_log: String,
    }

    impl Api {
        pub fn fail_deletes(&mut self, n: usize) {
            self.failing_deletes = n;
        }

        fn count(&self, method: &str) -> usize {
            self.calls.iter().filter(|(m, ..)| m == method).count()
        }

        fn build(&mut self, method: &str, uri: &axum::http::Uri, body: &[u8]) -> Option<(u16, String)> {
            if let Some(name) = uri.path().strip_prefix("/apis/batch/v1/namespaces/bld/jobs") {
                let name = name.trim_start_matches('/');
                return Some(match method {
                    "POST" => {
                        let job: Value = serde_json::from_slice(body).unwrap();
                        self.jobs.insert(job["metadata"]["name"].as_str().unwrap().into(), job.clone());
                        self.posted_jobs.push(job.clone());
                        (201, job.to_string())
                    }
                    "GET" => match self.jobs.get(name) {
                        Some(_) => (200, json!({"status": self.job_status}).to_string()),
                        None => (404, "{}".into()),
                    },
                    "DELETE" => {
                        assert_eq!(uri.query(), Some("propagationPolicy=Background"), "or its pod goes on");
                        self.jobs.remove(name);
                        (200, "{}".into())
                    }
                    other => panic!("unexpected call {other}"),
                });
            }
            let pod = uri.path().strip_prefix("/api/v1/namespaces/bld/pods")?;
            Some(match pod {
                "" => (200, json!({"items": self.build_pod.iter().collect::<Vec<_>>()}).to_string()),
                "/build-1/log" => (200, self.build_log.clone()),
                other => panic!("unexpected pod {other}"),
            })
        }

        fn claim(&mut self, method: &str, name: &str, body: &[u8]) -> (u16, Value) {
            match (method, name) {
                ("POST", "") if self.no_claims => (403, json!({"message": "exceeded quota: disks"})),
                ("POST", "") => {
                    let mut claim: Value = serde_json::from_slice(body).unwrap();
                    claim["metadata"]["creationTimestamp"] = json!("2026-01-01T00:00:00Z");
                    self.claims.insert(claim["metadata"]["name"].as_str().unwrap().into(), claim.clone());
                    (201, claim)
                }
                ("GET", "") => (200, json!({"items": self.claims.values().collect::<Vec<_>>()})),
                ("GET", n) => self.claims.get(n).map_or((404, json!({})), |c| (200, c.clone())),
                ("DELETE", n) => (if self.claims.remove(n).is_some() { 200 } else { 404 }, json!({})),
                other => panic!("unexpected call {other:?}"),
            }
        }
    }

    pub(crate) async fn fake_api(
        post: Option<(u16, &'static str)>,
        status: impl Fn(&Value, usize) -> Value + Send + Sync + 'static,
    ) -> (Kubernetes, Arc<Mutex<Api>>) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let api = Arc::new(Mutex::new(Api::default()));
        let (log, status) = (api.clone(), Arc::new(status));
        let busy = api.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (log, status) = (log.clone(), status.clone());
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let bearer = parts.headers["authorization"].to_str().unwrap().to_string();
                let mut api = log.lock().unwrap();
                api.calls.push((parts.method.to_string(), parts.uri.to_string(), bearer));
                if let Some((code, reply)) = api.build(parts.method.as_str(), &parts.uri, &body) {
                    return (axum::http::StatusCode::from_u16(code).unwrap(), reply);
                }
                let path = parts.uri.path().strip_prefix("/api/v1/namespaces/sbx/").expect("our namespaces only");
                let (what, name) = path.split_once('/').unwrap_or((path, ""));
                let method = parts.method.as_str();
                assert!([PODS, CLAIMS].contains(&what), "{what}");
                let (code, reply) = match (method, name) {
                    ("DELETE", _) if api.failing_deletes > 0 => {
                        api.failing_deletes -= 1;
                        (500, json!({"message": "etcd is slow"}))
                    }
                    _ if what == CLAIMS => api.claim(method, name, &body),
                    ("POST", "") if post.is_some() => {
                        let (code, message) = post.unwrap();
                        (code, json!({"kind": "Status", "message": message}))
                    }
                    ("POST", "") if api.lost_post == Some("quota-409") => {
                        (409, json!({"reason": "Conflict", "message": "the quota was changed"}))
                    }
                    ("POST", "") if api.lost_post == Some("exists") => {
                        (409, json!({"reason": "AlreadyExists", "message": "already exists"}))
                    }
                    ("POST", "") if api.lost_post.is_some() => {
                        let mut pod: Value = serde_json::from_slice(&body).unwrap();
                        let name = pod["metadata"]["name"].as_str().unwrap().to_string();
                        let how = api.lost_post.replace("exists").unwrap();
                        match how {
                            "quota" => api.lost_post = Some("quota-409"),
                            "other" => pod["metadata"]["labels"]["qafas.dev/sandbox"] = json!("sbx_else"),
                            _ => {}
                        }
                        if how != "quota" {
                            api.pods.insert(name, (pod, 0));
                        }
                        (500, json!({"message": "etcd: request timed out"}))
                    }
                    ("POST", "") => {
                        let pod: Value = serde_json::from_slice(&body).unwrap();
                        let name = pod["metadata"]["name"].as_str().unwrap();
                        assert!(!api.pods.contains_key(name), "{name} is still there");
                        api.pods.insert(pod["metadata"]["name"].as_str().unwrap().into(), (pod.clone(), 0));
                        (201, pod)
                    }
                    ("GET", "") => {
                        let with_status = |(pod, reads): &(Value, usize)| {
                            let mut pod = pod.clone();
                            pod["status"] = status(&pod, *reads);
                            pod
                        };
                        (200, json!({"items": api.pods.values().map(with_status).collect::<Vec<_>>()}))
                    }
                    ("GET", n) if api.pods.get(n).is_some_and(|p| p.0["metadata"]["deletionTimestamp"].is_string()) => {
                        api.lingers -= 1;
                        if api.lingers == 0 {
                            api.pods.remove(n);
                        }
                        (200, json!({}))
                    }
                    ("GET", n) => match api.pods.get_mut(n) {
                        Some((pod, reads)) => {
                            *reads += 1;
                            let mut pod = pod.clone();
                            pod["status"] = status(&pod, *reads);
                            (200, pod)
                        }
                        None => (404, json!({})),
                    },
                    ("DELETE", n) if api.pods.contains_key(n) && api.node_down.is_some() => {
                        if parts.uri.query() == Some("gracePeriodSeconds=0") && api.node_down == Some(false) {
                            api.pods.remove(n);
                        }
                        (200, json!({}))
                    }
                    ("DELETE", n) if api.lingers > 0 && api.pods.contains_key(n) => {
                        api.pods.get_mut(n).unwrap().0["metadata"]["deletionTimestamp"] = json!("2026-12-30T00:00:00Z");
                        (200, json!({}))
                    }
                    ("DELETE", n) => (if api.pods.remove(n).is_some() { 200 } else { 404 }, json!({})),
                    other => panic!("unexpected call {other:?}"),
                };
                (axum::http::StatusCode::from_u16(code).unwrap(), reply.to_string())
            }
        });
        let app = app.layer(axum::middleware::from_fn(move |req, next: axum::middleware::Next| {
            let refuse = {
                let mut a = busy.lock().unwrap();
                let refuse = a.busy > 0;
                a.busy = a.busy.saturating_sub(1);
                refuse
            };
            async move {
                match refuse {
                    true => axum::response::IntoResponse::into_response((
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "0")],
                    )),
                    false => next.run(req).await,
                }
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = config(&format!("http://{}", l.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let token = std::env::temp_dir().join(format!("sbx-k8s-token-{}-{n}", std::process::id()));
        std::fs::write(&token, "first\n").unwrap();
        c.kubernetes.as_mut().unwrap().token_file = token.display().to_string();
        let mut k = Kubernetes::new(Arc::new(c)).unwrap();
        k.unschedulable_wait = Duration::from_millis(300);
        (k, api)
    }

    pub(crate) fn running() -> Value {
        json!({"phase": "Running", "podIP": "127.0.0.1"})
    }

    pub(crate) async fn fake_cluster(
        status: impl Fn(&Value, usize) -> Value + Send + Sync + 'static,
    ) -> (Kubernetes, Arc<Mutex<Api>>) {
        fake_cluster_with(status, |k| k.storage_class = "local-path".into(), 200).await
    }

    pub(crate) async fn fake_cluster_with(
        status: impl Fn(&Value, usize) -> Value + Send + Sync + 'static,
        change: impl FnOnce(&mut K8s),
        exec: u16,
    ) -> (Kubernetes, Arc<Mutex<Api>>) {
        let (k, api) = fake_api(None, status).await;
        let mut cfg = (*k.cfg).clone();
        change(cfg.kubernetes.as_mut().unwrap());
        let (agent_port, unschedulable_wait) = (guest_with(exec).await, k.unschedulable_wait);
        let k = Kubernetes { agent_port, cfg: Arc::new(cfg), ..k };
        (Kubernetes { unschedulable_wait, ..restarted(&k) }, api)
    }

    pub(crate) fn restarted(k: &Kubernetes) -> Kubernetes {
        Kubernetes { agent_port: k.agent_port, ..Kubernetes::new(k.cfg.clone()).unwrap() }
    }

    async fn guest() -> u16 {
        guest_with(200).await
    }

    async fn guest_with(exec: u16) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let run = move || async move {
            let body = match exec {
                200 | 299 => {
                    let check = json!({"id": "caps", "class": "boundary", "ok": true, "detail": ""}).to_string();
                    json!({"exit": 0, "stdout": check, "stderr": "", "duration_ms": 1}).to_string()
                }
                _ => "No such file or directory (os error 2)".into(),
            };
            (axum::http::StatusCode::from_u16(exec).unwrap(), body)
        };
        let mounts =
            if exec == 299 { "overlay / overlay ro 0 0\n/dev/a /data ext4 rw 0 0\n" } else { "o / o ro 0 0\n" };
        let app = axum::Router::new()
            .route("/exec", axum::routing::post(run))
            .route("/fs/read", axum::routing::get(move || async move { mounts }))
            .fallback(|| async { "ok" });
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        port
    }

    #[tokio::test]
    async fn a_sandbox_is_created_waited_for_and_destroyed() {
        let (mut k, api) = fake_api(None, |_, reads| match reads {
            1 => json!({"phase": "Pending"}),
            2 => json!({"phase": "Pending", "containerStatuses": [{"state": {"waiting": {"reason": "PodInitializing"}}}]}),
            _ => json!({"phase": "Running", "podIP": "127.0.0.1"}),
        })
        .await;
        k.agent_port = guest().await;
        assert!(k.check().await.unwrap().contains("namespace sbx"));

        let sb = k.create(spec("sbx_ok")).await.unwrap();
        assert_eq!(sb.agent_token, Some(k.agent_token("sbx_ok")));
        assert_eq!(k.peer_ip(&sb), "127.0.0.1".parse().ok());
        assert_eq!(sb.connector.tcp_authority(), Some(format!("127.0.0.1:{}", k.agent_port)));
        assert!(sb.connector.connect().await.is_ok());
        k.reconcile().await;
        assert!(k.alive(&sb).await);

        k.table.lock().unwrap().insert("sbx-sbx-ok".into(), "10.42.0.77".parse().unwrap());
        assert_eq!(sb.connector.tcp_authority(), Some(format!("10.42.0.77:{}", k.agent_port)));
        assert_eq!(k.peer_ip(&sb), "10.42.0.77".parse().ok());

        std::fs::write(&k.k8s.token_file, "second").unwrap();
        k.destroy(&sb).await.unwrap();
        k.destroy(&sb).await.unwrap();
        assert!(k.peer_ip(&sb).is_none() && sb.connector.connect().await.is_err());
        let api = api.lock().unwrap();
        assert_eq!(api.calls.first().unwrap().2, "Bearer first");
        assert_eq!(api.calls.last().unwrap().2, "Bearer second", "a rotated token is picked up");
    }

    #[tokio::test]
    async fn a_failed_create_says_why_and_leaves_no_pod() {
        let waiting = |reason: &str, message: &str| {
            json!({"phase": "Pending", "initContainerStatuses":
                   [{"name": "init", "image": "reg/base:1", "state": {"waiting": {"reason": reason, "message": message}}}]})
        };
        let pull = waiting("ErrImagePull", "manifest unknown");
        let full = json!({"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False",
                          "reason": "Unschedulable", "message": "0/1 nodes are available: 1 Insufficient memory."}]});
        let crashed = json!({"phase": "Failed", "initContainerStatuses":
                   [{"name": "init", "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]});
        let init_exit = |code: i64, message: &str| {
            json!({"phase": "Failed", "initContainerStatuses":
                   [{"name": "init", "state": {"terminated": {"exitCode": code, "reason": "Error", "message": message}}}],
                   "containerStatuses": [{"name": "sandbox", "state": {"waiting": {"reason": "PodInitializing"}}}]})
        };
        let open = init_exit(20, "reached 10.42.0.9:3127, which the NetworkPolicy must block\n");
        let no_proxy = init_exit(10, "cannot reach the egress proxy at 10.42.0.9:3128\n");
        let evicted = json!({"phase": "Failed", "reason": "Evicted", "message": "low on disk"});
        for (status, want) in [
            (pull, "cannot pull image reg/base:1: ErrImagePull: manifest unknown"),
            (full, "Insufficient memory"),
            (crashed, "init exited 1 Error"),
            (open, "NetworkPolicy is not enforced for this pod: init exited 20 Error reached 10.42.0.9:3127"),
            (no_proxy, "init exited 10 Error cannot reach the egress proxy"),
            (evicted, "Evicted: low on disk"),
        ] {
            let (k, api) = fake_api(None, move |_, _| status.clone()).await;
            let e = format!("{:#}", k.create(spec("sbx_no")).await.unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
            assert!(api.lock().unwrap().pods.is_empty(), "{want}: its pod is removed");
        }
        let quota = "pods \"sbx-sbx-no\" is forbidden: exceeded quota: sandboxes";
        let (k, _) = fake_api(Some((403, quota)), |_, _| Value::Null).await;
        let e = k.create(spec("sbx_no")).await.unwrap_err().to_string();
        assert!(e.contains("403") && e.contains("exceeded quota"), "{e}");
    }

    #[tokio::test]
    async fn shutdown_ends_a_create_that_is_still_waiting() {
        let (k, api) = fake_api(None, |_, _| json!({"phase": "Pending"})).await;
        let k = Arc::new(k);
        let waiting = tokio::spawn({
            let k = k.clone();
            async move { k.create(spec("sbx_wait")).await }
        });
        while api.lock().unwrap().pods.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        k.begin_shutdown();
        let e = tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap().unwrap_err();
        assert!(e.to_string().contains("shutting down"), "{e}");
        assert!(api.lock().unwrap().pods.is_empty());
    }

    #[tokio::test]
    async fn the_network_probe_decides_by_its_exit_code() {
        for (code, want) in [
            (0, ""),
            (10, "cannot reach the egress proxy"),
            (20, "NetworkPolicy is not enforced"),
            (127, "probe exited 127"),
        ] {
            let (k, api) = fake_api(None, move |pod, reads| {
                assert_eq!(pod["metadata"]["labels"]["qafas.dev/probe"], "true");
                assert_eq!(pod["metadata"]["labels"]["qafas.dev/role"], "sandbox", "the policies must select it");
                assert_eq!(pod["spec"]["containers"][0]["command"][4], "10.42.0.9");
                if reads == 1 {
                    return json!({"phase": "Running", "podIP": "10.42.0.50"});
                }
                json!({"phase": if code == 0 { "Succeeded" } else { "Failed" }, "containerStatuses":
                       [{"name": "probe", "state": {"terminated": {"exitCode": code, "message": "0\n"}}}]})
            })
            .await;
            match k.probe_network().await {
                Ok(()) => assert_eq!(code, 0),
                Err(e) => assert!(code != 0 && e.to_string().contains(want), "{code}: {e:#}"),
            }
            assert!(api.lock().unwrap().pods.is_empty(), "{code}: the probe is removed");
        }
    }

    #[tokio::test]
    async fn the_network_probe_must_be_seen_at_its_own_address() {
        for (own, passes) in [("127.0.0.1", true), ("10.42.0.50", false)] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = l.local_addr().unwrap();
            let (k, _) = fake_api(None, move |_, reads| match reads {
                1 => {
                    std::net::TcpStream::connect(proxy).unwrap();
                    json!({"phase": "Running", "podIP": own})
                }
                _ => json!({"phase": "Succeeded", "podIP": own, "containerStatuses":
                            [{"name": "probe", "state": {"terminated": {"exitCode": 0, "message": "0\n"}}}]}),
            })
            .await;
            let policy = crate::proxy::Policy::from_policy(&Default::default());
            let mut ctx = crate::proxy::ProxyCtx::new(policy, "h".into(), "t".into());
            ctx.pods = Some(k.pods.clone());
            tokio::spawn(crate::proxy::serve(l, Arc::new(ctx)));
            match k.probe_network().await {
                Ok(()) => assert!(passes),
                Err(e) => {
                    let e = format!("{e:#}");
                    assert!(!passes && e.contains("source addresses are rewritten") && e.contains("127.0.0.1"), "{e}");
                }
            }
            assert!(k.pods.seen.lock().unwrap().is_none(), "recorded only while the probe runs");
        }
    }

    #[tokio::test]
    async fn a_pod_nobody_owns_is_removed_and_a_failed_delete_is_tried_again() {
        let (mut k, api) = fake_api(None, |_, _| json!({"phase": "Running", "podIP": "127.0.0.1"})).await;
        k.agent_port = guest().await;
        for id in ["sbx_old1", "sbx_old2"] {
            k.post(PODS, &k.sandbox_pod(&spec(id), "t")).await.unwrap();
        }
        let sb = k.create(spec("sbx_mine")).await.unwrap();
        k.claim("sbx-sbx-booting").unwrap();
        k.post(PODS, &k.sandbox_pod(&spec("sbx_booting"), "t")).await.unwrap();
        k.reconcile_pods().await.unwrap();
        let names = || {
            let mut n: Vec<String> = api.lock().unwrap().pods.keys().cloned().collect();
            n.sort();
            n
        };
        assert_eq!(names(), ["sbx-sbx-booting", "sbx-sbx-mine"], "a live pod and one still in its create stay");
        let list = api.lock().unwrap().calls.iter().find(|(m, u, _)| m == "GET" && u.contains('?')).unwrap().1.clone();
        assert!(list.ends_with("?labelSelector=qafas.dev/role%3Dsandbox,qafas.dev/host%3Deast"), "{list}");

        api.lock().unwrap().failing_deletes = 4;
        assert!(k.destroy(&sb).await.is_err());
        k.reconcile().await;
        assert_eq!(names(), ["sbx-sbx-booting", "sbx-sbx-mine"], "failed twice");
        k.reconcile().await;
        assert_eq!(names(), ["sbx-sbx-booting"]);
    }

    #[tokio::test]
    async fn one_list_tells_which_sandboxes_died() {
        let state = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let s = state.clone();
        let (mut k, api) = fake_api(None, move |pod, _| {
            let up = json!({"phase": "Running", "podIP": "127.0.0.1"});
            s.lock().unwrap().get(pod["metadata"]["name"].as_str().unwrap()).cloned().unwrap_or(up)
        })
        .await;
        k.agent_port = guest().await;
        let mut sbs = Vec::new();
        for id in ["sbx_ok", "sbx_gone", "sbx_evicted", "sbx_oom"] {
            sbs.push(k.create(spec(id)).await.unwrap());
        }
        let gets = |api: &Mutex<Api>| api.lock().unwrap().count("GET");
        let before = gets(&api);
        api.lock().unwrap().pods.remove("sbx-sbx-gone");
        state.lock().unwrap().insert(
            "sbx-sbx-evicted".into(),
            json!({"phase": "Failed", "reason": "Evicted",
            "containerStatuses": [{"name": "sandbox", "state": {"terminated": {"exitCode": 137, "reason": "Error"}}}]}),
        );
        state.lock().unwrap().insert("sbx-sbx-oom".into(), json!({"phase": "Failed",
            "containerStatuses": [{"name": "sandbox", "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]}));
        k.reconcile().await;
        let alive = |k: &Kubernetes, sbs: &[Sandbox]| {
            let all: Vec<_> =
                sbs.iter().map(|sb| futures_util::FutureExt::now_or_never(k.alive(sb)).unwrap()).collect();
            all
        };
        assert_eq!(alive(&k, &sbs), [true, false, false, false]);
        let why: Vec<_> = sbs.iter().map(|sb| k.death(sb)).collect();
        assert_eq!(why, [None, None, Some("Evicted".to_string()), Some("OOMKilled".to_string())]);
        assert_eq!(gets(&api), before + 1);

        k.k8s.token_file = "/nonexistent".into();
        k.reconcile().await;
        assert_eq!(alive(&k, &sbs), [true; 4], "an API that cannot be asked kills nothing");
    }

    fn names<T>(of: &HashMap<String, T>) -> Vec<String> {
        let mut n: Vec<String> = of.keys().cloned().collect();
        n.sort();
        n
    }

    #[tokio::test]
    async fn a_sandbox_keeps_its_claim_across_stop_and_start_and_loses_it_on_destroy() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(Spec { image: "reg/other:2".into(), ..spec("sbx_1") }).await.unwrap();
        let first = {
            let a = api.lock().unwrap();
            let claim = &a.claims["sbx-sbx-1"];
            assert_eq!(
                claim["spec"],
                json!({"storageClassName": "local-path", "accessModes": ["ReadWriteOnce"],
                                             "resources": {"requests": {"storage": "1024Mi"}}})
            );
            let pod = a.pods["sbx-sbx-1"].0.clone();
            assert_eq!(claim["metadata"]["labels"], pod["metadata"]["labels"]);
            let work = pod["spec"]["volumes"].as_array().unwrap().iter().find(|v| v["name"] == "work").unwrap().clone();
            assert_eq!(work, json!({"name": "work", "persistentVolumeClaim": {"claimName": "sbx-sbx-1"}}));
            assert_eq!(pod["spec"]["securityContext"]["fsGroupChangePolicy"], "OnRootMismatch");
            pod
        };

        let old: IpAddr = "10.42.0.77".parse().unwrap();
        k.table.lock().unwrap().insert("sbx-sbx-1".into(), old);
        api.lock().unwrap().lingers = 2;
        k.stop(&sb).await.unwrap();
        assert!(api.lock().unwrap().pods.is_empty(), "a stop ends when the pod is gone");
        assert_eq!(k.peer_ip(&sb), Some(old), "for its last egress events");
        k.reconcile().await;
        assert!(k.dead.lock().unwrap().is_empty(), "a stopped sandbox is not a dead one");
        assert!(!k.pods.table.lock().unwrap().is_empty() && k.pods.ended.lock().unwrap().contains("sbx-sbx-1"));
        assert_eq!(names(&api.lock().unwrap().claims), ["sbx-sbx-1"]);

        k.dead.lock().unwrap().insert("sbx-sbx-1".into(), None);
        k.start(&sb).await.unwrap();
        assert!(k.alive(&sb).await, "whatever a list made during the stop said");
        assert!(k.pods.ended.lock().unwrap().is_empty());
        assert_eq!(api.lock().unwrap().pods["sbx-sbx-1"].0, first, "the same pod on the same claim");
        assert_eq!(k.peer_ip(&sb), "127.0.0.1".parse().ok());
        assert!(sb.connector.connect().await.is_ok());

        k.destroy(&sb).await.unwrap();
        let a = api.lock().unwrap();
        assert!(a.pods.is_empty() && a.claims.is_empty());
    }

    #[tokio::test]
    async fn a_start_replaces_a_pod_left_behind_and_a_failed_one_keeps_the_claim() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(spec("sbx_1")).await.unwrap();
        k.stop(&sb).await.unwrap();
        k.post(PODS, &k.sandbox_pod(&spec("sbx_1"), "stale")).await.unwrap();
        k.start(&sb).await.unwrap();
        assert!(!api.lock().unwrap().pods["sbx-sbx-1"].0.to_string().contains("stale"));

        k.stop(&sb).await.unwrap();
        k.begin_shutdown();
        assert!(k.start(&sb).await.unwrap_err().to_string().contains("shutting down"));
        k.stopping.send_replace(false);
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let dead = Kubernetes { agent_port: port, ..restarted(&k) };
        dead.volumes.lock().unwrap().insert("sbx-sbx-1".into());
        let starting = async {
            tokio::join!(dead.start(&sb), async {
                while api.lock().unwrap().pods.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                dead.begin_shutdown();
            })
        };
        let (failed, ()) = tokio::time::timeout(Duration::from_secs(5), starting).await.unwrap();
        assert!(failed.is_err());
        {
            let a = api.lock().unwrap();
            assert_eq!((a.pods.len(), names(&a.claims)), (0, vec!["sbx-sbx-1".to_string()]));
        }
        api.lock().unwrap().claims.clear();
        let e = k.start(&sb).await.unwrap_err().to_string();
        assert!(e.contains("volume claim sbx-sbx-1: 404"), "{e}");
    }

    #[tokio::test]
    async fn a_failed_create_leaves_no_claim_and_a_scan_never_has_one() {
        let (mut k, api) = fake_api(None, |_, _| json!({"phase": "Failed", "reason": "Evicted"})).await;
        k.k8s.storage_class = "local-path".into();
        assert!(k.create(spec("sbx_no")).await.is_err());
        api.lock().unwrap().no_claims = true;
        let e = k.create(spec("sbx_no")).await.unwrap_err().to_string();
        assert!(e.contains("exceeded quota: disks"), "{e}");
        {
            let a = api.lock().unwrap();
            assert!(a.pods.is_empty() && a.claims.is_empty());
            assert!(a.calls.iter().any(|(m, u, _)| m == "DELETE" && u.ends_with("/persistentvolumeclaims/sbx-sbx-no")));
        }
        let scan = k.sandbox_pod(&Spec { template: String::new(), ..spec("sbx_scan") }, "t").to_string();
        assert!(scan.contains(r#"{"emptyDir":{"sizeLimit":"1024Mi"},"name":"work"}"#), "{scan}");
    }

    #[tokio::test]
    async fn a_claim_nobody_owns_is_removed_and_a_stopped_sandboxs_is_not() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(spec("sbx_stopped")).await.unwrap();
        k.stop(&sb).await.unwrap();
        let live = k.create(spec("sbx_live")).await.unwrap();
        k.post(CLAIMS, &k.work_claim(&spec("sbx_orphan")).unwrap()).await.unwrap();
        k.reconcile_pods().await.unwrap();
        assert_eq!(names(&api.lock().unwrap().claims), ["sbx-sbx-live", "sbx-sbx-stopped"]);

        api.lock().unwrap().failing_deletes = 4;
        assert!(k.destroy(&live).await.is_err());
        assert_eq!(api.lock().unwrap().claims.len(), 2);
        k.reconcile_pods().await.unwrap();
        assert_eq!(names(&api.lock().unwrap().claims), ["sbx-sbx-stopped"], "a failed delete is tried again");

        let next = restarted(&k);
        assert_eq!(next.claims(&[record(&sb)]).await.unwrap(), HashSet::from(["sbx-sbx-stopped".to_string()]));
        next.reconcile_pods().await.unwrap();
        assert!(api.lock().unwrap().claims.is_empty(), "no record held it");
    }

    #[tokio::test]
    async fn a_young_claim_and_one_whose_record_can_be_missing_are_kept() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        for id in ["sbx_old", "sbx_young"] {
            k.post(CLAIMS, &k.work_claim(&spec(id)).unwrap()).await.unwrap();
        }
        let now = crate::events::rfc3339_millis(crate::events::now_ms() - 60_000);
        let now = format!("{}Z", now.split('.').next().unwrap());
        api.lock().unwrap().claims.get_mut("sbx-sbx-young").unwrap()["metadata"]["creationTimestamp"] = json!(now);
        k.records_missing.store(true, Ordering::Relaxed);
        k.reconcile_pods().await.unwrap();
        assert_eq!(api.lock().unwrap().claims.len(), 2);
        k.records_missing.store(false, Ordering::Relaxed);
        k.reconcile_pods().await.unwrap();
        assert_eq!(names(&api.lock().unwrap().claims), ["sbx-sbx-young"]);

        for (ts, want) in [("1970-01-01T00:00:00Z", Some(0)), ("2024-02-29T12:34:56Z", Some(1_709_210_096))] {
            assert_eq!(unix_secs(ts), want);
        }
        assert_eq!((unix_secs("yesterday"), unix_secs("2024-02-29")), (None, None));
        assert!(!old_enough(&json!({"metadata": {}}), i64::MAX));
    }

    #[tokio::test]
    async fn a_pod_on_a_dead_node_is_forced_away_or_named() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(spec("sbx_1")).await.unwrap();
        api.lock().unwrap().node_down = Some(false);
        k.start(&sb).await.unwrap();
        api.lock().unwrap().node_down = Some(true);
        let e = k.start(&sb).await.unwrap_err().to_string();
        assert!(e.contains("pod sbx-sbx-1 is stuck on a node that does not answer"), "{e}");
        assert_eq!(api.lock().unwrap().claims.len(), 1, "its files stay");
    }

    #[tokio::test]
    async fn a_409_after_a_lost_reply_counts_only_for_the_pod_that_we_made() {
        for (how, want) in [("ours", ""), ("other", "already exists"), ("quota", "the quota was changed")] {
            let (k, api) = fake_cluster(|_, _| running()).await;
            api.lock().unwrap().lost_post = Some(how);
            match k.create(spec("sbx_1")).await {
                Ok(_) => assert_eq!(want, ""),
                Err(e) => assert!(!want.is_empty() && e.to_string().contains(want), "{how}: {e:#}"),
            }
            assert_eq!(api.lock().unwrap().pods.len(), usize::from(how != "quota"), "{how}: not ours to remove");
        }
    }

    #[tokio::test]
    async fn failed_calls_share_one_look_at_the_pod() {
        let dead = Arc::new(AtomicBool::new(false));
        let d = dead.clone();
        let (k, api) = fake_cluster(move |_, _| match d.load(Ordering::SeqCst) {
            true => json!({"phase": "Failed", "reason": "Evicted"}),
            false => running(),
        })
        .await;
        let sb = k.create(spec("sbx_1")).await.unwrap();
        let gets = || api.lock().unwrap().count("GET");
        let before = gets();
        let all = futures_util::future::join_all((0..50).map(|_| k.why_gone(&sb)));
        let (found, ()) = tokio::join!(all, async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            dead.store(true, Ordering::SeqCst);
        });
        assert!(found.iter().all(|w| w.as_deref() == Some("Evicted")), "{found:?}");
        let asked = gets() - before;
        assert!((2..=6).contains(&asked), "{asked} GETs for 50 callers");
        assert_eq!(k.why_gone(&sb).await.as_deref(), Some("Evicted"));
        assert_eq!(gets() - before, asked, "kept for this pod's life");

        dead.store(false, Ordering::SeqCst);
        k.start(&sb).await.unwrap();
        assert!(k.looks.lock().unwrap().is_empty() && k.why_gone(&sb).await.is_none(), "a new pod, a new life");
        assert!(k.looks.lock().unwrap().is_empty(), "no answer is not kept");
    }

    #[tokio::test]
    async fn the_claim_of_a_corrupt_record_is_kept() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        for id in ["sbx_bad", "sbx_orphan"] {
            k.post(CLAIMS, &k.work_claim(&spec(id)).unwrap()).await.unwrap();
        }
        k.keep_claims(&["sbx_bad".to_string()].into());
        k.reconcile_pods().await.unwrap();
        assert_eq!(names(&api.lock().unwrap().claims), ["sbx-sbx-bad"]);
    }

    #[tokio::test]
    async fn a_busy_api_server_is_asked_again() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        api.lock().unwrap().busy = 1;
        let sb = k.create(spec("sbx_1")).await.unwrap();
        api.lock().unwrap().busy = 1;
        k.reconcile_pods().await.unwrap();
        api.lock().unwrap().failing_deletes = 1;
        k.destroy(&sb).await.unwrap();
        assert!(api.lock().unwrap().pods.is_empty() && api.lock().unwrap().claims.is_empty());
    }

    fn record(sb: &Sandbox) -> LiveRecord {
        serde_json::from_value(json!({
            "id": sb.id, "name": "", "template": sb.template, "isolation": "vm", "backend": "kubernetes",
            "workspace_path": "/w", "created_ms": 1, "created_at": "", "state": "stopped", "state_changed_ms": 1,
            "auto_stop_secs": null, "auto_archive_secs": null, "auto_delete_secs": null, "max_age_secs": null,
            "ttl_secs": 1, "last_activity_ms": 1, "peer_ip": null,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_claim_whose_memory_was_changed_is_refused_and_kept() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(Spec { image: "reg/other:2".into(), template: "t".into(), ..spec("sbx_1") }).await.unwrap();
        k.stop(&sb).await.unwrap();
        let good = api.lock().unwrap().claims["sbx-sbx-1"]["metadata"]["annotations"].clone();
        let evil = good[KEPT].as_str().unwrap().replace("reg/other:2", "evil:1");
        let other = k.work_claim(&spec("sbx_2")).unwrap()["metadata"]["annotations"].clone();
        let records = [record(&sb)];
        for (bad, want) in [
            (json!({KEPT: evil, KEPT_MAC: good[KEPT_MAC]}), "was changed"),
            (json!({KEPT: good[KEPT]}), "has no qafas.dev/pod-mac"),
            (json!({KEPT: good[KEPT], KEPT_MAC: "?"}), "was changed"),
            (json!({}), "has no qafas.dev/pod annotation"),
            (other, "was changed"),
        ] {
            api.lock().unwrap().claims.get_mut("sbx-sbx-1").unwrap()["metadata"]["annotations"] = bad;
            let e = k.start(&sb).await.unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
            assert!(api.lock().unwrap().pods.is_empty());
            let next = restarted(&k);
            assert!(next.claims(&records).await.unwrap().is_empty() && next.holds("sbx_1"), "{want}");
            next.reconcile_pods().await.unwrap();
            assert_eq!(api.lock().unwrap().claims.len(), 1, "{want}: the files stay");
        }
        api.lock().unwrap().claims.get_mut("sbx-sbx-1").unwrap()["metadata"]["annotations"] = good;
        assert_eq!(restarted(&k).claims(&records).await.unwrap().len(), 1);

        let mut cfg = (*k.cfg).clone();
        cfg.max_limits = proto::SandboxLimits { cpus: 1.0, mem_mib: 512, disk_mib: 256, pids: 64 };
        cfg.template_image = "reg/base:9".into();
        let small = Kubernetes { cfg: Arc::new(cfg), ..restarted(&k) };
        let again = small.recall(&sb).await.unwrap();
        assert_eq!((again.image.as_str(), again.limits), ("reg/other:2", small.cfg.max_limits));

        let base = k.create(spec("sbx_base")).await.unwrap();
        let tool = k.create(Spec { image: "golang:1".into(), ..spec("sbx_tool") }).await.unwrap();
        assert_eq!(
            small.sandbox_pod(&small.recall(&base).await.unwrap(), "t")["spec"]["containers"][0]["image"],
            "reg/base:9"
        );
        assert_eq!(small.recall(&tool).await.unwrap().image, "golang:1");
    }

    #[tokio::test]
    async fn a_create_never_touches_the_claim_of_a_stopped_sandbox() {
        let (k, api) = fake_cluster(|_, _| running()).await;
        let sb = k.create(spec("sbx_1")).await.unwrap();
        k.stop(&sb).await.unwrap();
        let e = k.create(spec("sbx_1")).await.unwrap_err().to_string();
        assert!(e.contains("already has a volume claim"), "{e}");
        assert!(k.holds("sbx_1") && api.lock().unwrap().pods.is_empty());
        k.reconcile_pods().await.unwrap();
        k.start(&sb).await.unwrap();
    }

    #[test]
    fn the_image_cannot_decide_what_the_agent_reads() {
        let k = backend(|_| {}).unwrap();
        let p = k.sandbox_pod(&Spec { image: "evil:1".into(), ..spec("sbx_1") }, "tok");
        let env = p["spec"]["containers"][0]["env"].as_array().unwrap();
        for (name, want) in [
            ("SBX_NO_SECCOMP", "0"),
            ("SBX_SCRATCH", ""),
            ("SBX_BOOT_FD", ""),
            ("SBX_CA_SPKI", ""),
            ("TMPDIR", "/tmp"),
            ("HTTPS_PROXY", "http://10.42.0.9:3128"),
            ("NO_PROXY", "127.0.0.1,localhost"),
        ] {
            let set: Vec<_> = env.iter().filter(|e| e["name"] == name).map(|e| e["value"].as_str().unwrap()).collect();
            assert_eq!(set, [want], "{name}");
        }
    }

    #[tokio::test]
    async fn the_init_script_replaces_what_the_workload_left_in_a_directorys_place() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("sbx-k8s-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (work, outside) = (root.join("work"), root.join("outside"));
        std::fs::create_dir_all(work.join("home/kept")).unwrap();
        std::fs::create_dir_all(outside.join("inner")).unwrap();
        std::fs::write(outside.join("inner/file"), "mine").unwrap();
        std::fs::write(work.join("home/kept/file"), "x").unwrap();
        std::fs::write(work.join("file"), "x").unwrap();
        symlink("/nonexistent/x", work.join("dangling")).unwrap();
        symlink("/etc", work.join("etc")).unwrap();
        symlink(&outside, work.join("out")).unwrap();
        std::fs::create_dir(work.join("closed")).unwrap();
        std::fs::set_permissions(work.join("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();

        let dirs =
            ["home", "home/kept", "home/agent", "file", "dangling", "etc", "out", "out/inner", "closed", "closed/x"];
        let (_up, up, down) = ports().await;
        let script = INIT.replace("cp /usr/local/bin/guest-agent /qafas/guest-agent", "true");
        let mut args = vec!["127.0.0.1".to_string(), down, up];
        args.extend(dirs.iter().map(|d| work.join(d).display().to_string()));
        assert_eq!(run_script("dirs", &script, "", &args).await, (Some(0), String::new()));
        for d in dirs {
            assert!(std::fs::symlink_metadata(work.join(d)).unwrap().is_dir(), "{d}");
        }
        assert_eq!(std::fs::read_to_string(work.join("home/kept/file")).unwrap(), "x");
        assert_eq!(std::fs::read_to_string(outside.join("inner/file")).unwrap(), "mine");
        assert_eq!(std::fs::read_dir(work.join("out/inner")).unwrap().count(), 0);
        std::fs::remove_dir_all(&root).unwrap();

        let parents = with_parents(["/home", "/srv/a b/c", "/home/agent"].into_iter());
        assert_eq!(parents, ["/work/home", "/work/srv", "/work/srv/a b", "/work/srv/a b/c", "/work/home/agent"]);
    }

    #[tokio::test]
    async fn without_a_storage_class_there_is_no_stop_and_no_claim_call() {
        let (mut k, api) = fake_api(None, |_, _| running()).await;
        k.agent_port = guest().await;
        for verb in [Verb::Stop, Verb::Start, Verb::Pause, Verb::Resume, Verb::Archive] {
            assert!(!k.supports_lifecycle(verb), "{verb:?}");
        }
        let sb = k.create(spec("sbx_1")).await.unwrap();
        k.reconcile_pods().await.unwrap();
        assert!(k.claims(&[]).await.unwrap().is_empty());
        k.destroy(&sb).await.unwrap();
        assert!(!api.lock().unwrap().calls.iter().any(|(_, u, _)| u.contains(CLAIMS)));

        k.k8s.storage_class = "local-path".into();
        let can: Vec<_> = [Verb::Stop, Verb::Start, Verb::Pause, Verb::Resume, Verb::Archive]
            .into_iter()
            .filter(|v| k.supports_lifecycle(*v))
            .collect();
        assert_eq!(can, [Verb::Stop, Verb::Start]);
    }

    #[tokio::test]
    async fn a_name_that_is_taken_is_not_deleted() {
        let (k, api) = fake_api(Some((409, "pods \"sbx-sbx-1\" already exists")), |_, _| Value::Null).await;
        api.lock().unwrap().pods.insert("sbx-sbx-1".into(), (json!({"metadata": {"name": "sbx-sbx-1"}}), 0));
        let e = k.create(spec("sbx_1")).await.unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        k.claim("sbx-sbx-2").unwrap();
        assert!(k.create(spec("sbx_2")).await.is_err(), "nor one of our own");
        let api = api.lock().unwrap();
        assert_eq!((api.pods.len(), api.count("DELETE")), (1, 0));
        assert!(k.owned.lock().unwrap().contains_key("sbx-sbx-2"));
    }

    #[tokio::test]
    async fn a_reused_address_belongs_to_the_new_pod_alone() {
        let (mut k, _) = fake_api(None, |_, _| json!({"phase": "Running", "podIP": "127.0.0.1"})).await;
        k.agent_port = guest().await;
        let old = k.create(spec("sbx_old")).await.unwrap();
        let new = k.create(spec("sbx_new")).await.unwrap();
        assert_eq!((k.peer_ip(&old), k.peer_ip(&new)), (None, "127.0.0.1".parse().ok()));
    }

    #[tokio::test]
    async fn the_proxy_is_told_its_own_pod_and_the_api_server() {
        let k = backend(|c| c.kubernetes.as_mut().unwrap().api_url = "http://[2600:1f00::1]:6443".into()).unwrap();
        let ips = k.own_addresses().await.unwrap();
        assert_eq!(ips[..2], ["10.42.0.9".parse::<IpAddr>().unwrap(), "2600:1f00::1".parse().unwrap()]);
    }

    #[test]
    fn a_worker_token_that_could_be_guessed_is_refused() {
        for bad in ["dev", "", &"a".repeat(31)] {
            assert!(check_worker_token(bad).unwrap_err().to_string().contains("SBX_TOKEN"));
        }
        check_worker_token(&"a".repeat(32)).unwrap();
    }
}
