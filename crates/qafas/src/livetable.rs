//! The persisted sandbox table: one `<state_dir>/sandboxes/<id>.json` per live
//! sandbox, written at every state change.
//!
//! Everything else about a sandbox lives in memory, which is why a `stopped` or
//! `archived` microVM — whose whole purpose is surviving time — used to be swept
//! by the next daemon start. With the
//! table, start re-adopts them and the sweep only reaps what has no owner.
//!
//! Never store the agent token here, because a record is a plain file.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use proto::{Isolation, SandboxState};
use serde::{Deserialize, Serialize};

use crate::api::Live;
use crate::config::Config;

/// What `api::Live` needs to be rebuilt at the next start. Every field is
/// either a client's request or a clock; nothing here is a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub template: String,
    pub isolation: Isolation,
    /// `Backend::name()`, so the plan can tell a microVM from a container.
    pub backend: String,
    pub workspace_path: String,
    #[serde(default)]
    pub pi_session: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub created_ms: i64,
    pub created_at: String,
    pub state: SandboxState,
    pub state_changed_ms: i64,
    pub auto_stop_secs: Option<u64>,
    pub auto_archive_secs: Option<u64>,
    pub auto_delete_secs: Option<u64>,
    pub max_age_secs: Option<u64>,
    pub ttl_secs: u64,
    /// design: written at state changes only, not on every request — so after
    /// a restart idleness restarts from now. The timer that matters for a
    /// stopped sandbox (`auto_delete`) counts from `state_changed_ms`, which is
    /// exact. Persist it per request only if idle accounting has to survive too.
    pub last_activity_ms: i64,
    /// The guest address, which is also its /30 slot (`slot_of`).
    pub peer_ip: Option<IpAddr>,
    /// v4d. Set only by `api::shutdown`, on a sandbox it stopped because the
    /// daemon was going down: the next start restores it instead of leaving it
    /// stopped. Never derived from a `Live`, so every other write clears it and
    /// a sandbox the client stopped on purpose stays stopped.
    #[serde(default)]
    pub resume_on_start: bool,
    /// v5 §3a. So a re-adopted sandbox comes back under the ceilings it was
    /// created with. Absent in a record a pre-v5 daemon wrote: that sandbox was
    /// running the default size, which is what `adopt` then gives it.
    #[serde(default)]
    pub size: String,
    #[serde(default)]
    pub limits: Option<proto::SandboxLimits>,
    /// What the shared egress proxies hold a re-adopted sandbox to. A record
    /// written before they were kept comes back with no extra names and as
    /// untrusted: fail closed, until the sandbox is recreated.
    #[serde(default)]
    pub egress_allow: Vec<String>,
    #[serde(default = "untrusted")]
    pub trust: proto::Trust,
}

fn untrusted() -> proto::Trust {
    proto::Trust::Untrusted
}

impl From<&Live> for LiveRecord {
    fn from(l: &Live) -> Self {
        Self {
            id: l.sb.id.clone(),
            name: l.name.clone(),
            labels: l.labels.clone(),
            template: l.sb.template.clone(),
            isolation: l.isolation,
            backend: l.backend.name().to_string(),
            workspace_path: l.sb.workspace_path.clone(),
            pi_session: l.pi_session.clone(),
            env: l.env.clone(),
            created_ms: l.created_ms,
            created_at: l.sb.created_at.clone(),
            state: l.state(),
            state_changed_ms: l.changed_ms(),
            auto_stop_secs: l.auto_stop_secs,
            auto_archive_secs: l.auto_archive_secs,
            auto_delete_secs: l.auto_delete_secs,
            max_age_secs: l.max_age_secs,
            ttl_secs: l.ttl_secs,
            last_activity_ms: l.last_activity.load(std::sync::atomic::Ordering::Relaxed),
            peer_ip: l.backend.peer_ip(&l.sb),
            // A property of *why* the daemon stopped it, which a `Live` does not
            // know: `shutdown` sets it on the record it writes, nobody else.
            resume_on_start: false,
            size: l.size.clone(),
            limits: Some(l.limits),
            egress_allow: l.egress_allow.clone(),
            trust: l.trust,
        }
    }
}

pub fn dir(cfg: &Config) -> PathBuf {
    PathBuf::from(&cfg.state_dir).join("sandboxes")
}

fn path(cfg: &Config, id: &str) -> PathBuf {
    dir(cfg).join(format!("{id}.json"))
}

/// Uses a synced temp file, so a crash leaves the old record or the new one.
pub fn write(cfg: &Config, l: &Live) -> std::io::Result<()> {
    write_rec(cfg, &LiveRecord::from(l))
}

/// The same, for the one caller with a record a `Live` cannot produce
/// (`api::shutdown`'s `resume_on_start`).
pub fn write_rec(cfg: &Config, rec: &LiveRecord) -> std::io::Result<()> {
    let d = dir(cfg);
    std::fs::create_dir_all(&d)?;
    let tmp = d.join(format!(".{}.json.tmp", rec.id));
    let body = serde_json::to_vec_pretty(rec)?;
    let put = || {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path(cfg, &rec.id))?;
        std::fs::File::open(&d)?.sync_all()
    };
    put().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

pub fn forget(cfg: &Config, id: &str) -> std::io::Result<()> {
    match std::fs::remove_file(path(cfg, id)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

pub struct Loaded {
    pub records: Vec<LiveRecord>,
    /// Ids whose record was moved aside.
    pub aside: BTreeSet<String>,
    /// `false`: unreadable directory, so more records can exist.
    pub complete: bool,
}

const ASIDE: &str = ".json.corrupt-";

pub fn load_all(cfg: &Config) -> Loaded {
    let d = dir(cfg);
    let mut out = Loaded { records: Vec::new(), aside: BTreeSet::new(), complete: true };
    let entries = match std::fs::read_dir(&d) {
        Ok(rd) => rd,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::error!(dir = %d.display(), error = %e, "sandbox records are unreadable");
                out.complete = false;
            }
            return out;
        }
    };
    for e in entries {
        let Ok(e) =
            e.inspect_err(|e| tracing::error!(dir = %d.display(), error = %e, "sandbox records are unreadable"))
        else {
            out.complete = false;
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some((id, _)) = name.split_once(ASIDE) {
            out.aside.insert(id.to_string());
            continue;
        }
        let Some(id) = name.strip_suffix(".json") else { continue };
        let read = std::fs::read_to_string(e.path()).and_then(|s| Ok(serde_json::from_str(&s)?));
        match read {
            Ok(r) => out.records.push(r),
            Err(why) => {
                let to = d.join(format!("{id}{ASIDE}{}", agent_core::now_ms() / 1000));
                let moved = std::fs::rename(e.path(), &to);
                tracing::error!(error = %why, path = %to.display(), ?moved, "unreadable sandbox record moved aside");
                out.aside.insert(id.to_string());
            }
        }
    }
    out
}

// ---- the Firecracker layout, here rather than in `backend::firecracker`,
// because `plan` runs before the backend exists and on hosts that have none.

/// The jailer only accepts `[A-Za-z0-9-]` ids; our ids carry an underscore.
pub fn jail_id(id: &str) -> String {
    id.replace('_', "-")
}

pub fn jail_dir(cfg: &Config, id: &str) -> PathBuf {
    PathBuf::from(&cfg.fc_jail_dir).join("firecracker").join(jail_id(id))
}

pub fn jail_root(cfg: &Config, id: &str) -> PathBuf {
    jail_dir(cfg, id).join("root")
}

/// Where `archive` parks `snap/` plus the two images the restore needs.
pub fn archive_dir(cfg: &Config, id: &str) -> PathBuf {
    PathBuf::from(&cfg.fc_archive_dir).join(jail_id(id))
}

/// Which records the next start can take back, and which are only litter.
///
/// Adopts stopped or archived microVMs and pods with files, and non-ephemeral pods after a crash.
///
pub fn plan(
    cfg: &Config,
    records: Vec<LiveRecord>,
    exists: impl Fn(&Path) -> bool,
    has_claim: impl Fn(&str) -> bool,
) -> (Vec<LiveRecord>, Vec<LiveRecord>) {
    let (mut adopt, mut gone) = (Vec::new(), Vec::new());
    for r in records {
        let keep = match (r.backend.as_str(), r.state) {
            ("firecracker", SandboxState::Stopped) => {
                let root = jail_root(cfg, &r.id);
                exists(&root.join("snap/vmstate")) && exists(&root.join("rootfs.ext4"))
            }
            ("firecracker", SandboxState::Archived) => exists(&archive_dir(cfg, &r.id).join("vmstate")),
            ("kubernetes", SandboxState::Stopped) => has_claim(&r.id),
            // `adopt` makes a crashed pod `stopped`.
            ("kubernetes", SandboxState::Ready | SandboxState::Busy) => {
                r.auto_delete_secs != Some(0) && has_claim(&r.id)
            }
            _ => false,
        };
        if keep {
            adopt.push(r);
        } else {
            gone.push(r);
        }
    }
    (adopt, gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileConfig;

    fn cfg(tag: &str) -> Config {
        let mut c = Config::resolve(FileConfig::default());
        let root = std::env::temp_dir().join(format!("sbx-lt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        c.state_dir = root.display().to_string();
        c.fc_jail_dir = root.join("jail").display().to_string();
        c.fc_archive_dir = root.join("archive").display().to_string();
        c
    }

    fn rec(id: &str, backend: &str, state: SandboxState) -> LiveRecord {
        LiveRecord {
            id: id.into(),
            name: id.into(),
            labels: BTreeMap::new(),
            template: "base".into(),
            isolation: Isolation::Remote,
            backend: backend.into(),
            workspace_path: "/w".into(),
            pi_session: "s1".into(),
            env: BTreeMap::new(),
            created_ms: 1,
            created_at: "2026-09-11T00:00:00.000Z".into(),
            state,
            state_changed_ms: 2,
            auto_stop_secs: Some(30),
            auto_archive_secs: None,
            auto_delete_secs: Some(600),
            max_age_secs: None,
            ttl_secs: 900,
            last_activity_ms: 3,
            peer_ip: "172.16.9.2".parse().ok(),
            resume_on_start: false,
            size: "mini".into(),
            limits: Some(proto::sizes::default_table()["mini"]),
            egress_allow: vec!["example.org".into()],
            trust: proto::Trust::Trusted,
        }
    }

    /// A record survives the round trip through the directory, and `forget`
    /// takes it out again.
    #[test]
    fn a_record_round_trips_through_the_state_dir() {
        let c = cfg("rt");
        let mut r = rec("sbx_a1", "firecracker", SandboxState::Stopped);
        r.resume_on_start = true;
        std::fs::create_dir_all(dir(&c)).unwrap();
        std::fs::write(path(&c, &r.id), serde_json::to_vec(&r).unwrap()).unwrap();
        // An unreadable file is skipped, not fatal.
        std::fs::write(dir(&c).join("junk.json"), b"{nope").unwrap();

        let Loaded { records: all, aside, complete } = load_all(&c);
        assert!(complete);
        assert_eq!(aside.iter().collect::<Vec<_>>(), ["junk"]);
        assert!(!dir(&c).join("junk.json").exists(), "moved aside");
        assert_eq!(load_all(&c).aside, aside, "and still known at the next start");
        assert_eq!(all.len(), 1, "the junk record is skipped: {all:?}");
        let got = &all[0];
        assert_eq!(got.id, "sbx_a1");
        assert_eq!(got.state, SandboxState::Stopped);
        assert_eq!(got.state_changed_ms, 2, "auto_delete counts from the original stop");
        assert_eq!(got.peer_ip, "172.16.9.2".parse().ok(), "the slot comes back with the record");
        assert_eq!(got.ttl_secs, 900);
        assert!(got.resume_on_start, "the park flag survives, so the next start restores it");
        assert_eq!(got.egress_allow, ["example.org"], "the shared proxies hold it to the same names");
        assert_eq!(got.trust, proto::Trust::Trusted);
        // A record written before v4d has no such field and reads as "not parked".
        let old = serde_json::json!({"id":"x","name":"x","template":"base","isolation":"remote",
            "backend":"firecracker","workspace_path":"/w","created_ms":1,
            "created_at":"2026-09-11T00:00:00.000Z","state":"stopped","state_changed_ms":2,
            "auto_stop_secs":null,"auto_archive_secs":null,"auto_delete_secs":null,
            "max_age_secs":null,"ttl_secs":900,"last_activity_ms":3,"peer_ip":null});
        let old: LiveRecord = serde_json::from_value(old).expect("a v4c record still parses");
        assert!(!old.resume_on_start);
        // ...and, from before the egress fields, with no extra names and untrusted.
        assert!(old.egress_allow.is_empty());
        assert_eq!(old.trust, proto::Trust::Untrusted, "fail closed, never trusted by default");

        forget(&c, "sbx_a1").unwrap();
        assert!(load_all(&c).records.is_empty());
        forget(&c, "sbx_a1").unwrap(); // idempotent
        let _ = std::fs::remove_dir_all(&c.state_dir);
    }

    #[test]
    fn a_failed_write_keeps_the_old_record_and_says_so() {
        use std::os::unix::fs::PermissionsExt;
        let c = cfg("ro");
        let mut r = rec("sbx_a1", "kubernetes", SandboxState::Stopped);
        assert!(load_all(&c).complete, "no directory: there are no records");
        write_rec(&c, &r).unwrap();
        // A directory in place of the temp file also fails for root.
        let tmp = dir(&c).join(".sbx_a1.json.tmp");
        std::fs::create_dir(&tmp).unwrap();
        r.name = "new".into();
        assert!(write_rec(&c, &r).is_err());
        assert_eq!(load_all(&c).records[0].name, "sbx_a1");
        std::fs::remove_dir(&tmp).unwrap();
        write_rec(&c, &r).unwrap();
        assert_eq!(load_all(&c).records[0].name, "new");
        assert_eq!(std::fs::read_dir(dir(&c)).unwrap().count(), 1, "no temp file is left");

        if !nix::unistd::geteuid().is_root() {
            std::fs::set_permissions(dir(&c), PermissionsExt::from_mode(0o000)).unwrap();
            let Loaded { records: all, complete, .. } = load_all(&c);
            std::fs::set_permissions(dir(&c), PermissionsExt::from_mode(0o700)).unwrap();
            assert!(all.is_empty() && !complete);
        }
        let _ = std::fs::remove_dir_all(&c.state_dir);
    }

    /// Only a microVM or pod with its files, meant to have no process, comes back.
    #[test]
    fn only_stopped_and_archived_sandboxes_with_their_files_are_adopted() {
        let c = cfg("plan");
        let stopped = rec("sbx_stop", "firecracker", SandboxState::Stopped);
        let no_vmstate = rec("sbx_nofiles", "firecracker", SandboxState::Stopped);
        let archived = rec("sbx_arch", "firecracker", SandboxState::Archived);
        let ready = rec("sbx_ready", "firecracker", SandboxState::Ready);
        let container = rec("sbx_pod", "podman", SandboxState::Stopped);
        let pod = rec("sbx_k8s", "kubernetes", SandboxState::Stopped);
        let no_claim = rec("sbx_k8s_noclaim", "kubernetes", SandboxState::Stopped);
        let pod_ran = rec("sbx_k8s_ready", "kubernetes", SandboxState::Ready);
        let ephemeral =
            LiveRecord { auto_delete_secs: Some(0), ..rec("sbx_k8s_eph", "kubernetes", SandboxState::Busy) };

        let have = [
            jail_root(&c, "sbx_stop").join("snap/vmstate"),
            jail_root(&c, "sbx_stop").join("rootfs.ext4"),
            // The stopped sandbox whose jail was swept has its rootfs but no snapshot.
            jail_root(&c, "sbx_nofiles").join("rootfs.ext4"),
            archive_dir(&c, "sbx_arch").join("vmstate"),
            jail_root(&c, "sbx_ready").join("snap/vmstate"),
            jail_root(&c, "sbx_ready").join("rootfs.ext4"),
        ];
        let exists = |p: &Path| have.iter().any(|h| h == p);

        let has_claim = |id: &str| id != "sbx_k8s_noclaim";
        let records = vec![stopped, no_vmstate, archived, ready, container, pod, no_claim, pod_ran, ephemeral];
        let (adopt, gone) = plan(&c, records, exists, has_claim);
        let ids = |v: &[LiveRecord]| v.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&adopt), ["sbx_stop", "sbx_arch", "sbx_k8s", "sbx_k8s_ready"], "adopted");
        assert_eq!(ids(&gone), ["sbx_nofiles", "sbx_ready", "sbx_pod", "sbx_k8s_noclaim", "sbx_k8s_eph"], "dropped");
    }

    #[test]
    fn the_jail_layout_matches_the_backends() {
        let c = cfg("paths");
        assert_eq!(jail_id("sbx_a1"), "sbx-a1");
        assert!(jail_root(&c, "sbx_a1").ends_with("firecracker/sbx-a1/root"));
        assert!(archive_dir(&c, "sbx_a1").ends_with("archive/sbx-a1"));
    }
}
