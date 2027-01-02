//! The one-time join; credentials in `<state_dir>/join.json` override `SBX_JOIN_TOKEN` later.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::config::Config;

#[derive(Serialize, Deserialize)]
struct Joined {
    host_id: String,
    host_token: String,
    token: String,
    /// SHA-256 of the join token; a different token starts a new join.
    #[serde(default)]
    join_sha256: Option<String>,
}

fn sha256(token: &str) -> String {
    crate::backend::hex(&sha2::Sha256::digest(token))
}

pub const REFUSED_RETRY: Duration = Duration::from_secs(30);

fn path(cfg: &Config) -> PathBuf {
    Path::new(&cfg.state_dir).join("join.json")
}

/// Joins when there are no credentials or the join token changed, then puts them in `cfg`.
pub async fn apply(cfg: &mut Config) -> anyhow::Result<()> {
    let file = path(cfg);
    let kept: Option<Joined> = match std::fs::read(&file) {
        Ok(b) => Some(serde_json::from_slice(&b).with_context(|| format!("{} is not a join record", file.display()))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    if kept.is_none() && cfg.join_token.is_empty() {
        return Ok(());
    }
    anyhow::ensure!(cfg.tunnel, "a joined host is reached by tunnel only: set SBX_TUNNEL=1 with SBX_JOIN_TOKEN");
    let same =
        |k: &Joined| cfg.join_token.is_empty() || k.join_sha256.as_ref().is_none_or(|h| *h == sha256(&cfg.join_token));
    let joined = match kept.filter(same) {
        Some(k) => k,
        None => join(cfg, &file).await?,
    };
    anyhow::ensure!(
        joined.host_id == cfg.host_id,
        "{} belongs to host {:?} but this host is {:?}; fix SBX_HOST_ID, or delete the file and join again",
        file.display(),
        joined.host_id,
        cfg.host_id
    );
    cfg.host_token = joined.host_token;
    cfg.token = joined.token;
    cfg.joined = true;
    Ok(())
}

fn unencrypted(url: &str) -> bool {
    let Ok(uri) = url.parse::<hyper::Uri>() else { return false };
    let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback());
    uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("http")) && !loopback
}

const JOIN_FOR: Duration = Duration::from_millis(if cfg!(test) { 2000 } else { 300_000 });
const JOIN_RETRY: (Duration, Duration) = match cfg!(test) {
    true => (Duration::from_millis(50), Duration::from_millis(200)),
    false => (Duration::from_secs(1), Duration::from_secs(30)),
};

async fn join(cfg: &Config, file: &Path) -> anyhow::Result<Joined> {
    let cp = cfg.cp_url.as_deref().context("SBX_JOIN_TOKEN needs SBX_CP_URL")?;
    std::fs::create_dir_all(&cfg.state_dir).with_context(|| format!("creating {}", cfg.state_dir))?;
    // Open the file before the exchange, so a bad state_dir does not waste the token.
    let tmp = file.with_extension("json.tmp");
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;

    if unencrypted(cp) {
        tracing::warn!("SBX_CP_URL is plain http://: this host's credentials cross the network unencrypted");
    }
    let http = crate::events::http_client_with(crate::tls::client_config(&cfg.ca_file)?);
    let url = format!("{cp}/api/hosts/join");
    let (started, mut wait) = (Instant::now(), JOIN_RETRY.0);
    // The same token works until the host registers, so a lost reply is safe.
    let joined = loop {
        match exchange(cfg, &http, &url).await {
            Ok(j) => break j,
            Err(Refusal::Final(e)) => return Err(e),
            Err(Refusal::Retry(e)) if started.elapsed() + wait > JOIN_FOR => return Err(e),
            Err(Refusal::Retry(e)) => {
                tracing::warn!(error = %format!("{e:#}"), retry_in = ?wait, "join failed; retrying");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(JOIN_RETRY.1);
            }
        }
    };

    out.write_all(&serde_json::to_vec_pretty(&joined)?)?;
    out.sync_all()?;
    std::fs::rename(&tmp, file).with_context(|| format!("writing {}", file.display()))?;
    tracing::info!(host_id = %joined.host_id, "joined the control plane");
    Ok(joined)
}

enum Refusal {
    Final(anyhow::Error),
    Retry(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Refusal {
    fn from(e: E) -> Self {
        Self::Retry(e.into())
    }
}

async fn exchange(cfg: &Config, http: &crate::events::HttpClient, url: &str) -> Result<Joined, Refusal> {
    let body = serde_json::to_vec(&serde_json::json!({"host_id": cfg.host_id, "join_token": cfg.join_token}))?;
    let req =
        hyper::Request::post(url).header("content-type", "application/json").body(Full::new(Bytes::from(body)))?;
    let (status, body) = tokio::time::timeout(crate::events::CALL_TIMEOUT, async {
        let resp = http.request(req).await?;
        let status = resp.status();
        anyhow::Ok((status, resp.into_body().collect().await?.to_bytes()))
    })
    .await
    .with_context(|| format!("joining: no answer from {url}"))?
    .with_context(|| format!("joining: cannot reach {url}"))?;
    if status != hyper::StatusCode::OK {
        let e = anyhow::anyhow!(
            "joining failed: {url} answered {status} {}; the join token may be used or expired, create a new one",
            String::from_utf8_lossy(&body).trim()
        );
        return Err(match status.as_u16() {
            400 | 401 | 409 => Refusal::Final(e),
            _ => Refusal::Retry(e),
        });
    }
    let mut joined: Joined = serde_json::from_slice(&body).with_context(|| format!("{url} sent no credentials"))?;
    if joined.host_token.is_empty() || joined.token.is_empty() {
        return Err(anyhow::anyhow!("{url} sent empty credentials").into());
    }
    joined.join_sha256 = Some(sha256(&cfg.join_token));
    Ok(joined)
}

pub fn refused(cfg: &Config, status: u16, removed: bool) -> bool {
    static REMOVED: AtomicBool = AtomicBool::new(false);
    static REFUSED: AtomicBool = AtomicBool::new(false);
    if !cfg.joined {
        return false;
    }
    match status {
        410 if removed && !REMOVED.swap(true, Ordering::Relaxed) => tracing::error!(
            host_id = %cfg.host_id,
            "this host was removed from the control plane; to add it again, restart it with a new SBX_JOIN_TOKEN",
        ),
        401 | 403 | 410 if !removed && !REFUSED.swap(true, Ordering::Relaxed) => tracing::error!(
            host_id = %cfg.host_id, status,
            "the control plane refuses this host's credentials; its sandboxes keep running. Look for a proxy, WAF or \
             ingress that answers in front of SBX_CP_URL, and check that the control plane's database is not older \
             than this host's join",
        ),
        _ => {}
    }
    matches!(status, 401 | 403 | 410)
}

/// Only the control plane's 410 counts, not a page from a proxy.
pub fn says_removed(status: u16, body: &[u8]) -> bool {
    status == 410
        && serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|b| b["error"].as_str() == Some("host removed"))
}

#[derive(Default)]
pub struct Removal {
    run: Option<(Instant, u32)>,
    evacuated: bool,
}

#[derive(Debug, PartialEq)]
pub enum Next {
    Nothing,
    /// Destroy everything; `first` is true once per removal.
    Evacuate {
        first: bool,
    },
    Resume,
}

impl Removal {
    pub const ANSWERS: u32 = 3;
    pub const SPAN: Duration = Duration::from_secs(60);

    /// `status` 0 means no answer; only 410 means that an admin removed the host.
    pub fn answered(&mut self, cfg: &Config, status: u16, removed: bool, now: Instant) -> Next {
        if (200..300).contains(&status) {
            let was = std::mem::take(self).evacuated;
            return if was { Next::Resume } else { Next::Nothing };
        }
        if !cfg.joined || !removed {
            self.run = None;
            return Next::Nothing;
        }
        let (since, n) = self.run.map_or((now, 1), |(since, n)| (since, n + 1));
        self.run = Some((since, n));
        if !self.evacuated && (n < Self::ANSWERS || now.duration_since(since) < Self::SPAN) {
            return Next::Nothing;
        }
        Next::Evacuate { first: !std::mem::replace(&mut self.evacuated, true) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileConfig;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(bool, serde_json::Value)>>>;

    async fn control_plane(status: u16) -> (String, Seen) {
        let seen = Seen::default();
        let s = seen.clone();
        let app = axum::Router::new().route(
            "/api/hosts/join",
            axum::routing::post(move |h: axum::http::HeaderMap, b: axum::Json<serde_json::Value>| async move {
                s.lock().unwrap().push((h.contains_key("authorization"), b.0));
                let body = match status {
                    200 => r#"{"host_id":"east","host_token":"qht_1","token":"adm"}"#,
                    // A 200 reply without credentials.
                    299 => r#"{"host_id":"east","host_token":"qht_1","token":""}"#,
                    _ => r#"{"error":"invalid join token"}"#,
                };
                (axum::http::StatusCode::from_u16(if status == 299 { 200 } else { status }).unwrap(), body)
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    fn cfg(tag: &str, cp: &str) -> Config {
        let mut c = Config::resolve(FileConfig::default());
        let dir = std::env::temp_dir().join(format!("sbx-join-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        c.state_dir = dir.display().to_string();
        c.host_id = "east".into();
        c.cp_url = Some(cp.into());
        c.join_token = "qjt_x".into();
        c.tunnel = true;
        c
    }

    #[tokio::test]
    async fn the_first_start_exchanges_and_the_second_does_not_ask_again() {
        let (url, seen) = control_plane(200).await;
        let first = cfg("ok", &url);
        for _ in 0..2 {
            let mut c = first.clone();
            apply(&mut c).await.unwrap();
            assert_eq!((c.host_token.as_str(), c.token.as_str(), c.joined), ("qht_1", "adm", true));
        }
        let want = serde_json::json!({"host_id": "east", "join_token": "qjt_x"});
        assert_eq!(*seen.lock().unwrap(), [(false, want)], "asked once, without a bearer");
        let mode = std::fs::metadata(path(&first)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let mut other = first.clone();
        other.host_id = "west".into();
        assert!(apply(&mut other).await.unwrap_err().to_string().contains("east"));
        std::fs::remove_dir_all(&first.state_dir).unwrap();
    }

    #[tokio::test]
    async fn another_join_token_replaces_the_record_and_the_same_one_never_asks() {
        let (url, seen) = control_plane(200).await;
        let base = cfg("again", &url);
        std::fs::create_dir_all(&base.state_dir).unwrap();
        let record = |hash: Option<String>| {
            let mut r = serde_json::json!({"host_id": "east", "host_token": "qht_0", "token": "old"});
            if let Some(h) = hash {
                r["join_sha256"] = h.into();
            }
            std::fs::write(path(&base), r.to_string()).unwrap();
        };
        let start = |token: &str| {
            let mut c = Config { join_token: token.into(), ..base.clone() };
            async move {
                apply(&mut c).await.unwrap();
                c.token
            }
        };

        record(None);
        assert_eq!(start("qjt_x").await, "old", "a record without the hash is kept");
        record(Some(sha256("qjt_x")));
        assert_eq!(start("qjt_x").await, "old");
        assert_eq!(start("").await, "old");
        assert!(seen.lock().unwrap().is_empty(), "none of these asked");

        assert_eq!(start("qjt_new").await, "adm");
        assert_eq!(start("qjt_new").await, "adm");
        let asked = seen.lock().unwrap().iter().map(|(_, b)| b["join_token"].clone()).collect::<Vec<_>>();
        assert_eq!(asked, ["qjt_new"]);
        std::fs::remove_dir_all(&base.state_dir).unwrap();
    }

    #[tokio::test]
    async fn joining_without_the_tunnel_is_refused_before_the_token_is_used() {
        let (url, seen) = control_plane(200).await;
        let mut c = cfg("direct", &url);
        c.tunnel = false;
        assert!(apply(&mut c).await.unwrap_err().to_string().contains("SBX_TUNNEL"));
        assert!(seen.lock().unwrap().is_empty() && !c.joined);
    }

    #[tokio::test]
    async fn a_refused_token_is_a_clear_error_and_leaves_no_record() {
        let (url, seen) = control_plane(401).await;
        let mut c = cfg("refused", &url);
        let e = apply(&mut c).await.unwrap_err().to_string();
        assert!(e.contains("401") && e.contains("used or expired") && !e.contains("qjt_x"), "{e}");
        assert_eq!(seen.lock().unwrap().len(), 1, "a refused token is not tried again");
        assert!(!path(&c).exists() && !c.joined);
        std::fs::remove_dir_all(&c.state_dir).unwrap();
    }

    #[tokio::test]
    async fn a_lost_reply_is_asked_for_again_with_the_same_token() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(0));
        let n = asked.clone();
        let app = axum::Router::new().fallback(move |b: String| async move {
            assert!(b.contains("qjt_x"));
            let k = {
                let mut n = n.lock().unwrap();
                *n += 1;
                *n
            };
            match k {
                1 => std::future::pending().await,
                2 => (axum::http::StatusCode::BAD_GATEWAY, "<html>no upstream</html>"),
                _ => (axum::http::StatusCode::OK, r#"{"host_id":"east","host_token":"qht_2","token":"adm"}"#),
            }
        });
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let mut c = cfg("lost", &url);
        apply(&mut c).await.unwrap();
        assert_eq!((c.host_token.as_str(), *asked.lock().unwrap()), ("qht_2", 3));
        std::fs::remove_dir_all(&c.state_dir).unwrap();
    }

    #[tokio::test]
    async fn an_unwritable_state_dir_does_not_use_up_the_token() {
        let (url, seen) = control_plane(200).await;
        let mut c = cfg("ro", &url);
        c.state_dir = "/dev/null/x".into();
        assert!(apply(&mut c).await.is_err());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn only_plain_http_to_another_machine_is_unencrypted() {
        for url in ["http://cp:7800", "HTTP://10.0.0.1", "http://[2600::1]:7800", "http://localhost.example"] {
            assert!(unencrypted(url), "{url}");
        }
        for url in ["https://cp:7800", "http://127.0.0.1:7800", "http://localhost:7800", "http://[::1]:7800"] {
            assert!(!unencrypted(url), "{url}");
        }
    }

    #[tokio::test]
    async fn empty_credentials_are_not_kept() {
        let (url, _) = control_plane(299).await;
        let mut c = cfg("empty", &url);
        assert!(apply(&mut c).await.unwrap_err().to_string().contains("empty credentials"));
        assert!(!path(&c).exists() && !c.joined);
        std::fs::remove_dir_all(&c.state_dir).unwrap();
    }

    #[test]
    fn sandboxes_go_after_three_410s_over_a_minute_and_not_before() {
        let mut c = cfg("removal", "http://cp");
        c.joined = true;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut r = Removal::default();
        assert_eq!(r.answered(&c, 410, true, at(0)), Next::Nothing, "one is not enough");
        assert_eq!(r.answered(&c, 200, false, at(30)), Next::Nothing, "accepted: the run ends");
        for s in [40, 41, 42, 99] {
            assert_eq!(r.answered(&c, 410, true, at(s)), Next::Nothing, "at {s}: many, but within a minute");
        }
        for (s, other) in [(100, 500), (200, 403), (300, 401), (400, 0)] {
            assert_eq!(r.answered(&c, other, other == 410, at(s)), Next::Nothing, "{other} ends the run too");
            assert_eq!(r.answered(&c, 410, true, at(s + 10)), Next::Nothing);
            assert_eq!(r.answered(&c, 410, true, at(s + 75)), Next::Nothing, "a minute, but only two");
        }
        assert_eq!(r.answered(&c, 410, true, at(480)), Next::Evacuate { first: true });
        assert_eq!(r.answered(&c, 410, true, at(510)), Next::Evacuate { first: false }, "a create that was in flight");
        assert_eq!(r.answered(&c, 200, false, at(540)), Next::Resume);
        assert_eq!(r.answered(&c, 200, false, at(550)), Next::Nothing);

        c.joined = false;
        for s in [600, 700, 800, 900] {
            assert_eq!(r.answered(&c, 410, true, at(s)), Next::Nothing, "only a joined host can be removed");
        }
    }

    #[test]
    fn a_storm_of_refusals_destroys_nothing() {
        let mut c = cfg("storm", "http://cp");
        for status in [401, 403] {
            assert!(!refused(&c, status, false), "a shared token that is wrong is a misconfiguration");
        }
        c.joined = true;
        let (t0, mut r) = (Instant::now(), Removal::default());
        for n in 0..1000 {
            let status = if n % 2 == 0 { 403 } else { 401 };
            assert!(refused(&c, status, false), "retried slowly");
            assert_eq!(r.answered(&c, status, status == 410, t0 + Duration::from_secs(30 * n)), Next::Nothing);
        }
        assert!(refused(&c, 410, true) && !refused(&c, 500, false));
    }

    #[test]
    fn a_410_that_is_not_the_control_planes_removes_nothing() {
        let mut c = cfg("page", "http://cp");
        c.joined = true;
        for page in ["", "<html>410 Gone</html>", r#"{"error":"gone"}"#, r#"["host removed"]"#] {
            let (t0, mut r) = (Instant::now(), Removal::default());
            let removed = says_removed(410, page.as_bytes());
            for n in 0..10 {
                assert_eq!(r.answered(&c, 410, removed, t0 + Duration::from_secs(60 * n)), Next::Nothing, "{page}");
            }
            assert!(refused(&c, 410, removed), "retried slowly");
        }
        assert!(says_removed(410, br#"{"error":"host removed"}"#));
        assert!(!says_removed(403, br#"{"error":"host removed"}"#));
    }
}
