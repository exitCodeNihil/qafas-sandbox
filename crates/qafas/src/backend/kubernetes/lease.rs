//! One Lease per host id, so two workers with one id do not change each other's objects.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::Digest;

use super::{refusal, Kubernetes, CALL_TIMEOUT, POLL};

const DURATION: Duration = Duration::from_secs(30);
const RENEW: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(2);
const ASK: Duration = Duration::from_secs(5);
/// A change that starts in this time ends before another worker can take the lease.
/// A worker frozen past its lease can overlap the new holder for up to RENEW + ASK.
const SAFE: Duration = DURATION.saturating_sub(CALL_TIMEOUT);

pub struct Lease {
    until: Mutex<Option<Instant>>,
    holder: Mutex<String>,
    turn: tokio::sync::Mutex<()>,
    released: AtomicBool,
}

impl Default for Lease {
    fn default() -> Self {
        Self {
            until: Mutex::new(cfg!(test).then(|| Instant::now() + Duration::from_secs(3600))),
            holder: Default::default(),
            turn: Default::default(),
            released: Default::default(),
        }
    }
}

/// Measure the lease age here, because clocks can differ.
type Seen = Option<(String, Instant)>;

#[derive(Debug, PartialEq)]
enum Turn {
    Mine,
    Of(String),
}

fn name(host_id: &str) -> String {
    let plain = host_id.replace(['_', '.'], "-");
    if plain == host_id {
        return format!("qafas-{host_id}");
    }
    format!("qafas-{plain}-{}", &crate::backend::hex(&sha2::Sha256::digest(host_id))[..8])
}

impl Kubernetes {
    /// The pod name alone is the same in two installs of one chart.
    fn identity(&self) -> String {
        let host = nix::unistd::gethostname().ok().and_then(|h| h.into_string().ok()).unwrap_or_default();
        format!("{host}_{}", self.pod_ip)
    }

    pub(super) async fn may_change(&self, limit: Duration) -> anyhow::Result<()> {
        let started = Instant::now();
        loop {
            if self.lease.until.lock().unwrap().is_some_and(|t| Instant::now() < t) {
                return Ok(());
            }
            if started.elapsed() >= limit {
                let holder = self.lease.holder.lock().unwrap().clone();
                anyhow::bail!(
                    "this worker does not hold the lease {} (last holder {holder:?}), so it changes nothing",
                    name(&self.cfg.host_id)
                );
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn lease_call(&self, method: &str, name: &str, body: Option<&Value>) -> anyhow::Result<(u16, Value)> {
        let path = format!("apis/coordination.k8s.io/v1/namespaces/{}/leases{name}", self.k8s.namespace);
        let (status, _, body) = tokio::time::timeout(ASK, self.exchange(method, &path, body))
            .await
            .map_err(|_| anyhow::anyhow!("kubernetes API {} did not answer", self.k8s.api_url))??;
        if !matches!(status, 200..=299 | 404 | 409) {
            let e = refusal(&format!("{method} the lease"), status, &body);
            return Err(e.context("the worker's Role needs get, create and update on leases.coordination.k8s.io"));
        }
        Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
    }

    /// `seen` lets this worker take over a holder that stopped renewing.
    async fn lease_turn(&self, seen: Option<&mut Seen>) -> anyhow::Result<Turn> {
        let _turn = self.lease.turn.lock().await;
        anyhow::ensure!(!self.lease.released.load(Ordering::SeqCst), "released");
        let (name, me) = (name(&self.cfg.host_id), self.identity());
        // Kubernetes requires exactly six fraction digits.
        let now = crate::events::now_rfc3339().replace('Z', "000Z");
        let (status, mut lease) = self.lease_call("GET", &format!("/{name}"), None).await?;
        let asked = Instant::now();
        let (status, _) = if status == 404 {
            let new = json!({
                "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                "metadata": {"name": name, "labels": {"qafas.dev/host": self.cfg.host_id}},
                "spec": {"holderIdentity": me, "leaseDurationSeconds": DURATION.as_secs(),
                         "acquireTime": now, "renewTime": now, "leaseTransitions": 0},
            });
            self.lease_call("POST", "", Some(&new)).await?
        } else {
            let spec = &mut lease["spec"];
            let holder = spec["holderIdentity"].as_str().unwrap_or_default().to_string();
            if holder != me {
                let version = lease["metadata"]["resourceVersion"].as_str().unwrap_or_default().to_string();
                let spec = &mut lease["spec"];
                let lasts = Duration::from_secs(spec["leaseDurationSeconds"].as_u64().unwrap_or(DURATION.as_secs()));
                let silent = match seen {
                    Some(Some((v, since))) if *v == version => since.elapsed() >= lasts,
                    Some(seen) => {
                        *seen = Some((version, Instant::now()));
                        false
                    }
                    None => false,
                };
                if !holder.is_empty() && !silent {
                    *self.lease.holder.lock().unwrap() = holder.clone();
                    return Ok(Turn::Of(holder));
                }
                spec["holderIdentity"] = json!(me);
                spec["acquireTime"] = json!(now);
                spec["leaseTransitions"] = json!(spec["leaseTransitions"].as_u64().unwrap_or(0) + 1);
            }
            let spec = &mut lease["spec"];
            spec["leaseDurationSeconds"] = json!(DURATION.as_secs());
            spec["renewTime"] = json!(now);
            // The body has the resourceVersion, so a concurrent change returns 409.
            self.lease_call("PUT", &format!("/{name}"), Some(&lease)).await?
        };
        anyhow::ensure!((200..300).contains(&status), "the lease changed in the meantime ({status})");
        *self.lease.holder.lock().unwrap() = me;
        *self.lease.until.lock().unwrap() = Some(asked + SAFE);
        Ok(Turn::Mine)
    }

    pub async fn take_lease(&self) {
        let (mut seen, mut said) = (None, None::<Instant>);
        loop {
            let why = match self.lease_turn(Some(&mut seen)).await {
                Ok(Turn::Mine) => return,
                Ok(Turn::Of(holder)) => format!("held by {holder}"),
                Err(e) => format!("{e:#}"),
            };
            if said.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                said = Some(Instant::now());
                tracing::warn!(
                    lease = %name(&self.cfg.host_id), why,
                    "waiting for this host id's lease: only one worker may run with one SBX_HOST_ID",
                );
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// Returns the new holder if another worker took the lease.
    pub async fn keep_lease(&self) -> String {
        let mut wait = RENEW;
        loop {
            tokio::time::sleep(wait).await;
            if self.lease.released.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            wait = match self.lease_turn(None).await {
                Ok(Turn::Mine) => RENEW,
                Ok(Turn::Of(holder)) => return holder,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "could not renew the lease; changing nothing without it");
                    RETRY
                }
            };
        }
    }

    /// This worker changes nothing after the release.
    pub async fn release_lease(&self) {
        let release = async {
            let _turn = self.lease.turn.lock().await;
            self.lease.released.store(true, Ordering::SeqCst);
            *self.lease.until.lock().unwrap() = None;
            let path = format!("/{}", name(&self.cfg.host_id));
            let (status, mut lease) = self.lease_call("GET", &path, None).await?;
            if status == 200 && lease["spec"]["holderIdentity"] == self.identity().as_str() {
                lease["spec"]["holderIdentity"] = json!("");
                self.lease_call("PUT", &path, Some(&lease)).await?;
            }
            anyhow::Ok(())
        };
        if !matches!(tokio::time::timeout(ASK, release).await, Ok(Ok(()))) {
            tracing::warn!("the lease was not released; the next worker waits {} s for it", DURATION.as_secs());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::kubernetes::tests::backend;
    use std::sync::Arc;

    #[derive(Default)]
    struct Api {
        lease: Option<Value>,
        version: u64,
        down: bool,
        changes: usize,
    }

    async fn api() -> (Arc<Mutex<Api>>, String) {
        let api = Arc::new(Mutex::new(Api::default()));
        let a = api.clone();
        let app = axum::Router::new().fallback(move |m: axum::http::Method, uri: axum::http::Uri, body: String| {
            let a = a.clone();
            async move {
                let mut a = a.lock().unwrap();
                let status = |s: u16| axum::http::StatusCode::from_u16(s).unwrap();
                if a.down {
                    return (status(500), "{}".to_string());
                }
                if !uri.path().contains("/leases") {
                    a.changes += 1;
                    return (status(200), "{}".into());
                }
                let base = "/apis/coordination.k8s.io/v1/namespaces/sbx/leases";
                assert!([base.to_string(), format!("{base}/qafas-east")].contains(&uri.path().to_string()), "{uri}");
                let sent: Value = serde_json::from_str(&body).unwrap_or_default();
                let held = a.lease.as_ref().map(|l| l["metadata"]["resourceVersion"].clone());
                match (m.as_str(), held) {
                    ("GET", None) => return (status(404), "{}".into()),
                    ("GET", Some(_)) => {}
                    ("POST", Some(_)) => return (status(409), "{}".into()),
                    ("PUT", v) if v != Some(sent["metadata"]["resourceVersion"].clone()) => {
                        return (status(409), "{}".into())
                    }
                    _ => {
                        let t = sent["spec"]["renewTime"].as_str().unwrap();
                        assert_eq!(t.len(), "2026-12-31T00:00:00.000000Z".len(), "a MicroTime: {t}");
                        a.version += 1;
                        let mut l = sent;
                        l["metadata"]["resourceVersion"] = json!(a.version.to_string());
                        a.lease = Some(l);
                    }
                }
                (status(200), a.lease.as_ref().unwrap().to_string())
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (api, url)
    }

    fn worker(url: &str, ip: &str) -> Kubernetes {
        let token = std::env::temp_dir().join(format!("sbx-lease-token-{}", std::process::id()));
        std::fs::write(&token, "t").unwrap();
        let k = backend(|c| {
            let k = c.kubernetes.as_mut().unwrap();
            (k.api_url, k.pod_ip, k.token_file) = (url.into(), ip.into(), token.display().to_string());
        })
        .unwrap();
        *k.lease.until.lock().unwrap() = None;
        k
    }

    #[tokio::test]
    async fn one_worker_at_a_time_and_the_other_changes_nothing() {
        let (api, url) = api().await;
        let (a, b) = (worker(&url, "10.42.0.9"), worker(&url, "10.42.0.10"));
        a.take_lease().await;
        assert!(a.delete("pods", "x").await.is_ok());
        assert_eq!(api.lock().unwrap().changes, 1);

        let mut seen = None;
        assert_eq!(b.lease_turn(Some(&mut seen)).await.unwrap(), Turn::Of(a.identity()));
        let e = b.delete("pods", "x").await.unwrap_err().to_string();
        assert!(e.contains("does not hold the lease qafas-east") && e.contains("10.42.0.9"), "{e}");
        assert_eq!(api.lock().unwrap().changes, 1, "it asked for no change");

        // The same pod takes the lease back at once after a crash.
        let again = worker(&url, "10.42.0.9");
        assert_eq!(again.lease_turn(None).await.unwrap(), Turn::Mine);

        a.release_lease().await;
        assert!(a.delete("pods", "x").await.is_err(), "nothing after the release");
        assert_eq!(b.lease_turn(Some(&mut seen)).await.unwrap(), Turn::Mine);
        assert_eq!(api.lock().unwrap().lease.as_ref().unwrap()["spec"]["leaseTransitions"], 1);
        a.release_lease().await;
        assert_eq!(b.lease_turn(None).await.unwrap(), Turn::Mine, "a release is for the holder only");
    }

    #[tokio::test]
    async fn a_silent_holder_is_replaced_and_learns_it() {
        let (_, url) = api().await;
        let (a, b) = (worker(&url, "10.42.0.9"), worker(&url, "10.42.0.10"));
        a.take_lease().await;
        let mut seen = None;
        b.lease_turn(Some(&mut seen)).await.unwrap();
        let old = Instant::now().checked_sub(DURATION).unwrap();
        seen.as_mut().unwrap().1 = old;
        a.lease_turn(None).await.unwrap();
        assert_ne!(b.lease_turn(Some(&mut seen)).await.unwrap(), Turn::Mine, "it renewed: the wait starts again");
        seen.as_mut().unwrap().1 = old;
        assert_eq!(b.lease_turn(Some(&mut seen)).await.unwrap(), Turn::Mine);
        assert_eq!(a.lease_turn(None).await.unwrap(), Turn::Of(b.identity()));
    }

    #[tokio::test]
    async fn without_a_renewal_changes_stop_before_another_worker_can_start() {
        assert!(SAFE + CALL_TIMEOUT <= DURATION && RENEW + ASK <= SAFE);
        let (api, url) = api().await;
        let a = worker(&url, "10.42.0.9");
        a.take_lease().await;
        api.lock().unwrap().down = true;
        assert!(a.lease_turn(None).await.is_err());
        assert!(a.may_change(Duration::ZERO).await.is_ok(), "one lost renewal costs nothing");
        *a.lease.until.lock().unwrap() = Instant::now().checked_sub(Duration::from_millis(1));
        assert!(a.may_change(Duration::ZERO).await.is_err());
        api.lock().unwrap().down = false;
        a.lease_turn(None).await.unwrap();
        assert!(a.may_change(Duration::ZERO).await.is_ok());
    }

    #[test]
    fn the_lease_name_is_a_dns_name_for_every_host_id() {
        assert_eq!(name("east"), "qafas-east");
        let (a, b) = (name("east_1"), name("east-1"));
        assert!(a.starts_with("qafas-east-1-") && a != b && name("east.1") != a, "{a} {b}");
    }
}
