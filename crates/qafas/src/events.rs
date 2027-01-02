//! One broadcast channel is the whole event bus: `/events/ws` subscribes to it,
//! and a flusher batches it to the control plane once a second.
//!
//! Every control-plane call is best-effort. qafas must work with no control
//! plane configured at all.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{
    connect::{dns::Name, HttpConnector},
    Client,
};
use hyper_util::rt::TokioExecutor;
use proto::{Event, EventType, Heartbeat, HostRegister};
use tokio::sync::broadcast;

use crate::config::Config;
use crate::proxy::{dial_order, system_lookup, LookupThreads};

pub type Bus = broadcast::Sender<Event>;
pub type HttpClient = Client<HttpsConnector<HttpConnector<SplitDns>>, Full<Bytes>>;

type Names = dyn Fn(String) -> BoxFuture<'static, (Vec<IpAddr>, String)> + Send + Sync;

/// Asks A and AAAA separately, so one answer is enough.
#[derive(Clone)]
pub struct SplitDns(Arc<Names>);

impl SplitDns {
    fn system() -> Self {
        // Do not use the egress proxy threads, which sandboxes can keep busy.
        static THREADS: LookupThreads = LookupThreads::new();
        Self(Arc::new(|host| Box::pin(async move { system_lookup(&host, &THREADS).await })))
    }

    /// A answers, AAAA never does.
    #[cfg(test)]
    pub fn without_aaaa(ip: IpAddr) -> Self {
        Self(Arc::new(move |_| {
            Box::pin(crate::proxy::either_family(async move { Ok(vec![ip]) }, std::future::pending()))
        }))
    }
}

impl tower_service::Service<Name> for SplitDns {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = BoxFuture<'static, std::io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let found = (self.0)(name.to_string());
        Box::pin(async move {
            let (ips, outcome) = found.await;
            if ips.is_empty() {
                return Err(std::io::Error::other(format!("dns lookup of {name} failed ({outcome})")));
            }
            Ok(dial_order(&ips, 0).into_iter())
        })
    }
}

pub fn bus() -> Bus {
    broadcast::channel(1024).0
}

/// Speaks http and https; `tls` decides whom an https peer has to be — the
/// control plane's CA (`tls::client_config`) or, for the egress proxy's event
/// sink, exactly this daemon's own certificate (`tls::pinned_config`).
pub fn http_client_with(tls: rustls::ClientConfig) -> HttpClient {
    http_client_on(tls, SplitDns::system())
}

pub fn http_client_on(tls: rustls::ClientConfig, dns: SplitDns) -> HttpClient {
    let mut tcp = HttpConnector::new_with_resolver(dns);
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_connect_timeout(Some(Duration::from_secs(5)));
    // Keepalive ends a connection whose peer vanished without a FIN.
    tcp.set_keepalive(Some(Duration::from_secs(30)));
    tcp.set_keepalive_interval(Some(Duration::from_secs(10)));
    tcp.set_keepalive_retries(Some(3));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp);
    Client::builder(TokioExecutor::new()).build(https)
}

/// http, plus https to anything the system bundle trusts.
pub fn http_client() -> HttpClient {
    http_client_with(crate::tls::client_config("").expect("no ca_file cannot fail"))
}

// Time and correlation live in `agent-core`, which both the daemon and the
// in-guest agent link, so there is exactly one implementation of each.
pub use agent_core::{now_ms, now_rfc3339, rfc3339_millis, Corr};

pub fn new_event(host_id: &str, sandbox_id: &str, corr: &Corr, ty: EventType, data: serde_json::Value) -> Event {
    Event {
        id: ulid::Ulid::new().to_string(),
        ts: now_rfc3339(),
        host_id: host_id.to_string(),
        sandbox_id: sandbox_id.to_string(),
        pi_session: corr.pi_session.clone(),
        tool_call_id: corr.tool_call_id.clone(),
        r#type: ty,
        data,
    }
}

// ------------------------------------------------------------------ tool calls

/// The last `CALLS_KEPT` tool calls forwarded to each sandbox, with the unix
/// millis each was first seen: what an `egress.*` event is attributed to, since
/// a proxy sees a connection and not the request that caused it. Process-wide
/// and keyed by sandbox id because the native tier builds its proxy inside the
/// backend, before `api` has a `Live` for the sandbox; the id is what both sides
/// hold. `api` writes it on every forward and clears it on every destroy, so it
/// is as big as the live table.
///
/// ponytail: concurrent calls on one sandbox are all attributed to the newest,
/// and a background process's traffic to whichever call ran last; a tunnel older
/// than every retained call goes to the oldest retained. Upgrade path: socket
/// to pid in the guest, which already maps every pid to its tool call.
static CALLS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, Calls>>> =
    std::sync::LazyLock::new(Default::default);

const CALLS_KEPT: usize = 16;

type Calls = std::collections::VecDeque<(String, i64)>;

fn push_call(calls: &mut Calls, tool_call_id: &str, ms: i64) {
    // A call's later requests (its fs reads, its next exec) are still that
    // call: it keeps the time it started at and its place in the history.
    if calls.back().is_some_and(|(id, _)| id == tool_call_id) {
        return;
    }
    calls.push_back((tool_call_id.to_string(), ms));
    if calls.len() > CALLS_KEPT {
        calls.pop_front();
    }
}

/// The newest call seen at or before `at`, else the oldest kept.
fn pick_call(calls: &Calls, at: i64) -> String {
    calls.iter().rev().find(|(_, ms)| *ms <= at).or(calls.front()).map(|(id, _)| id.clone()).unwrap_or_default()
}

pub fn note_call(sandbox_id: &str, corr: &Corr) {
    if !corr.tool_call_id.is_empty() {
        let mut all = CALLS.lock().expect("calls");
        push_call(all.entry(sandbox_id.to_string()).or_default(), &corr.tool_call_id, now_ms());
    }
}

/// The tool call an `egress.*` event belongs to. A tunnel's `egress.allow` is
/// sent when it closes (and from the proxy container, over the network), so it
/// is matched to the call that was current when it *opened*: now minus its
/// `duration_ms`, an interval, so no clock but ours is involved. A deny is sent
/// as it happens and carries none. Empty when no call has reached the sandbox.
pub fn egress_call(sandbox_id: &str, data: &serde_json::Value) -> String {
    let at = now_ms() - data.get("duration_ms").and_then(|d| d.as_i64()).unwrap_or(0);
    CALLS.lock().expect("calls").get(sandbox_id).map(|c| pick_call(c, at)).unwrap_or_default()
}

pub fn forget_call(sandbox_id: &str) {
    CALLS.lock().expect("calls").remove(sandbox_id);
}

pub const CALL_TIMEOUT: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 10_000 });

/// The status, and whether the control plane says that it removed this host.
async fn send_json(
    http: &HttpClient,
    method: &str,
    url: &str,
    token: &str,
    body: Vec<u8>,
) -> anyhow::Result<(u16, bool)> {
    let req = hyper::Request::builder()
        .method(method)
        .uri(url)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Full::new(Bytes::from(body)))?;
    tokio::time::timeout(CALL_TIMEOUT, async {
        let resp = http.request(req).await?;
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        Ok((status, crate::join::says_removed(status, &body)))
    })
    .await?
}

// ------------------------------------------------------------------ spool

/// How much undelivered event JSON is kept on disk. A day of a busy host is a
/// few MiB; past this the oldest batches go, because the newest are the ones an
/// operator is looking at when the control plane comes back.
const SPOOL_CAP: u64 = 64 * 1024 * 1024;

/// One batch per line (serde writes compact JSON, so a batch never contains a
/// newline). Append-only, which makes "replay in order" a plain read.
fn spool_path(cfg: &Config) -> std::path::PathBuf {
    std::path::Path::new(&cfg.state_dir).join("events.spool")
}

/// Appends a batch and trims the file back under `SPOOL_CAP` from the front.
/// Returns how many older batches that cost.
fn spool_push(path: &std::path::Path, body: &[u8]) -> std::io::Result<usize> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(body)?;
    f.write_all(b"\n")?;
    if f.metadata()?.len() <= SPOOL_CAP {
        return Ok(0);
    }
    drop(f);
    let all = std::fs::read(path)?;
    let mut lines: Vec<&[u8]> = all.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    let mut dropped = 0;
    let mut total: u64 = lines.iter().map(|l| l.len() as u64 + 1).sum();
    // Keep well below the cap, else each push rewrites the file.
    while total > SPOOL_CAP / 10 * 9 && !lines.is_empty() {
        total -= lines.remove(0).len() as u64 + 1;
        dropped += 1;
    }
    let mut out = Vec::with_capacity(total as usize);
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    std::fs::write(path, out)?;
    Ok(dropped)
}

const REPLAY_LINES: usize = 256;
const REPLAY_BYTES: usize = 4 * 1024 * 1024;

/// Returns the oldest batches, which stay in the file.
fn spool_peek(path: &std::path::Path) -> Vec<Vec<u8>> {
    use std::io::BufRead;
    let Ok(f) = std::fs::File::open(path) else { return Vec::new() };
    let (mut lines, mut bytes) = (Vec::new(), 0);
    for line in std::io::BufReader::new(f).split(b'\n').map_while(Result::ok) {
        bytes += line.len();
        lines.push(line);
        if lines.len() >= REPLAY_LINES || bytes >= REPLAY_BYTES {
            break;
        }
    }
    lines
}

fn spool_done(path: &std::path::Path, done: &[Vec<u8>], left: &[Vec<u8>]) -> std::io::Result<()> {
    use std::io::{BufRead, Seek, Write};
    let mut from = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut first = Vec::new();
    from.read_until(b'\n', &mut first)?;
    first.pop();
    // The cap can have removed some of `done` since the peek.
    let still = done.iter().position(|d| *d == first).unwrap_or(done.len());
    let skip: u64 = done[still..].iter().map(|d| d.len() as u64 + 1).sum();
    from.seek(std::io::SeekFrom::Start(skip))?;
    let tmp = path.with_extension("spool.tmp");
    let mut to = std::fs::File::create(&tmp)?;
    for l in left {
        to.write_all(l)?;
        to.write_all(b"\n")?;
    }
    std::io::copy(&mut from, &mut to)?;
    if to.metadata()?.len() == 0 {
        std::fs::remove_file(&tmp)?;
        return std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)
}

#[derive(Debug, PartialEq)]
enum Posted {
    Taken,
    /// The content was refused, so a retry cannot help.
    Dropped,
    /// Parts to send again, in this order.
    Failed(Vec<Vec<u8>>),
}

fn halves(batch: &[u8]) -> Option<[Vec<u8>; 2]> {
    let mut events: Vec<serde_json::Value> = serde_json::from_slice(batch).ok()?;
    if events.len() < 2 {
        return None;
    }
    let second = events.split_off(events.len() / 2);
    Some([serde_json::to_vec(&events).ok()?, serde_json::to_vec(&second).ok()?])
}

async fn post_batch(
    http: &HttpClient,
    url: &str,
    token: &str,
    body: Vec<u8>,
    metrics: &crate::metrics::Metrics,
) -> Posted {
    // Pop from the end, so the next part to send is last.
    let mut parts = vec![body];
    let mut taken = false;
    while let Some(part) = parts.pop() {
        let (status, _) = send_json(http, "POST", url, token, part.clone()).await.unwrap_or_default();
        match status {
            200..300 => taken = true,
            400 | 413 => match halves(&part).filter(|_| status == 413) {
                Some([first, second]) => parts.extend([second, first]),
                None => {
                    tracing::warn!(status, bytes = part.len(), "the control plane refused an event batch; dropped");
                    metrics.batch_dropped();
                }
            },
            _ => {
                parts.push(part);
                parts.reverse();
                return Posted::Failed(parts);
            }
        }
    }
    if taken {
        Posted::Taken
    } else {
        Posted::Dropped
    }
}

/// Sends part of the spool, oldest first; returns whether to continue.
async fn replay_spool(
    http: &HttpClient,
    url: &str,
    token: &str,
    spool: &std::path::Path,
    metrics: &crate::metrics::Metrics,
) -> bool {
    let lines = spool_peek(spool);
    let (mut done, mut left) = (0, Vec::new());
    for line in &lines {
        match post_batch(http, url, token, line.clone(), metrics).await {
            Posted::Taken => metrics.replayed(1),
            Posted::Dropped => {}
            Posted::Failed(parts) => {
                left = parts;
                break;
            }
        }
        done += 1;
    }
    let failed = !left.is_empty();
    if failed && left[0] != lines[done] {
        done += 1; // partly taken
    } else {
        left.clear();
    }
    if done > 0 {
        if let Err(e) = spool_done(spool, &lines[..done], &left) {
            tracing::warn!(error = %e, "event spool not shortened; the control plane gets some events twice");
        }
    }
    !failed && done > 0 && spool.exists()
}

/// Events in memory above this number go to the spool.
const BATCH_MAX: usize = 2000;

/// Flusher ticks between two attempts at a spool nobody else is going to touch.
/// An idle host that was partitioned has no new events to piggyback a replay on,
/// so the spool needs a clock of its own; 30 s because by then nobody is waiting
/// on those events, only on their eventually arriving.
const SPOOL_RETRY_TICKS: u32 = 30;

/// Whether an idle tick should go at the spool by itself. Split out so the
/// policy is checkable without a clock.
fn retry_due(since_replay: u32, spool_exists: bool) -> bool {
    spool_exists && since_replay >= SPOOL_RETRY_TICKS
}

/// Batches the bus to `SBX_CP_URL/api/events` every second — at once for a
/// lifecycle event, which the control plane's placement reads. A batch the control
/// plane will not take is spooled to `<state_dir>/events.spool` and replayed as
/// soon as delivery works again — on the next batch, or on the retry tick when
/// the host has gone quiet. So a control plane that restarts, or a host briefly
/// partitioned from it, costs no events rather than three seconds' worth. The
/// control plane is still an observer, never a dependency: the spool is capped
/// and the daemon never blocks on it.
pub fn spawn_flusher(cfg: Arc<Config>, bus: Bus, http: HttpClient, metrics: Arc<crate::metrics::Metrics>) {
    let Some(cp) = cfg.cp_url.clone() else { return };
    // Subscribed here, not inside the task: the bus drops what it has no
    // receiver for, and the caller emits (startup reconciliation) as soon as
    // this returns.
    let mut rx = bus.subscribe();
    tokio::spawn(async move {
        let url = format!("{cp}/api/events");
        let (spool, token) = (spool_path(&cfg), cfg.host_token.clone());
        let mut batch: Vec<Event> = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut since_replay = 0u32;
        // A lifecycle change does not wait for the tick: the control plane's capacity
        // arithmetic reads it, and on a small host a create that follows a destroy
        // within the second would be a 503.
        let lifecycle = |e: &Event| {
            matches!(
                e.r#type,
                EventType::SandboxReady
                    | EventType::SandboxDestroyed
                    | EventType::SandboxStopped
                    | EventType::SandboxStarted
            )
        };
        loop {
            tokio::select! {
                _ = std::future::ready(()), if batch.iter().any(lifecycle) => {}
                r = rx.recv() => match r {
                    Ok(e) => {
                        batch.push(e);
                        if batch.len() < BATCH_MAX {
                            continue;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(dropped = n, "event bus lagged");
                        continue;
                    }
                    Err(_) => return,
                },
                _ = tick.tick() => {
                    since_replay += 1;
                    // Ask the spool, because nothing new can prove delivery.
                    if batch.is_empty() && !retry_due(since_replay, spool.exists()) {
                        continue;
                    }
                }
            }
            let body = (!batch.is_empty()).then(|| serde_json::to_vec(&batch).unwrap_or_default());
            batch.clear();
            since_replay = 0;
            let keep = |part: &[u8]| match spool_push(&spool, part) {
                Ok(dropped) => metrics.spooled(1, dropped as u64),
                Err(e) => tracing::warn!(error = %e, "event batch lost: spool unwritable"),
            };
            let deliver = async {
                if let Some(body) = body {
                    if let Posted::Failed(left) = post_batch(&http, &url, &token, body, &metrics).await {
                        left.iter().for_each(|part| keep(part));
                        return false;
                    }
                }
                replay_spool(&http, &url, &token, &spool, &metrics).await
            };
            tokio::pin!(deliver);
            // The bus is small, so read it while the control plane is slow.
            loop {
                tokio::select! {
                    more = &mut deliver => {
                        if more {
                            since_replay = SPOOL_RETRY_TICKS;
                        }
                        break;
                    }
                    r = rx.recv() => match r {
                        Ok(e) => {
                            batch.push(e);
                            if batch.len() >= BATCH_MAX {
                                keep(&serde_json::to_vec(&batch).unwrap_or_default());
                                metrics.overflowed(batch.len() as u64);
                                batch.clear();
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!(dropped = n, "event bus lagged")
                        }
                        Err(_) => {
                            deliver.await;
                            return;
                        }
                    },
                }
            }
        }
    });
}

async fn follow(state: &crate::api::AppState, next: crate::join::Next) {
    use crate::join::Next;
    match next {
        Next::Nothing => {}
        Next::Evacuate { first } => {
            if first {
                tracing::error!("the control plane says that this host was removed; destroying its sandboxes");
            }
            crate::api::evacuate(state).await;
        }
        Next::Resume => state.pool.pause(false).await,
    }
}

/// Registers with the control plane on start, then heartbeats every 10 s.
pub fn spawn_registrar(cfg: Arc<Config>, http: HttpClient, state: crate::api::AppState) {
    let Some(cp) = cfg.cp_url.clone() else { return };
    tokio::spawn(async move {
        let reg = HostRegister {
            host_id: cfg.host_id.clone(),
            url: match cfg.tunnel {
                true => format!("tunnel://{}", cfg.host_id),
                false => cfg.public_base(),
            },
            backend: cfg.primary_backend().to_string(),
            capacity: cfg.pool_size * 8,
            // D25: what the host can actually do, the same list `/healthz` reports —
            // never the configured wish list.
            tiers: state.caps.tiers().iter().map(|t| t.to_string()).collect(),
            tls_fingerprint: state.tls_fingerprint.clone(),
            // v4c: the capabilities behind `tiers`, so the Hosts page can say why.
            caps: state.host_caps.clone(),
            policy: crate::api::policy_summary(&cfg),
            version: proto::VERSION.to_string(),
            boot_id: ulid::Ulid::new().to_string(),
        };
        let register = || async {
            let body = serde_json::to_vec(&reg).unwrap_or_default();
            send_json(&http, "POST", &format!("{cp}/api/hosts/register"), &cfg.host_token, body)
                .await
                .unwrap_or_default()
        };
        let mut removal = crate::join::Removal::default();
        loop {
            let (s, removed) = register().await;
            let refused = crate::join::refused(&cfg, s, removed);
            follow(&state, removal.answered(&cfg, s, removed, std::time::Instant::now())).await;
            match s {
                200..300 => break,
                _ if refused => tokio::time::sleep(crate::join::REFUSED_RETRY).await,
                _ => {
                    tracing::warn!("host register failed; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            let hb = Heartbeat { pool: state.pool.stats().await, sandboxes: state.list().await, now: now_rfc3339() };
            let body = serde_json::to_vec(&hb).unwrap_or_default();
            let url = format!("{cp}/api/hosts/{}/heartbeat", cfg.host_id);
            let answer = send_json(&http, "PUT", &url, &cfg.host_token, body).await;
            let (status, removed) = *answer.as_ref().unwrap_or(&(0, false));
            let (ok, refused) = ((200..300).contains(&status), crate::join::refused(&cfg, status, removed));
            follow(&state, removal.answered(&cfg, status, removed, std::time::Instant::now())).await;
            match answer {
                Ok(_) if ok => {}
                Ok(_) if refused => tick.reset_after(crate::join::REFUSED_RETRY),
                // The control plane forgot us (fresh database, failover): re-register
                // rather than heartbeat into the void until someone restarts us.
                Ok(_) => {
                    tracing::warn!(status, "heartbeat rejected; re-registering");
                    let _ = register().await;
                }
                Err(e) => tracing::warn!(error = %e, "heartbeat failed"),
            }
        }
    });
}

/// Egress rules that only make sense with the whole stream in view (protocol
/// §1.1): a burst of denials for one sandbox, and any attempt at a cloud
/// metadata endpoint. Both run here rather than in the proxy because the proxy
/// is per-connection and stateless by design.
///
/// design: the burst window is a per-sandbox vector of timestamps, trimmed on
/// each event. Bounded by the 10 s window, so it cannot grow.
pub fn spawn_egress_rules(bus: Bus, host_id: String) {
    const WINDOW_MS: i64 = 10_000;
    const BURST: usize = 5;
    // The same list the in-sandbox rules scan command lines for, so the two
    // feeds never disagree about what counts as a metadata endpoint.
    use agent_core::rules::METADATA_HOSTS as METADATA;

    // Subscribed here, not inside the task: a broadcast receiver only sees what
    // is sent after it exists, and the caller sends as soon as this returns.
    let mut rx = bus.subscribe();
    tokio::spawn(async move {
        let mut denies: std::collections::HashMap<String, Vec<i64>> = Default::default();
        let mut burst_reported: std::collections::HashMap<String, i64> = Default::default();
        loop {
            let e = match rx.recv().await {
                Ok(e) => e,
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // One burst must not silence metadata/egress alerts host-wide.
                    tracing::warn!(dropped = n, "egress rules lagged");
                    continue;
                }
                Err(_) => return,
            };
            if e.r#type == EventType::SandboxDestroyed {
                denies.remove(&e.sandbox_id);
                burst_reported.remove(&e.sandbox_id);
            }
            if !matches!(e.r#type, EventType::EgressAllow | EventType::EgressDeny) {
                continue;
            }
            let corr = Corr { pi_session: e.pi_session.clone(), tool_call_id: e.tool_call_id.clone() };
            let host = e.data["host"].as_str().unwrap_or("").to_string();
            let alert = |rule: &str, sev: proto::Severity, msg: String, data: serde_json::Value| {
                let mut d = serde_json::json!({"severity": sev, "rule": rule, "msg": msg});
                d.as_object_mut().unwrap().insert("evidence".into(), data);
                let _ = bus.send(new_event(&host_id, &e.sandbox_id, &corr, EventType::SecurityAlert, d));
            };

            if METADATA.iter().any(|m| host.contains(m)) {
                alert(
                    proto::rules::METADATA_PROBE,
                    proto::Severity::High,
                    format!("attempt to reach the cloud metadata endpoint {host}"),
                    e.data.clone(),
                );
            }
            if e.r#type != EventType::EgressDeny {
                continue;
            }
            let now = now_ms();
            let v = denies.entry(e.sandbox_id.clone()).or_default();
            v.push(now);
            v.retain(|t| now - *t <= WINDOW_MS);
            let last = burst_reported.get(&e.sandbox_id).copied().unwrap_or(0);
            if v.len() >= BURST && now - last > WINDOW_MS {
                burst_reported.insert(e.sandbox_id.clone(), now);
                alert(
                    proto::rules::EGRESS_DENY_BURST,
                    proto::Severity::Medium,
                    format!("{} egress denials in {}s", v.len(), WINDOW_MS / 1000),
                    serde_json::json!({"count": v.len(), "last_host": host}),
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spool_take(path: &std::path::Path) -> Vec<Vec<u8>> {
        let Ok(all) = std::fs::read(path) else { return Vec::new() };
        std::fs::remove_file(path).unwrap();
        all.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(<[u8]>::to_vec).collect()
    }

    #[tokio::test]
    async fn a_long_spool_goes_in_parts_while_new_events_go_behind_it() {
        let got: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let g = got.clone();
        let app = axum::Router::new().fallback(move |b: String| async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            g.lock().unwrap().push(b);
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("sbx-spool-long-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::resolve(crate::config::FileConfig::default());
        (cfg.state_dir, cfg.cp_url) = (dir.display().to_string(), Some(cp.clone()));
        let (spool, http, m) = (spool_path(&cfg), http_client(), crate::metrics::Metrics::new());
        let old = REPLAY_LINES * 2 + 10;
        for n in 0..old {
            spool_push(&spool, format!("[{{\"old\":{n}}}]").as_bytes()).unwrap();
        }
        assert!(replay_spool(&http, &format!("{cp}/api/events"), "t", &spool, &m).await, "there is more");
        assert_eq!(got.lock().unwrap().len(), REPLAY_LINES, "one part, not the whole spool");

        let bus = bus();
        spawn_flusher(Arc::new(cfg), bus.clone(), http, m.clone());
        let send = |n: usize| {
            let e = new_event("h", "s", &Corr::default(), EventType::SandboxReady, serde_json::json!({"new": n}));
            bus.send(e).unwrap();
        };
        send(0);
        while got.lock().unwrap().len() < REPLAY_LINES + 5 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // More events than memory can hold.
        let new = BATCH_MAX + 500;
        for n in 1..=new {
            send(n);
            if n % 500 == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        let all = async {
            while spool.exists()
                || got.lock().unwrap().iter().map(|b| b.matches("\"new\"").count()).sum::<usize>() <= new
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(15), all).await.expect("not all delivered");
        let got = got.lock().unwrap();
        let olds: Vec<_> = got.iter().filter(|b| b.contains("old")).cloned().collect();
        assert_eq!(olds, (0..old).map(|n| format!("[{{\"old\":{n}}}]")).collect::<Vec<_>>(), "in order, once each");
        assert!(m.render(&Default::default()).contains(&format!("sbx_events_overflowed_total {BATCH_MAX}")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_cap_can_trim_what_a_replay_already_sent() {
        let dir = std::env::temp_dir().join(format!("sbx-spool-trim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.spool");
        let line = |s: &str| s.as_bytes().to_vec();
        let fill = |all: &[&str]| all.iter().for_each(|l| assert_eq!(spool_push(&path, l.as_bytes()).unwrap(), 0));
        fill(&["c", "d", "e"]);
        spool_done(&path, &[line("a"), line("b"), line("c")], &[line("c2")]).unwrap();
        assert_eq!(spool_take(&path), [b"c2".to_vec(), b"d".to_vec(), b"e".to_vec()]);
        fill(&["d"]);
        spool_done(&path, &[line("a"), line("b")], &[]).unwrap();
        assert_eq!(spool_take(&path), [b"d".to_vec()], "nothing of it was left");
        fill(&["a"]);
        spool_done(&path, &[line("a")], &[]).unwrap();
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A batch the control plane refuses must come back, in order, and the cap
    /// must drop the *oldest* — the ones an operator has already stopped caring
    /// about — rather than refusing to take the newest.
    #[test]
    fn the_spool_replays_in_order_and_forgets_the_oldest_first() {
        let dir = std::env::temp_dir().join(format!("sbx-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.spool");

        for b in [&b"[1]"[..], b"[2]", b"[3]"] {
            assert_eq!(spool_push(&path, b).unwrap(), 0, "nothing near the cap yet");
        }
        assert_eq!(spool_take(&path), vec![b"[1]".to_vec(), b"[2]".to_vec(), b"[3]".to_vec()]);
        assert!(spool_take(&path).is_empty(), "taking it empties the file");

        // Over the cap: the front goes, the newest batch stays.
        let big = vec![b'x'; (SPOOL_CAP / 4) as usize];
        let mut dropped = 0;
        for _ in 0..6 {
            dropped += spool_push(&path, &big).unwrap();
        }
        assert!(dropped > 0, "the cap has to bite");
        let held = spool_take(&path);
        assert!(!held.is_empty() && held.iter().all(|b| b.len() == big.len()), "{} batches", held.len());
        assert!(
            held.iter().map(|b| b.len() as u64 + 1).sum::<u64>() <= SPOOL_CAP,
            "what is left must be under the cap",
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An idle host retries its spool on its own clock: with nothing new to
    /// piggyback a replay on, the tick is the only thing that can drain it, and
    /// a tick must not go at a spool that is not there.
    #[test]
    fn an_idle_tick_retries_the_spool_on_its_own() {
        assert!(!retry_due(0, true), "not on every tick");
        assert!(!retry_due(SPOOL_RETRY_TICKS - 1, true));
        assert!(retry_due(SPOOL_RETRY_TICKS, true), "an idle host must get there by itself");
        assert!(retry_due(SPOOL_RETRY_TICKS + 5, true));
        assert!(!retry_due(SPOOL_RETRY_TICKS, false), "nothing spooled, nothing to do");
    }

    /// The replay itself, against a control plane that is back: everything held
    /// back is delivered, in the order it was spooled, and the file goes.
    #[tokio::test]
    async fn a_reachable_control_plane_drains_the_whole_spool() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let got: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        // How many more posts this control plane will take before it "goes away".
        let allow = Arc::new(AtomicUsize::new(0));
        let (g, r) = (got.clone(), allow.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/api/events",
                axum::routing::post(move |b: axum::body::Bytes| {
                    let (g, r) = (g.clone(), r.clone());
                    async move {
                        if r.load(Ordering::SeqCst) == 0 {
                            return axum::http::StatusCode::SERVICE_UNAVAILABLE;
                        }
                        r.fetch_sub(1, Ordering::SeqCst);
                        g.lock().unwrap().push(String::from_utf8_lossy(&b).into_owned());
                        axum::http::StatusCode::NO_CONTENT
                    }
                }),
            );
            axum::serve(l, app).await.unwrap()
        });

        let dir = std::env::temp_dir().join(format!("sbx-spool-drain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spool = dir.join("events.spool");
        for b in [&b"[{\"a\":1}]"[..], b"[{\"a\":2}]", b"[{\"a\":3}]"] {
            spool_push(&spool, b).unwrap();
        }
        let (url, http, m) =
            (format!("http://127.0.0.1:{port}/api/events"), http_client(), crate::metrics::Metrics::new());

        // Away again after the first batch: the rest must go back, in order.
        allow.store(1, Ordering::SeqCst);
        replay_spool(&http, &url, "t", &spool, &m).await;
        assert_eq!(got.lock().unwrap().as_slice(), [r#"[{"a":1}]"#]);
        assert_eq!(spool_take(&spool), vec![b"[{\"a\":2}]".to_vec(), b"[{\"a\":3}]".to_vec()]);
        for b in [&b"[{\"a\":2}]"[..], b"[{\"a\":3}]"] {
            spool_push(&spool, b).unwrap();
        }

        // Back for good: the whole spool goes, oldest first, and the file with it.
        allow.store(100, Ordering::SeqCst);
        replay_spool(&http, &url, "t", &spool, &m).await;
        assert_eq!(
            got.lock().unwrap().as_slice(),
            [r#"[{"a":1}]"#, r#"[{"a":2}]"#, r#"[{"a":3}]"#],
            "delivered in the order they were spooled",
        );
        assert!(!spool.exists(), "and nothing is left holding it");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A refused batch must not block the batches behind it; other failures keep it.
    #[tokio::test]
    async fn a_batch_the_control_plane_refuses_is_dropped_and_blocks_nothing() {
        let got: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let g = got.clone();
        let app = axum::Router::new().fallback(move |b: String| {
            let g = g.clone();
            async move {
                let status = [("bad", 400), ("big", 413), ("busy", 503), ("auth", 401)];
                let status = status.iter().find(|(word, _)| b.contains(word)).map_or(204, |(_, s)| *s);
                if status == 204 {
                    g.lock().unwrap().push(b);
                }
                axum::http::StatusCode::from_u16(status).unwrap()
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("sbx-spool-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::resolve(crate::config::FileConfig::default());
        (cfg.state_dir, cfg.cp_url) = (dir.display().to_string(), Some(cp.clone()));
        let (spool, http, m) = (spool_path(&cfg), http_client(), crate::metrics::Metrics::new());
        let batches = |n: u32| format!("outcome=\"dropped\"}} {n}\n");

        for b in ["bad", "one", "big", "two", "busy", "bad", "three"] {
            spool_push(&spool, b.as_bytes()).unwrap();
        }
        replay_spool(&http, &format!("{cp}/api/events"), "t", &spool, &m).await;
        assert_eq!(*got.lock().unwrap(), ["one", "two"]);
        assert_eq!(spool_take(&spool), [&b"busy"[..], b"bad", b"three"], "a 503 keeps it and all behind it");
        assert!(m.render(&Default::default()).contains(&batches(2)));

        got.lock().unwrap().clear();
        let bus = bus();
        spawn_flusher(Arc::new(cfg), bus.clone(), http, m.clone());
        for msg in ["bad", "auth", "fine"] {
            let data = serde_json::json!({"msg": msg});
            bus.send(new_event("h", "s", &Corr::default(), EventType::SandboxReady, data)).unwrap();
            // Events that arrive during a call go in the next batch.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let fine = async {
            while !got.lock().unwrap().iter().any(|b| b.contains("fine")) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // A replay removes the file for a moment.
            while !std::fs::read_to_string(&spool).is_ok_and(|s| s.contains("auth") && !s.contains("bad")) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), fine).await.expect("stuck behind the refused batch");
        assert!(m.render(&Default::default()).contains(&batches(3)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_control_plane_is_reached_by_name_without_an_aaaa_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, axum::Router::new().fallback(|| async { "ok" })).await.unwrap() });
        let tls = || crate::tls::client_config("").unwrap();
        let http = http_client_on(tls(), SplitDns::without_aaaa("127.0.0.1".parse().unwrap()));
        let t = std::time::Instant::now();
        let (status, _) = send_json(&http, "GET", &format!("http://cp.example:{port}/"), "t", vec![]).await.unwrap();
        assert!(status == 200 && t.elapsed() < Duration::from_secs(1), "{status} after {:?}", t.elapsed());

        let none = SplitDns(Arc::new(|_| Box::pin(async { (vec![], "A: none, AAAA: timeout".to_string()) })));
        let e = send_json(&http_client_on(tls(), none), "GET", "http://cp.example/", "t", vec![]).await.unwrap_err();
        assert!(format!("{e:#}").contains("dns lookup of cp.example failed (A: none, AAAA: timeout)"), "{e:#}");
        let (status, _) =
            send_json(&http_client(), "GET", &format!("http://localhost:{port}/"), "t", vec![]).await.unwrap();
        assert_eq!(status, 200, "the system resolver");
    }

    #[tokio::test]
    async fn a_control_plane_that_never_answers_sends_every_event_to_the_spool() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = std::env::temp_dir().join(format!("sbx-spool-hole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::resolve(crate::config::FileConfig::default());
        (cfg.state_dir, cfg.cp_url) = (dir.display().to_string(), Some(format!("http://{}", l.local_addr().unwrap())));
        let (spool, bus) = (spool_path(&cfg), bus());
        spawn_flusher(Arc::new(cfg), bus.clone(), http_client(), crate::metrics::Metrics::new());
        let send = |ty, n: usize| {
            bus.send(new_event("h", "s", &Corr::default(), ty, serde_json::json!({"n": n}))).unwrap();
        };
        send(EventType::SandboxReady, 0);
        tokio::time::sleep(CALL_TIMEOUT / 5).await;
        // Send more events than the bus holds while the first call hangs.
        for n in 1..=3000 {
            send(EventType::FileRead, n);
            if n % 100 == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        let count = || {
            let all = std::fs::read(&spool).unwrap_or_default();
            let lines = all.split(|b| *b == b'\n').filter(|l| !l.is_empty());
            lines.map(|l| serde_json::from_slice::<Vec<serde_json::Value>>(l).unwrap().len()).sum::<usize>()
        };
        let spooled = async {
            while count() < 3001 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let r = tokio::time::timeout(Duration::from_secs(8), spooled).await;
        assert!(r.is_ok(), "{} of 3001 spooled", count());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a single event that is too large is lost.
    #[tokio::test]
    async fn a_batch_too_big_for_one_request_goes_in_parts() {
        let got: Arc<std::sync::Mutex<Vec<i64>>> = Default::default();
        let away = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (g, a) = (got.clone(), away.clone());
        let app = axum::Router::new().fallback(move |b: axum::Json<Vec<serde_json::Value>>| {
            let (g, a) = (g.clone(), a.clone());
            async move {
                let ids: Vec<i64> = b.0.iter().map(|e| e["n"].as_i64().unwrap()).collect();
                if ids.len() > 2 || ids.contains(&3) {
                    return axum::http::StatusCode::PAYLOAD_TOO_LARGE;
                }
                if ids.contains(&5) && a.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return axum::http::StatusCode::SERVICE_UNAVAILABLE;
                }
                g.lock().unwrap().extend(ids);
                axum::http::StatusCode::NO_CONTENT
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api/events", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("sbx-spool-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (spool, http, m) = (dir.join("events.spool"), http_client(), crate::metrics::Metrics::new());
        let all: Vec<_> = (0..8).map(|n| serde_json::json!({"n": n})).collect();
        spool_push(&spool, &serde_json::to_vec(&all).unwrap()).unwrap();
        spool_push(&spool, br#"[{"n":8}]"#).unwrap();

        replay_spool(&http, &url, "t", &spool, &m).await;
        assert_eq!(*got.lock().unwrap(), [0, 1, 2]);
        replay_spool(&http, &url, "t", &spool, &m).await;
        assert_eq!(*got.lock().unwrap(), [0, 1, 2, 4, 5, 6, 7, 8], "all but the one too big by itself, once each");
        assert!(!spool.exists());
        assert!(m.render(&Default::default()).contains("outcome=\"dropped\"} 1\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What was seen on the Mac vm tier: call A's curl ends, call B starts, and
    /// only then does A's `egress.allow` (sent at tunnel close) arrive. It
    /// belongs to A, because the tunnel opened while A was the newest call.
    #[test]
    fn a_tunnel_belongs_to_the_call_that_was_current_when_it_opened() {
        let mut c = Calls::new();
        push_call(&mut c, "tc-a", 1_000);
        push_call(&mut c, "tc-a", 1_200); // A's next request: still A, from 1_000
        push_call(&mut c, "tc-b", 1_907);
        // Arrives at 1_963 after a 500 ms tunnel: opened at 1_463.
        assert_eq!(pick_call(&c, 1_963 - 500), "tc-a");
        assert_eq!(pick_call(&c, 1_963), "tc-b", "a deny, sent as it happens, is the newest's");
        assert_eq!(pick_call(&c, 1_000), "tc-a", "at the very millisecond A was seen");
        assert_eq!(pick_call(&Calls::new(), 5), "", "nothing ran there");
    }

    /// The history is bounded, so a tunnel that opened before every call still
    /// kept goes to the oldest one kept: never to nobody, never to the newest.
    #[test]
    fn a_tunnel_older_than_the_history_goes_to_the_oldest_kept_call() {
        let mut c = Calls::new();
        for i in 0..(CALLS_KEPT as i64 + 4) {
            push_call(&mut c, &format!("tc-{i}"), 1_000 + i * 10);
        }
        assert_eq!(c.len(), CALLS_KEPT, "bounded");
        assert_eq!(pick_call(&c, 0), "tc-4", "the first four were dropped; the oldest kept is tc-4");
        assert_eq!(pick_call(&c, 1_000 + 45), "tc-4");
        assert_eq!(pick_call(&c, 1_000 + 55), "tc-5");
        assert_eq!(pick_call(&c, i64::MAX), format!("tc-{}", CALLS_KEPT + 3));
    }

    #[test]
    fn timestamps_match_the_protocol_shape() {
        assert_eq!(rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_millis(1_757_325_600_123), "2025-09-08T10:00:00.123Z");
    }

    /// Five denials inside the window raise exactly one burst alert, and a
    /// metadata host raises its own regardless of the decision.
    #[tokio::test]
    async fn egress_rules_fire_once_per_burst() {
        let bus = bus();
        spawn_egress_rules(bus.clone(), "h".into());
        let mut rx = bus.subscribe();
        let deny = |host: &str| {
            new_event(
                "h",
                "sbx_1",
                &Corr::default(),
                EventType::EgressDeny,
                serde_json::json!({"host": host, "port": 443, "bytes": 0}),
            )
        };
        for _ in 0..6 {
            let _ = bus.send(deny("evil.example"));
        }
        let _ = bus.send(deny("169.254.169.254"));

        let mut bursts = 0;
        let mut metadata = 0;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await {
                Ok(Ok(e)) if e.r#type == EventType::SecurityAlert => match e.data["rule"].as_str() {
                    Some("egress.deny_burst") => bursts += 1,
                    Some("metadata.probe") => metadata += 1,
                    _ => {}
                },
                Ok(Ok(_)) => {}
                _ => break,
            }
        }
        assert_eq!(bursts, 1, "one alert per burst, not one per denial");
        assert_eq!(metadata, 1);
    }

    /// A flood that overruns the bus before the rules task runs must not end
    /// it: the metadata alert behind the flood still fires.
    #[tokio::test]
    async fn egress_rules_survive_lag() {
        let bus = bus();
        spawn_egress_rules(bus.clone(), "h".into());
        let mut rx = bus.subscribe();
        let deny = |host: &str| {
            new_event(
                "h",
                "sbx_1",
                &Corr::default(),
                EventType::EgressDeny,
                serde_json::json!({"host": host, "port": 443, "bytes": 0}),
            )
        };
        // No await between the sends, so the rules task cannot drain any of
        // them: 1,100 > the bus capacity.
        for i in 0..1100 {
            let _ = bus.send(deny(&format!("noise{i}.example")));
        }
        let _ = bus.send(deny("169.254.169.254"));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut metadata = 0;
        while tokio::time::Instant::now() < deadline && metadata == 0 {
            match tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await {
                Ok(Ok(e)) if e.r#type == EventType::SecurityAlert && e.data["rule"] == "metadata.probe" => {
                    metadata += 1
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert_eq!(metadata, 1, "the alert behind a lagging burst still fires");
    }
}
