//! qafas's HTTP surface (protocol §3), including the agent reverse proxy —
//! the one place that sees every tool call and therefore the only place that
//! needs to emit events.
//!
//! The tier is invisible above this layer. A native sandbox's `Connector` is a
//! loopback port this same process serves; a VM sandbox's is a published
//! container port; a remote sandbox's is a vsock socket. Everything below
//! `send()` is identical, which is why `/exec` behaves the same on all three.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::ws::{Message as AxMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proto::{
    hmac_token, ClientEvent, CreateSandboxReq, CreateSandboxResp, Event, EventType, ExecFrame, ExecReq, ExecResp,
    Isolation, QafasHealthz, SandboxInfo, SandboxState,
};
use serde_json::json;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as TgMsg;

use crate::backend::{Backend, Conn, Connector, Sandbox, Spec, Verb};
use crate::config::Config;
#[cfg(test)]
use crate::events::now_rfc3339;
use crate::events::{new_event, now_ms, rfc3339_millis, Bus, Corr};
use crate::metrics::{Gauges, Metrics};
use crate::policy::{self, Caps};
use crate::pool::Pool;
use crate::tools::{self, Templates};

pub type AgentClient = Client<HttpConnector, axum::body::Body>;

pub struct Live {
    pub sb: Sandbox,
    pub pi_session: String,
    pub isolation: Isolation,
    /// The backend that made it, so `destroy` goes to the right one.
    pub backend: Arc<dyn Backend>,
    /// Unix millis of the last request. The reaper reads it; the proxy writes it.
    pub last_activity: AtomicI64,
    in_flight: std::sync::Mutex<Hold>,
    max_hold_secs: u64,
    reaping: std::sync::atomic::AtomicBool,
    pub ttl_secs: u64,
    /// v3.
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub created_ms: i64,
    /// v3 timers, v4-resolved: the request's value, else the daemon default, so
    /// `SandboxInfo` reports a number a client can count down from. `0` disables.
    pub auto_stop_secs: Option<u64>,
    pub auto_archive_secs: Option<u64>,
    pub auto_delete_secs: Option<u64>,
    pub max_age_secs: Option<u64>,
    /// v4. `POST /sandboxes {env}`, kept so a wake can hand it to the guest again.
    pub env: BTreeMap<String, String>,
    /// v2 `egress_allow` and `trust` from the create request. The shared egress
    /// proxies (vm, remote) read them per peer address (`peer_lookup`): this
    /// entry, not the pool's, is what a warm sandbox handed out is held to.
    pub egress_allow: Vec<String>,
    pub trust: proto::Trust,
    /// v4. Highest multiple of `SBX_LONG_RUNNING_SECS` already alerted on, so
    /// the rule fires once per multiple rather than every 5 s.
    pub long_running_fired: std::sync::atomic::AtomicU64,
    /// Which guest event stream is current. `transition(Start)` bumps it when it
    /// dials a new one, which is what retires the old stream's redial loop.
    pub events_gen: std::sync::atomic::AtomicU64,
    /// v5 §3a. The size name (or `custom`), the ceilings it resolved to and who
    /// holds them (`kernel`/`daemon`). Fixed at create: a resize is a new
    /// sandbox, so nothing here changes under a reader.
    pub size: String,
    pub limits: proto::SandboxLimits,
    pub enforcement: String,
    /// v5 §3a. The last boundary sample, refreshed on the reaper's 5 s tick.
    /// `None` until the first one lands.
    pub usage: std::sync::Mutex<Option<proto::SandboxUsage>>,
    /// v3. `ready|busy` while it runs, then `paused|stopped|archived`, with the
    /// unix millis it last changed. A std mutex: every reader is synchronous.
    state: std::sync::Mutex<(SandboxState, i64)>,
    /// v3. Held for the length of a lifecycle verb, so two concurrent `stop`s
    /// cannot snapshot the same VM twice.
    pub op: Mutex<()>,
}

impl Live {
    pub fn state(&self) -> SandboxState {
        self.state.lock().expect("live state").0
    }
    /// Unix millis the state last changed at.
    pub fn changed_ms(&self) -> i64 {
        self.state.lock().expect("live state").1
    }
    pub fn set_state(&self, s: SandboxState) {
        *self.state.lock().expect("live state") = (s, now_ms());
    }
    /// Whether the guest is there to answer. Everything under `/agent` and the
    /// preview routes need this; `DELETE` works from every state (§3a).
    pub fn running(&self) -> bool {
        matches!(self.state(), SandboxState::Ready | SandboxState::Busy | SandboxState::Creating)
    }
    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.in_flight.lock().expect("in flight").work.len()
    }
    /// Time that work has held the idle timers without a gap; paused or stopped guests do none.
    fn held_ms(&self, now: i64) -> Option<i64> {
        let hold = self.in_flight.lock().expect("in flight");
        (!hold.work.is_empty() && self.running()).then(|| now - hold.since.max(self.changed_ms()))
    }
    fn over_hold(&self, now: i64) -> bool {
        self.max_hold_secs > 0 && self.held_ms(now).is_some_and(|ms| ms > self.max_hold_secs as i64 * 1000)
    }
    fn idle_ms(&self, now: i64) -> i64 {
        // Read this before `last_activity`: a guard stamps that, then leaves the map.
        if self.held_ms(now).is_some() && !self.over_hold(now) {
            return 0;
        }
        (now - self.last_activity.load(Ordering::Relaxed)).max(0)
    }
    pub fn idle_secs(&self, now: i64) -> u64 {
        (self.idle_ms(now) / 1000) as u64
    }
    /// v4. Seconds since the last start or create *while running*: `changed_ms`
    /// is set by every transition, and by create for the first one.
    pub fn running_secs(&self, now: i64) -> u64 {
        match self.running() {
            true => ((now - self.changed_ms()).max(0) / 1000) as u64,
            false => 0,
        }
    }
}

/// While one exists, `auto_stop` and the idle TTL do not fire.
struct InFlight(Arc<Live>, u64);

#[derive(Default)]
struct Hold {
    work: BTreeMap<u64, Work>,
    /// Unix millis when `work` last became non-empty.
    since: i64,
}

struct Work {
    corr: Corr,
    /// Start time of a session command that no request reports the end of.
    command: Option<i64>,
}

impl InFlight {
    fn new(l: &Arc<Live>, corr: &Corr, command: Option<i64>) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let mut hold = l.in_flight.lock().expect("in flight");
        if hold.work.is_empty() {
            hold.since = now_ms();
        }
        hold.work.insert(n, Work { corr: corr.clone(), command });
        drop(hold);
        l.last_activity.store(now_ms(), Ordering::Relaxed);
        Self(l.clone(), n)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.last_activity.store(now_ms(), Ordering::Relaxed);
        self.0.in_flight.lock().expect("in flight").work.remove(&self.1);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub pool: Pool,
    pub bus: Bus,
    pub live: Arc<Mutex<HashMap<String, Arc<Live>>>>,
    pub agent: AgentClient,
    pub caps: Caps,
    pub metrics: Arc<Metrics>,
    pub templates: Arc<Templates>,
    /// Present when this host serves the native tier.
    pub native: Option<Arc<crate::backend::native::Native>>,
    /// SHA-256 of the certificate we serve, lowercase hex; empty without TLS.
    pub tls_fingerprint: String,
    /// Sandbox ids destroyed but whose scoped tokens have not expired yet, with
    /// the unix second they can be forgotten at.
    ///
    /// design: an in-memory map, so a restart forgets it — which is safe here
    /// because a restart also forgets every sandbox the tokens could name. Move
    /// it to the store only if sandbox ids ever stop being random.
    pub revoked: Arc<Mutex<HashMap<String, u64>>>,
    /// v3. Named images and VM snapshots this host can create sandboxes from.
    pub snapshots: Arc<crate::snapshots::Store>,
    pub scans: Arc<crate::scan::Scans>,
    /// v4c. What `doctor` found: sent at registration, served by `GET /caps`.
    pub host_caps: proto::HostCaps,
    closing: tokio::sync::watch::Sender<bool>,
    /// Ping interval; a client silent for twice this time is gone.
    ws_ping: std::time::Duration,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, pool: Pool, bus: Bus, caps: Caps) -> Self {
        let templates = Arc::new(Templates::load(&cfg.templates));
        // v4c: every template this host holds is a template of its pooled runtime.
        let runtime = if caps.remote {
            "remote"
        } else if caps.vm {
            "vm"
        } else {
            ""
        };
        let snapshots = Arc::new(crate::snapshots::Store::load(&cfg, runtime));
        Self {
            snapshots,
            scans: Default::default(),
            cfg,
            pool,
            bus,
            live: Default::default(),
            agent: Client::builder(TokioExecutor::new()).build({
                let mut c = HttpConnector::new();
                c.set_nodelay(true); // a request body is several writes too (Nagle, as in `main`)
                c.set_connect_timeout(Some(std::time::Duration::from_secs(10)));
                // A guest on a dead node must not hold a request.
                c.set_keepalive(Some(std::time::Duration::from_secs(30)));
                c.set_keepalive_interval(Some(std::time::Duration::from_secs(10)));
                c.set_keepalive_retries(Some(3));
                c
            }),
            caps,
            metrics: Metrics::new(),
            templates,
            native: None,
            tls_fingerprint: String::new(),
            revoked: Default::default(),
            host_caps: Default::default(),
            closing: tokio::sync::watch::channel(false).0,
            ws_ping: std::time::Duration::from_secs(30),
        }
    }

    fn info(&self, l: &Live) -> SandboxInfo {
        let now = now_ms();
        SandboxInfo {
            id: l.sb.id.clone(),
            backend: l.backend.name().to_string(),
            template: l.sb.template.clone(),
            state: l.state(),
            workspace_path: l.sb.workspace_path.clone(),
            pi_session: l.pi_session.clone(),
            created_at: l.sb.created_at.clone(),
            ready_at: l.sb.ready_at.clone(),
            endpoint: self.endpoint(&l.sb.id),
            host_id: Some(self.cfg.host_id.clone()),
            isolation: l.isolation.as_str().to_string(),
            last_activity: Some(rfc3339_millis(now - l.idle_ms(now))),
            name: l.name.clone(),
            labels: l.labels.clone(),
            state_changed_at: Some(rfc3339_millis(l.changed_ms())),
            auto_stop_secs: l.auto_stop_secs,
            auto_archive_secs: l.auto_archive_secs,
            auto_delete_secs: l.auto_delete_secs,
            max_age_secs: l.max_age_secs,
            idle_secs: l.idle_secs(now),
            running_secs: l.running_secs(now),
            size: l.size.clone(),
            limits: Some(l.limits),
            enforcement: l.enforcement.clone(),
            usage: l.usage.lock().expect("usage").clone(),
        }
    }

    /// For `snapshots.rs`, which needs the sandbox a `sandbox_id` source names.
    pub async fn live_get(&self, id: &str) -> Option<Arc<Live>> {
        self.live.lock().await.get(id).cloned()
    }

    /// Write this sandbox's row of the persisted table (`livetable`).
    /// A failed write keeps the old record.
    pub fn persist(&self, l: &Live) -> std::io::Result<()> {
        let r = crate::livetable::write(&self.cfg, l);
        self.record_written(&r);
        r
    }

    fn record_written(&self, r: &std::io::Result<()>) {
        static SAID: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        self.metrics.state_unwritable.store(r.is_err(), Ordering::Relaxed);
        let Err(e) = r else { return };
        let mut said = SAID.lock().expect("said");
        if said.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(60)) {
            *said = Some(std::time::Instant::now());
            tracing::error!(
                error = %e, dir = %crate::livetable::dir(&self.cfg).display(),
                "sandbox records cannot be written; a restart can lose sandboxes. Free space in the state directory",
            );
        }
    }

    pub fn forget(&self, id: &str) {
        if let Err(e) = crate::livetable::forget(&self.cfg, id) {
            tracing::warn!(error = %e, sandbox_id = %id, "sandbox table remove failed");
        }
    }

    /// Startup re-adoption of a record the previous run left behind. The state
    /// and its clock come back unchanged, so `auto_delete` counts from the
    /// original stop and not from the restart; `last_activity` restarts from
    /// now (it is not persisted per request). `false` when the backend cannot
    /// rebuild the sandbox, which leaves the record for the caller to drop.
    pub async fn adopt(&self, rec: &crate::livetable::LiveRecord, backend: Arc<dyn Backend>) -> bool {
        let Some(sb) = backend.adopt(rec) else { return false };
        // A dead worker parked nothing, and its pod died with it.
        let crashed = backend.name() == "kubernetes" && matches!(rec.state, SandboxState::Ready | SandboxState::Busy);
        let state = if crashed { (SandboxState::Stopped, now_ms()) } else { (rec.state, rec.state_changed_ms) };
        let enforcement = backend.enforcement().to_string();
        let l = Arc::new(Live {
            sb,
            pi_session: rec.pi_session.clone(),
            isolation: rec.isolation,
            backend,
            last_activity: AtomicI64::new(now_ms()),
            in_flight: Default::default(),
            max_hold_secs: self.cfg.max_hold_secs,
            reaping: Default::default(),
            ttl_secs: rec.ttl_secs,
            name: rec.name.clone(),
            labels: rec.labels.clone(),
            created_ms: rec.created_ms,
            auto_stop_secs: rec.auto_stop_secs,
            auto_archive_secs: rec.auto_archive_secs,
            auto_delete_secs: rec.auto_delete_secs,
            max_age_secs: rec.max_age_secs,
            env: rec.env.clone(),
            egress_allow: rec.egress_allow.clone(),
            trust: rec.trust,
            long_running_fired: Default::default(),
            events_gen: Default::default(),
            // v5 §3a: a record from a pre-v5 daemon has no size, so it comes
            // back as the default — which is what it was actually running under.
            size: if rec.size.is_empty() { proto::sizes::DEFAULT.to_string() } else { rec.size.clone() },
            limits: rec.limits.unwrap_or_else(|| self.cfg.default_limits()),
            enforcement,
            usage: Default::default(),
            state: std::sync::Mutex::new(state),
            op: Mutex::new(()),
        });
        if crashed {
            let _ = self.persist(&l);
            let corr = Corr { pi_session: rec.pi_session.clone(), tool_call_id: String::new() };
            self.emit(&rec.id, &corr, EventType::SandboxStopped, json!({"reason": "daemon_restart"}));
        }
        self.live.lock().await.insert(rec.id.clone(), l);
        true
    }

    pub fn endpoint(&self, id: &str) -> String {
        format!("{}/sandboxes/{id}/agent", self.cfg.public_base())
    }

    pub async fn list(&self) -> Vec<SandboxInfo> {
        self.live.lock().await.values().map(|l| self.info(l)).collect()
    }

    pub fn emit(&self, sandbox_id: &str, corr: &Corr, ty: EventType, data: serde_json::Value) {
        let _ = self.bus.send(new_event(&self.cfg.host_id, sandbox_id, corr, ty, data));
    }

    /// A request on its way to the guest: the idle clock restarts, and its tool
    /// call becomes the one this sandbox's `egress.*` is attributed to. Under the
    /// live lock, so a destroy's `forget_call` cannot be overtaken by it.
    async fn touch(&self, id: &str, corr: &Corr) -> Option<InFlight> {
        let live = self.live.lock().await;
        let busy = InFlight::new(live.get(id)?, corr, None);
        crate::events::note_call(id, corr);
        Some(busy)
    }

    /// The shared proxies' view of one peer address (`proxy::PeerLookup`). A
    /// stopped container's address can already be a new one's, so only a
    /// Read by the in-process proxy.
    pub fn peer_lookup(&self) -> crate::proxy::PeerLookup {
        let live = self.live.clone();
        Arc::new(move |ip| {
            let live = live.clone();
            Box::pin(async move { Ok(peer_of(&*live.lock().await, ip)) })
        })
    }
}

// ------------------------------------------------------------------ auth

/// Static admin token, or an HMAC token scoped to one sandbox (protocol §5).
pub struct Auth {
    admin: bool,
    sandbox: Option<String>,
}

impl Auth {
    pub fn allows(&self, id: &str) -> bool {
        self.admin || self.sandbox.as_deref() == Some(id)
    }
}

/// Host-wide routes. A scoped token speaks for one sandbox, never for the host:
/// `/pool`, `/policy` and the snapshot list name every tenant's templates.
fn admin_only(a: &Auth) -> Option<Response> {
    (!a.admin).then(|| (StatusCode::FORBIDDEN, "admin token required").into_response())
}

fn presented_token(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(v) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
            return Some(t.trim().to_string());
        }
    }
    // WebSocket clients that cannot set headers may pass ?token= instead — and
    // only they: on an ordinary request the token lands in access logs, in
    // `Referer` and in shell history. qafas serves no EventSource route.
    let upgrading =
        headers.get(axum::http::header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    if !upgrading {
        return None;
    }
    uri.query()?.split('&').find_map(|kv| kv.strip_prefix("token=")).map(|t| t.to_string())
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let deny = || (StatusCode::UNAUTHORIZED, "bad or missing bearer token").into_response();
        let tok = presented_token(&parts.headers, &parts.uri).ok_or_else(deny)?;
        if hmac_token::eq_ct(&state.cfg.token, &tok) {
            return Ok(Auth { admin: true, sandbox: None });
        }
        match hmac_token::verify(&state.cfg.token, &tok, (now_ms() / 1000) as u64) {
            Some(id) if state.revoked.lock().await.contains_key(&id) => {
                Err((StatusCode::UNAUTHORIZED, "token revoked with its sandbox").into_response())
            }
            Some(id) => Ok(Auth { admin: false, sandbox: Some(id) }),
            None => Err(deny()),
        }
    }
}

// ------------------------------------------------------------------ router

pub fn router(state: AppState) -> Router {
    // These change pods or templates, so a client disconnect must not cancel them.
    let changes = Router::new()
        .route("/sandboxes/{id}", get(get_one).delete(destroy))
        .route("/sandboxes/{id}/stop", post(stop_h))
        .route("/sandboxes/{id}/start", post(start_h))
        .route("/sandboxes/{id}/pause", post(pause_h))
        .route("/sandboxes/{id}/resume", post(resume_h))
        .route("/sandboxes/{id}/archive", post(archive_h))
        .route("/snapshots", post(create_snapshot).get(list_snapshots))
        .route("/snapshots/{name}", get(get_snapshot).put(update_snapshot).delete(delete_snapshot))
        .route_layer(axum::middleware::from_fn(|req, next: axum::middleware::Next| uncut(next.run(req))));
    Router::new()
        .merge(changes)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        // Unauthenticated from a loopback peer, bearer `SBX_TOKEN` otherwise (§3 v4).
        .route("/metrics", get(metrics))
        .route("/pool", get(pool_stats))
        .route("/caps", get(caps_h))
        .route("/policy", get(policy))
        .route("/sandboxes", post(create).get(list))
        .route("/sandboxes/{id}/events", post(client_event))
        .route("/sandboxes/{id}/events/ws", get(sandbox_events_ws))
        .route("/sandboxes/{id}/processes", get(processes))
        // v3 lifecycle (§3a). Synchronous: the verb returns once the state changed.
        .route("/sandboxes/{id}/preview", post(create_preview))
        .route("/snapshots/{name}/scan", post(scan_snapshot))
        // The WebSocket routes are named explicitly; everything else under
        // /agent/ is plain HTTP.
        .route("/sandboxes/{id}/agent/exec/ws", get(agent_ws))
        .route("/sandboxes/{id}/agent/browser/cdp", get(agent_ws))
        .route("/sandboxes/{id}/agent/sessions/{sid}/commands/{cid}/logs/ws", get(agent_ws))
        .route("/sandboxes/{id}/agent/{*rest}", any(agent_http))
        // Preview: no bearer token, a signed one in the query or a cookie.
        .route("/preview/{id}/{port}", any(preview_proxy))
        .route("/preview/{id}/{port}/", any(preview_proxy))
        .route("/preview/{id}/{port}/{*rest}", any(preview_proxy))
        .route("/events/ws", get(events_ws))
        .route("/internal/events", post(internal_events))
        .route("/internal/egress/peer", get(internal_peer))
        .fallback(|| async { (StatusCode::NOT_FOUND, "no such route") })
        .with_state(state)
}

async fn healthz(State(st): State<AppState>) -> Json<QafasHealthz> {
    Json(QafasHealthz {
        ok: true,
        backend: st.cfg.primary_backend().to_string(),
        host_id: st.cfg.host_id.clone(),
        tls_fingerprint: st.tls_fingerprint.clone(),
        tiers: st.caps.tiers().iter().map(|t| t.to_string()).collect(),
        version: proto::VERSION.to_string(),
    })
}

/// Prometheus text (§3). v4: unauthenticated from loopback — a scraper on the
/// box — and bearer `SBX_TOKEN` from anywhere else, because a worker that serves
/// the remote tier listens on 0.0.0.0.
/// `/healthz` shows that the daemon runs; this shows that it can be used.
async fn readyz(State(st): State<AppState>) -> Response {
    match unready(&st) {
        None => "ready".into_response(),
        Some(why) => (StatusCode::SERVICE_UNAVAILABLE, why).into_response(),
    }
}

pub fn unready(st: &AppState) -> Option<String> {
    let gap = st.metrics.tunnel.since_last();
    (st.cfg.tunnel && gap >= crate::tunnel::GRACE)
        .then(|| format!("no tunnel stream to the control plane for {} s", gap.as_secs()))
}

async fn metrics(State(st): State<AppState>, req: Request) -> Response {
    // Open only when the daemon itself is bound to loopback (the dev machine). A
    // worker listening on 0.0.0.0 always wants the token: the peer address is
    // not proof of anything once a port forwarder (Lima, `ssh -L`, a reverse
    // proxy) sits in front, because it rewrites the source to loopback.
    // Tunnel requests also arrive on a loopback listener.
    let open = st.cfg.listen.ip().is_loopback() && !st.cfg.tunnel;
    if !open && !presented_token(req.headers(), &Uri::default()).is_some_and(|t| hmac_token::eq_ct(&st.cfg.token, &t)) {
        return (
            StatusCode::UNAUTHORIZED,
            "/metrics needs the admin token on a non-loopback listener or with the tunnel on",
        )
            .into_response();
    }
    let now = now_ms();
    let mut g = Gauges {
        tunnel: st.cfg.tunnel,
        tiers: st.caps.tiers().iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    };
    for l in st.live.lock().await.values() {
        let tier = l.isolation.as_str().to_string();
        *g.sandboxes.entry((tier.clone(), state_name(l.state()))).or_default() += 1;
        let age = ((now - l.created_ms).max(0) / 1000) as u64;
        let m = g.age_max.entry(tier.clone()).or_default();
        *m = (*m).max(age);
        let m = g.idle_max.entry(tier.clone()).or_default();
        *m = (*m).max(l.idle_secs(now));
        g.per_sandbox.push(crate::metrics::SandboxGauge {
            id: l.sb.id.clone(),
            tier,
            size: l.size.clone(),
            pi_session: l.pi_session.clone(),
            limits: l.limits,
            usage: l.usage.lock().expect("usage").clone(),
        });
    }
    for t in st.caps.tiers() {
        // A tier this host serves reports a zero rather than no series at all,
        // so a dashboard panel exists before the first sandbox does.
        g.sandboxes.entry((t.to_string(), "ready".to_string())).or_default();
        g.age_max.entry(t.to_string()).or_default();
        g.idle_max.entry(t.to_string()).or_default();
    }
    for (k, v) in st.pool.stats().await {
        g.pool.insert(k, v.warm as u64);
    }
    ([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")], st.metrics.render(&g)).into_response()
}

/// v4c §3a. What `qafas doctor` found on this host — the same struct the
/// registration carries, for an operator who has the host but not the fleet.
/// `/healthz` stays small on purpose; this is the place that answers "why does
/// this host not offer Docker".
async fn caps_h(State(st): State<AppState>, a: Auth) -> Response {
    match admin_only(&a) {
        Some(r) => r,
        None => Json(st.host_caps.clone()).into_response(),
    }
}

async fn pool_stats(State(st): State<AppState>, a: Auth) -> Response {
    match admin_only(&a) {
        Some(r) => r,
        None => Json(st.pool.stats().await).into_response(),
    }
}

/// What this host enforces and watches. The same JSON rides along with the
/// registration so the control plane's Policy page shows it per host.
pub fn policy_summary(cfg: &Config) -> serde_json::Value {
    let mut egress: proto::EgressPolicy =
        std::fs::read_to_string(&cfg.policy).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    // D34: where a route's credential lives is the host's business; the control
    // plane and `GET /policy` see the route without it.
    for r in &mut egress.routes {
        r.secret = None;
    }
    agent_core::rules::policy_summary(&egress)
}

/// D34. The request's `env` with what the routes that apply to a `trust`
/// sandbox add on top of it (each placeholder, the CA paths under `ca_dir`),
/// which a caller's own names can never replace, plus the CA to hand the guest.
/// Without routes, or with none for this trust: the `env` as it was, no CA.
fn route_env(
    ic: Option<&crate::intercept::Intercept>,
    env: &BTreeMap<String, String>,
    trust: proto::Trust,
    ca_dir: &str,
) -> (BTreeMap<String, String>, Option<String>) {
    match ic.filter(|ic| ic.applies(trust)) {
        Some(ic) => {
            let mut env = env.clone();
            env.extend(ic.sandbox_env(trust, ca_dir));
            (env, Some(ic.ca_pem().to_string()))
        }
        None => (env.clone(), None),
    }
}

/// `POST /ca` on the guest. A guest image without the route still runs, but no
/// TLS client in it trusts a route host: it fails closed, and the log says why.
async fn deliver_ca(conn: &Connector, token: Option<&str>, id: &str, pem: &str) {
    match crate::backend::guest_call(conn, token, "POST", "/ca", &json!({"pem": pem})).await {
        Ok((s, _)) if (200..300).contains(&s) => {}
        Ok((s, _)) => tracing::warn!(sandbox_id = id, status = s, "guest did not take the egress CA"),
        Err(e) => tracing::warn!(sandbox_id = id, error = %e, "guest did not take the egress CA"),
    }
}

async fn policy(State(st): State<AppState>, a: Auth) -> Response {
    match admin_only(&a) {
        Some(r) => r,
        None => Json(policy_summary(&st.cfg)).into_response(),
    }
}

/// What a `template` on `POST /sandboxes` named.
#[derive(Debug, PartialEq)]
enum Resolved {
    /// `base`: the host's built-in image.
    BuiltIn,
    /// An `active` snapshot on this host.
    Snapshot,
}

/// v4 §3a: `base` is the built-in image, anything else must be an `active`
/// snapshot on this host. Nothing falls back silently — an unknown name is a
/// `404`, not a sandbox quietly built from the wrong image.
fn resolve_template(name: &str, snap: Option<&proto::SnapshotInfo>) -> Result<Resolved, (StatusCode, String)> {
    use proto::SnapshotState as S;
    if name == crate::snapshots::BASE {
        return Ok(Resolved::BuiltIn);
    }
    match snap.map(|s| (&s.state, s.error.as_deref())) {
        Some((S::Active, _)) => Ok(Resolved::Snapshot),
        Some((S::Building, _)) => Err((StatusCode::CONFLICT, format!("snapshot {name} is building"))),
        Some((S::Error, e)) => {
            Err((StatusCode::CONFLICT, format!("snapshot {name} failed: {}", e.unwrap_or("no reason recorded"))))
        }
        None => Err((StatusCode::NOT_FOUND, format!("unknown template \"{name}\""))),
    }
}

async fn create(State(st): State<AppState>, auth: Auth, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    if !auth.admin {
        return (StatusCode::FORBIDDEN, "creating sandboxes needs the admin token").into_response();
    }
    // A client that hangs up mid-create (an SDK timeout, a closed tab) makes
    // axum drop this future at its next await: with the VM acquired but not yet
    // in `live`, nothing would ever destroy it. Spawned, the work runs to the
    // insert whatever the client does, and the timers reap what nobody claims.
    match tokio::spawn(create_inner(st, headers, body)).await {
        Ok(r) => r,
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("create task failed: {e}")).into_response(),
    }
}

async fn create_inner(st: AppState, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    // Parsed by hand rather than with `Json`, so a plain `curl -d` without a
    // content-type header still works (the gate commands are written that way).
    let req: CreateSandboxReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let corr = Corr::from_headers(&headers);
    let mut workspace = req.workspace.as_ref().map(|w| w.host_path.clone()).unwrap_or_else(|| default_workspace(&st));
    let template = if req.template.is_empty() { "base".to_string() } else { req.template.clone() };

    // --- v3 name: unique among this host's live sandboxes (§3a).
    let name = req.name.clone().unwrap_or_default();
    if !name.is_empty() && st.live.lock().await.values().any(|l| l.name == name) {
        return (StatusCode::CONFLICT, format!("a live sandbox is already named {name}")).into_response();
    }

    // --- v4 template resolution (§3a). Nothing falls back silently.
    let found = st.snapshots.get(&template).await;
    // --- v5.2 (security.md M43): untrusted work never lands on a template whose
    // security scan failed a boundary check. Trusted work may; the grade is on
    // the row for whoever made that call.
    if let Some(msg) = insecure_for(req.trust, &template, found.as_ref()) {
        return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
    }

    let snapshot = match resolve_template(&template, found.as_ref()) {
        Ok(Resolved::BuiltIn) => None,
        Ok(Resolved::Snapshot) => found,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };

    // --- v5 size (§3a). Resolved here even though the control plane already
    // resolved it: a client can reach this daemon directly, and the host
    // ceilings are ours to defend.
    let (size, limits) = match proto::sizes::resolve(req.size.as_deref(), req.limits, &st.cfg.sizes) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    };
    if let Some(msg) = over_ceiling(&limits, &st.cfg.max_limits) {
        return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
    }

    // --- tier
    let ask = policy::Ask {
        isolation: req.isolation,
        trust: req.trust,
        tools: req.tools.clone(),
        workspace: workspace.clone(),
    };
    let home = std::env::var("HOME").unwrap_or_default();
    let decision = match policy::select(&ask, &st.caps, &home) {
        Ok(d) => d,
        Err(e) => {
            st.emit(
                "",
                &corr,
                EventType::SandboxTierSelected,
                json!({"requested": req.isolation.as_str(), "selected": "none", "reason": e.0}),
            );
            return (StatusCode::CONFLICT, e.0).into_response();
        }
    };

    // The pre-decision default is the image's `/home/agent`, which does not exist
    // on the host: a native sandbox with no workspace runs in its own scratch
    // directory instead — narrowed to `<scratch>/sbx-<id>` once the id exists.
    // Never the scratch root: the profile makes the workspace writable, and the
    // root holds every other native sandbox's unauthenticated `agent.sock`.
    if req.workspace.is_none() && decision.tier == Isolation::Native {
        workspace = st.cfg.scratch_dir.clone();
    }

    if decision.tier == Isolation::Vm {
        if let Some(msg) = st.pool.backend().refuse_workspace(&workspace) {
            return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
        }
    }

    // §3a: on the remote tier the guest's RAM is the template's, fixed by the
    // memory snapshot, so a bigger `mem_mib` is a 409 and not a silent clamp —
    // clamping would corrupt the control plane's capacity arithmetic.
    if decision.tier == Isolation::Remote && limits.mem_mib > u64::from(st.cfg.fc_mem_mib) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": format!(
                "mem_mib {} exceeds this host's template RAM ({})", limits.mem_mib, st.cfg.fc_mem_mib)})),
        )
            .into_response();
    }

    // §3a: native is `501` for snapshots, so it cannot serve one as a template
    // either — on a host that also serves vm/remote the snapshot exists, the
    // process runtime just has nowhere to put it.
    if decision.tier == Isolation::Native && snapshot.is_some() {
        return (StatusCode::NOT_IMPLEMENTED, Json(json!({"error": "the process runtime has no snapshots"})))
            .into_response();
    }

    // --- tools (D21: probed and reported, never installed, never fatal)
    let resolved = if decision.tier == Isolation::Native {
        tools::resolve_host(&req.tools)
    } else {
        st.templates.resolve(&req.tools)
    };

    // A podman snapshot *is* an image, so it lands in the same field the tool
    // resolution uses; a firecracker one is a directory the backend boots or
    // restores from.
    let image = match (&snapshot, decision.tier) {
        (Some(s), Isolation::Vm) => st.pool.backend().template_image(s),
        _ => st.templates.image_for(&req.tools, &st.cfg.template_image),
    };
    let snap_ref = match (&snapshot, decision.tier) {
        (Some(s), Isolation::Remote) => Some(crate::backend::SnapshotRef { dir: st.snapshots.dir_of(&s.name) }),
        // v4 §3a: `base` is a restore too once the daemon has captured its
        // memory. Nothing else changes — the backend reads the directory.
        (None, Isolation::Remote) => {
            Some(crate::backend::SnapshotRef { dir: st.snapshots.dir_of(crate::snapshots::BASE) })
                .filter(|r| r.is_restore())
        }
        _ => None,
    };
    let spec_of = |id: String| Spec {
        id,
        template: template.clone(),
        workspace_path: workspace.clone(),
        egress_allow: req.egress_allow.clone(),
        image: image.clone(),
        snapshot: snap_ref.clone(),
        env: req.env.clone(),
        pi_session: req.pi_session.clone(),
        limits,
        trust: req.trust,
    };
    // D34: what the egress routes give this sandbox, if any apply to it.
    let routes = crate::intercept::installed();
    let env;

    let (sb, backend, warm, events) = match decision.tier {
        Isolation::Native => {
            // No pool: a native sandbox is a directory and a listener, and
            // making one costs about as much as taking one off a queue.
            let Some(native) = st.native.clone() else {
                return (StatusCode::CONFLICT, "native tier not configured").into_response();
            };
            let mut spec = spec_of(crate::pool::new_id());
            let id = spec.id.clone();
            if req.workspace.is_none() {
                spec.workspace_path = native.workspace_of(&id);
            }
            // Its CA sits in its own scratch: a native sandbox's /tmp is the host's.
            let ca_dir = native.scratch_of(&id).join("qafas-ca").display().to_string();
            let (with_routes, ca) = route_env(routes.as_deref(), &req.env, req.trust, &ca_dir);
            (spec.env, env) = (with_routes.clone(), with_routes);
            st.emit(
                &id,
                &corr,
                EventType::SandboxCreated,
                json!({"template": template, "backend": "native", "workspace": spec.workspace_path}),
            );
            match native.create(spec).await {
                Ok(sb) => {
                    if let Some(pem) = ca {
                        deliver_ca(&sb.connector, None, &id, &pem).await;
                    }
                    st.emit(&id, &corr, EventType::SandboxReady, json!({"boot_ms": sb.boot_ms}));
                    let events = dial_guest_events(&sb.id, &sb.connector, sb.agent_token.as_deref()).await;
                    (sb, native as Arc<dyn Backend>, false, events)
                }
                Err(e) => return create_failed(&st, &id, &corr, &template, e),
            }
        }
        _ => match st.pool.acquire(&template, &workspace, &req.egress_allow, &image, snap_ref.clone(), &limits).await {
            Ok((mut sb, warm)) => {
                // D34: delivered here, at acquire, so a warm sandbox made before
                // a route existed is handed out with it all the same.
                let ca;
                (env, ca) = route_env(routes.as_deref(), &req.env, req.trust, agent_core::ca::CA_DIR);
                // A workspace-agnostic pool (microVMs) booted this one with no
                // workspace; the request names it, and the tar lands there. The
                // v3 `env` rides the same call, so a workspace-keyed pool
                // (containers) makes it only when there is something to say.
                if !st.pool.backend().pool_by_workspace() || !env.is_empty() {
                    sb.workspace_path = workspace.clone();
                    if let Err(e) =
                        crate::backend::set_workspace(&sb.connector, sb.agent_token.as_deref(), &workspace, &env).await
                    {
                        tracing::warn!(error = %e, sandbox_id = %sb.id, "guest did not take the workspace path");
                    }
                }
                if let Some(pem) = ca {
                    deliver_ca(&sb.connector, sb.agent_token.as_deref(), &sb.id, &pem).await;
                }
                // Pull the guest's own telemetry onto our bus for as long as it
                // lives; it cannot push to us through an internal network (D7).
                // Dialed before the 201, so a command the client runs next is covered.
                let events = dial_guest_events(&sb.id, &sb.connector, sb.agent_token.as_deref()).await;
                st.metrics.pool_result(warm);
                (sb, st.pool.backend().clone(), warm, events)
            }
            Err(e) => return create_failed(&st, "", &corr, &template, e),
        },
    };

    st.emit(
        &sb.id,
        &corr,
        EventType::SandboxTierSelected,
        json!({
            "requested": req.isolation.as_str(),
            "selected": decision.tier.as_str(),
            "reason": decision.reason,
        }),
    );
    tracing::info!(
        sandbox_id = sb.id,
        pi_session = req.pi_session,
        warm,
        boot_ms = sb.boot_ms,
        tier = decision.tier.as_str(),
        reason = decision.reason,
        // Self-reported, so it attributes an honest client and nothing more (M33).
        client = headers.get(proto::HDR_CLIENT).and_then(|v| v.to_str().ok()).unwrap_or("unknown"),
        "sandbox acquired",
    );

    let exp = (now_ms() / 1000) as u64 + st.cfg.token_ttl_secs;
    let resp = CreateSandboxResp {
        id: sb.id.clone(),
        endpoint: st.endpoint(&sb.id),
        token: hmac_token::mint(&st.cfg.token, &sb.id, exp),
        backend: backend.name().to_string(),
        workspace_path: sb.workspace_path.clone(),
        expires_at: rfc3339_millis(exp as i64 * 1000),
        host_id: Some(st.cfg.host_id.clone()),
        isolation: decision.tier.as_str().to_string(),
        tools: resolved.tools,
        missing_tools: resolved.missing,
        tls_fingerprint: st.tls_fingerprint.clone(),
        size: size.clone(),
        limits: Some(limits),
        info: None,
        workspace_mode: if backend.pool_by_workspace() { "mount" } else { "upload" }.into(),
    };
    let id = sb.id.clone();
    let live = Arc::new(Live {
        name: if name.is_empty() { id.clone() } else { name },
        labels: req.labels,
        created_ms: now_ms(),
        // v4 §3a: resolved here, once, so every reader (the timers, the API,
        // the dashboard) sees the same concrete numbers.
        // Without stop, use 0 so the idle TTL applies, else the reaper retries a failed stop forever.
        auto_stop_secs: Some(match backend.supports_lifecycle(Verb::Stop) {
            true => req.auto_stop_secs.unwrap_or(st.cfg.auto_stop_secs),
            false => 0,
        }),
        auto_archive_secs: req.auto_archive_secs,
        auto_delete_secs: Some(req.auto_delete_secs.unwrap_or(st.cfg.auto_delete_secs)),
        max_age_secs: req.max_age_secs.or(Some(st.cfg.max_age_secs)).filter(|s| *s > 0),
        state: std::sync::Mutex::new((SandboxState::Ready, now_ms())),
        op: Mutex::new(()),
        env,
        egress_allow: req.egress_allow,
        trust: req.trust,
        long_running_fired: Default::default(),
        events_gen: Default::default(),
        size,
        limits,
        enforcement: backend.enforcement().to_string(),
        usage: Default::default(),
        sb,
        pi_session: req.pi_session,
        isolation: decision.tier,
        backend,
        last_activity: AtomicI64::new(now_ms()),
        in_flight: Default::default(),
        max_hold_secs: st.cfg.max_hold_secs,
        reaping: Default::default(),
        ttl_secs: req.ttl_secs.unwrap_or(st.cfg.ttl_secs),
    });
    st.live.lock().await.insert(id.clone(), live.clone());
    // From here the sandbox outlives this process: the table is what the next
    // start re-adopts a `stopped` or `archived` one from.
    if let Err(e) = st.persist(&live) {
        destroy_inner(&st, &id, "create_failed").await;
        let e = anyhow::Error::from(e).context("the sandbox record cannot be written to the state directory");
        return create_failed(&st, &id, &corr, &template, e);
    }
    spawn_guest_events(st.clone(), live.clone(), events);
    // v5.1: the 201 carries the record itself, so the control plane never has to
    // re-derive the name or the timer defaults from what the client sent.
    let resp = CreateSandboxResp { info: Some(Box::new(st.info(&live))), ..resp };
    (StatusCode::CREATED, Json(resp)).into_response()
}

/// A create that failed: logged with its whole cause chain (`{:#}` — the bare
/// error of a podman socket hiccup is just "client error (SendRequest)"), on the
/// bus, and as the 500 body.
fn create_failed(st: &AppState, id: &str, corr: &Corr, template: &str, e: anyhow::Error) -> Response {
    let msg = format!("{e:#}");
    tracing::warn!(error = %msg, sandbox_id = id, template, "sandbox create failed");
    st.emit(id, corr, EventType::Error, json!({"msg": msg}));
    (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response()
}

/// v5 §3a. The 409 body for a request that fits no host ceiling, naming the
/// dimension and both numbers. `None` when it fits. Defence in depth: the
/// control plane has already checked the key's own limits, but a compromised key
/// or a client talking to this daemon directly has not been through that.
fn over_ceiling(l: &proto::SandboxLimits, cap: &proto::SandboxLimits) -> Option<String> {
    if proto::sizes::fits(l, cap) {
        return None;
    }
    Some(if l.cpus > cap.cpus {
        format!("cpus {} exceeds this host's ceiling ({})", l.cpus, cap.cpus)
    } else if l.mem_mib > cap.mem_mib {
        format!("mem_mib {} exceeds this host's ceiling ({})", l.mem_mib, cap.mem_mib)
    } else {
        format!("disk_mib {} exceeds this host's ceiling ({})", l.disk_mib, cap.disk_mib)
    })
}

/// A create with no workspace still needs somewhere to run. The VM tier has
/// `/home/agent` in the image; the native tier has no such path on the host, so
/// it falls back to the scratch root.
fn default_workspace(st: &AppState) -> String {
    if st.caps.vm || st.caps.remote {
        "/home/agent".to_string()
    } else {
        st.cfg.scratch_dir.clone()
    }
}

async fn list(State(st): State<AppState>, a: Auth) -> Json<Vec<SandboxInfo>> {
    let mut all = st.list().await;
    // A scoped token sees its own sandbox and nothing else: other tenants' ids,
    // workspace paths and `pi_session` are not its business (§3, §5).
    all.retain(|s| a.allows(&s.id));
    Json(all)
}

async fn get_one(State(st): State<AppState>, auth: Auth, Path(id): Path<String>) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match st.live.lock().await.get(&id) {
        Some(l) => Json(st.info(l)).into_response(),
        None => (StatusCode::NOT_FOUND, "no such sandbox").into_response(),
    }
}

async fn destroy(State(st): State<AppState>, auth: Auth, Path(id): Path<String>) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match destroy_inner(&st, &id, "requested").await {
        true => StatusCode::NO_CONTENT.into_response(),
        false => (StatusCode::NOT_FOUND, "no such sandbox").into_response(),
    }
}

async fn destroy_inner(st: &AppState, id: &str, reason: &str) -> bool {
    destroy_with(st, id, json!({"reason": reason})).await
}

async fn destroy_with(st: &AppState, id: &str, data: serde_json::Value) -> bool {
    let Some(l) = st.live.lock().await.remove(id) else { return false };
    // Belt and braces (M31): ids are random, so a token for a destroyed sandbox
    // has nothing to be replayed against — unless an id is ever reused.
    let now = (now_ms() / 1000) as u64;
    let mut revoked = st.revoked.lock().await;
    revoked.retain(|_, exp| *exp > now);
    revoked.insert(id.to_string(), now + st.cfg.token_ttl_secs);
    drop(revoked);
    if let Err(e) = l.backend.destroy(&l.sb).await {
        tracing::warn!(error = %e, sandbox_id = id, "destroy failed");
    }
    st.forget(id);
    crate::events::forget_call(id);
    st.emit(id, &Corr::default(), EventType::SandboxDestroyed, data);
    true
}

// ------------------------------------------------------------------ v3 lifecycle

fn state_name(s: SandboxState) -> String {
    serde_json::to_value(s).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// The one place a sandbox changes state. Both the API verbs and the reaper's
/// timers go through it, so an `auto_stop` is exactly an API `stop` with a
/// different `reason` on the event.
async fn transition(st: &AppState, l: &Arc<Live>, verb: Verb, reason: &str) -> anyhow::Result<()> {
    transition_with(st, l, verb, reason, None).await
}

async fn transition_with(
    st: &AppState,
    l: &Arc<Live>,
    verb: Verb,
    reason: &str,
    detail: Option<String>,
) -> anyhow::Result<()> {
    let _guard = l.op.lock().await;
    let (id, from) = (l.sb.id.clone(), l.state());
    // There are no request headers behind a timer, a wake or a shutdown, but the
    // sandbox knows whose session it is — which is the half of `Corr` that a
    // lifecycle event is read by (§1).
    let corr = Corr { pi_session: l.pi_session.clone(), tool_call_id: String::new() };
    let (ty, to) = match verb {
        Verb::Stop => (EventType::SandboxStopped, SandboxState::Stopped),
        Verb::Start => (EventType::SandboxStarted, SandboxState::Ready),
        Verb::Pause => (EventType::SandboxPaused, SandboxState::Paused),
        Verb::Resume => (EventType::SandboxResumed, SandboxState::Ready),
        Verb::Archive => (EventType::SandboxArchived, SandboxState::Archived),
    };
    if from == to {
        return Ok(()); // idempotent: the verb's job is already done
    }
    let started = std::time::Instant::now();
    match verb {
        Verb::Stop => l.backend.stop(&l.sb).await?,
        // `start` on a paused sandbox is a resume: same intent, cheaper answer.
        Verb::Start if from == SandboxState::Paused => l.backend.resume(&l.sb).await?,
        Verb::Start => l.backend.start(&l.sb).await?,
        Verb::Pause => l.backend.pause(&l.sb).await?,
        Verb::Resume => l.backend.resume(&l.sb).await?,
        Verb::Archive => {
            // Archiving a running sandbox is a stop first: what gets moved out
            // of the jail is the snapshot `stop` writes.
            if from != SandboxState::Stopped {
                l.backend.stop(&l.sb).await?;
                l.set_state(SandboxState::Stopped);
                let _ = st.persist(l);
                st.emit(&id, &corr, EventType::SandboxStopped, json!({"reason": reason}));
            }
            l.backend.archive(&l.sb).await?
        }
    }
    if verb == Verb::Start {
        // The guest is a new process on the vm tier, so the two things qafas
        // told it at create have to be said again: which directory is the
        // workspace, and the session's `env` (§3a). A microVM comes back from a
        // memory snapshot and remembers both; the native shim reads them from
        // its environment.
        // D34: and the egress CA again (a container's /tmp is a new tmpfs), with
        // the current placeholders: a microVM's memory may predate a CA rotation.
        let (env, ca) = match l.isolation {
            Isolation::Native => (l.env.clone(), None),
            _ => route_env(crate::intercept::installed().as_deref(), &l.env, l.trust, agent_core::ca::CA_DIR),
        };
        if l.isolation == Isolation::Vm || ca.is_some() {
            if let Err(e) =
                crate::backend::set_workspace(&l.sb.connector, l.sb.agent_token.as_deref(), &l.sb.workspace_path, &env)
                    .await
            {
                tracing::warn!(error = %e, sandbox_id = %id, "woken guest did not take the workspace path");
            }
        }
        if let Some(pem) = ca {
            deliver_ca(&l.sb.connector, l.sb.agent_token.as_deref(), &id, &pem).await;
        }
        // Its telemetry stream died with the old guest, unless this is a resume:
        // that guest never went away, and its stream survived the pause.
        if from != SandboxState::Paused {
            l.events_gen.fetch_add(1, Ordering::Relaxed);
            let events = dial_guest_events(&id, &l.sb.connector, l.sb.agent_token.as_deref()).await;
            spawn_guest_events(st.clone(), l.clone(), events);
        }
        l.long_running_fired.store(0, Ordering::Relaxed);
    }
    l.set_state(to);
    l.last_activity.store(now_ms(), Ordering::Relaxed);
    let _ = st.persist(l);
    let ms = started.elapsed().as_millis() as u64;
    let mut data = json!({"reason": reason, "duration_ms": ms});
    if let Some(d) = detail {
        data["detail"] = d.into();
    }
    st.emit(&id, &corr, ty, data);
    tracing::info!(sandbox_id = %id, from = %state_name(from), to = %state_name(to), reason, ms, "lifecycle");
    Ok(())
}

/// A client disconnect must not cancel a stop halfway, or the reaper reports a death.
async fn transition_for_client(st: &AppState, l: &Arc<Live>, verb: Verb, reason: &'static str) -> anyhow::Result<()> {
    let (st, l) = (st.clone(), l.clone());
    tokio::spawn(async move { transition(&st, &l, verb, reason).await }).await?
}

async fn lifecycle(st: AppState, auth: Auth, id: String, verb: Verb) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(l) = st.live_get(&id).await else {
        return (StatusCode::NOT_FOUND, "no such sandbox").into_response();
    };
    if !l.backend.supports_lifecycle(verb) {
        // v4: stop/start exist everywhere, so the 409 names the verb that does not.
        let msg = match l.backend.name() {
            "kubernetes" if matches!(verb, Verb::Stop | Verb::Start) => {
                format!("{} needs a storage class on this cluster: set SBX_K8S_STORAGE_CLASS", verb.as_str())
            }
            _ => format!("{} needs the remote tier", verb.as_str()),
        };
        return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
    }
    // Each verb has the states it makes sense from; `transition` then treats
    // "already there" as success, so the verbs stay idempotent.
    let s = l.state();
    let sensible = match verb {
        Verb::Pause => l.running(),
        Verb::Resume => s == SandboxState::Paused,
        Verb::Stop => l.running() || matches!(s, SandboxState::Paused | SandboxState::Stopped),
        Verb::Archive => l.running() || !matches!(s, SandboxState::Destroyed),
        Verb::Start => !matches!(s, SandboxState::Destroyed),
    };
    if !sensible {
        return (StatusCode::CONFLICT, Json(json!({"error": format!("sandbox is {}", state_name(s))}))).into_response();
    }
    if let Err(e) = transition_for_client(&st, &l, verb, "api").await {
        st.emit(&id, &Corr::default(), EventType::Error, json!({"msg": e.to_string()}));
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response();
    }
    // `auto_delete_secs: 0` is "ephemeral": the sandbox exists only while it runs.
    if verb == Verb::Stop && l.auto_delete_secs == Some(0) {
        destroy_inner(&st, &id, "auto_delete").await;
        return StatusCode::NO_CONTENT.into_response();
    }
    match verb {
        Verb::Start => Json(st.info(&l)).into_response(),
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn stop_h(State(st): State<AppState>, a: Auth, Path(id): Path<String>) -> Response {
    lifecycle(st, a, id, Verb::Stop).await
}
async fn start_h(State(st): State<AppState>, a: Auth, Path(id): Path<String>) -> Response {
    lifecycle(st, a, id, Verb::Start).await
}
async fn pause_h(State(st): State<AppState>, a: Auth, Path(id): Path<String>) -> Response {
    lifecycle(st, a, id, Verb::Pause).await
}
async fn resume_h(State(st): State<AppState>, a: Auth, Path(id): Path<String>) -> Response {
    lifecycle(st, a, id, Verb::Resume).await
}
async fn archive_h(State(st): State<AppState>, a: Auth, Path(id): Path<String>) -> Response {
    lifecycle(st, a, id, Verb::Archive).await
}

/// What the timers want done with one sandbox right now, or nothing.
/// Split out from the loop so the whole policy of §3a is one testable function
/// — which is also why it takes the five timers as plain values rather than a
/// `Live`: the test needs to state a situation, not build a sandbox.
#[allow(clippy::too_many_arguments)]
pub fn due(
    now: i64,
    state: SandboxState,
    remote: bool,
    idle_ms: i64,
    since_change_ms: i64,
    age_ms: i64,
    ttl_secs: u64,
    auto_stop: Option<u64>,
    auto_archive: Option<u64>,
    auto_delete: Option<u64>,
    max_age: Option<u64>,
) -> Option<(Option<Verb>, &'static str)> {
    let _ = now;
    let past = |ms: i64, secs: u64| ms > secs as i64 * 1000;
    // `0` disables a timer rather than firing it instantly, everywhere.
    if max_age.is_some_and(|s| s > 0 && past(age_ms, s)) {
        return Some((None, "max_age"));
    }
    let auto_stop = auto_stop.unwrap_or(0);
    match state {
        SandboxState::Ready | SandboxState::Busy | SandboxState::Creating | SandboxState::Paused => {
            // v4: sleeping is every tier's, so an idle sandbox stops instead of
            // being destroyed unless sleeping is switched off.
            if auto_stop > 0 && past(idle_ms, auto_stop) {
                return Some((Some(Verb::Stop), "auto_stop"));
            }
            // The idle TTL is only consulted where `auto_stop` does not own
            // idleness, so the two never race (§3a).
            if auto_stop == 0 && ttl_secs > 0 && past(idle_ms, ttl_secs) {
                return Some((None, "idle_ttl"));
            }
            None
        }
        SandboxState::Stopped => {
            if auto_delete.is_some_and(|s| past(since_change_ms, s) || s == 0) {
                return Some((None, "auto_delete"));
            }
            // Archiving is the remote tier's: elsewhere there is no snapshot to move.
            if remote && auto_archive.is_some_and(|s| past(since_change_ms, s)) {
                return Some((Some(Verb::Archive), "auto_archive"));
            }
            None
        }
        SandboxState::Archived => {
            auto_delete.is_some_and(|s| past(since_change_ms, s) || s == 0).then_some((None, "auto_delete"))
        }
        SandboxState::Destroyed => None,
    }
}

/// `sandbox.long_running` (§1.1): operational, not a transition. It rides the
/// alert pipeline every other rule uses, so it reaches the bus, the control
/// plane, the Alerts page and `sbx_alerts_total` with no second mechanism (D23).
/// Fires once per multiple of the threshold, and the multiple resets on a start.
fn long_running(st: &AppState, l: &Arc<Live>, now: i64) {
    let threshold = st.cfg.long_running_secs;
    if threshold == 0 || !l.running() {
        return;
    }
    let age_secs = l.running_secs(now);
    let k = age_secs / threshold;
    if k == 0 || l.long_running_fired.swap(k, Ordering::Relaxed) >= k {
        return;
    }
    let corr = Corr { pi_session: l.pi_session.clone(), tool_call_id: String::new() };
    st.emit(
        &l.sb.id,
        &corr,
        EventType::SecurityAlert,
        json!({
            "rule": proto::rules::SANDBOX_LONG_RUNNING,
            "severity": "medium",
            "msg": format!("sandbox {} has been running for {age_secs}s", l.name),
            // Flat, like every other rule (§1): `age_secs` sits beside `rule`.
            "age_secs": age_secs,
            "threshold_secs": threshold,
            "name": l.name,
            "tier": l.isolation.as_str(),
        }),
    );
}

/// Reconciles one sandbox with the process that is supposed to be running it.
/// Without this a VM that panicked, was OOM-killed or was killed by hand stays
/// `ready` in the daemon, the control plane and the dashboard until a client's
/// exec fails against it. Only running states are asked: a stopped, paused or
/// archived sandbox is *meant* to have no process. A warm pool entry is not in
/// `live` yet, so an acquire racing this cannot lose its sandbox to it — the
/// pool does its own probe on the way out.
///
/// Returns whether the sandbox was reaped, and is therefore out of `live`.
async fn died(st: &AppState, l: &Arc<Live>) -> bool {
    // A `stop` in flight has already killed the VM but has not set `stopped` yet;
    // without this the probe would read that as a death and destroy the sandbox
    // out from under the verb. `op` is exactly the lock that says "mid-verb".
    let Ok(_op) = l.op.try_lock() else { return false };
    if !matches!(l.state(), SandboxState::Ready | SandboxState::Busy) {
        return false;
    }
    if l.backend.alive(&l.sb).await {
        return false;
    }
    let detail = l.backend.death(&l.sb);
    let mut data = json!({"reason": "died"});
    if let Some(d) = &detail {
        data["detail"] = d.as_str().into();
    }
    let session = Corr { pi_session: l.pi_session.clone(), tool_call_id: String::new() };
    let (only, commands) = {
        let work = &l.in_flight.lock().expect("in flight").work;
        let only = (work.len() == 1).then(|| work.values().next().map(|w| w.corr.clone())).flatten();
        let commands: Vec<_> = work.values().filter_map(|w| Some((w.corr.clone(), w.command?))).collect();
        (only.filter(|c| !c.tool_call_id.is_empty()).unwrap_or(session), commands)
    };
    // ponytail: a group OOM kill also ends the guest agent; upgrade: a memory watchdog in it.
    if detail.as_deref() == Some(OOM) {
        let data = json!({
            "rule": proto::rules::RESOURCE_LIMIT,
            "severity": "low",
            "msg": format!("memory limit {} MiB hit (oom_kill)", l.limits.mem_mib),
            "resource": "memory",
            "limit_mib": l.limits.mem_mib,
            "scope": "sandbox",
        });
        st.emit(&l.sb.id, &only, EventType::SecurityAlert, data);
    }
    for (corr, since) in commands {
        exec_cut(st, &l.sb.id, &corr, now_ms() - since, detail.as_deref().unwrap_or("the sandbox died"));
    }
    if l.auto_delete_secs != Some(0) && l.backend.keep_dead(&l.sb).await {
        tracing::warn!(sandbox_id = %l.sb.id, detail, "sandbox died; stopped, its files are kept");
        l.set_state(SandboxState::Stopped);
        let _ = st.persist(l);
        let corr = Corr { pi_session: l.pi_session.clone(), tool_call_id: String::new() };
        st.emit(&l.sb.id, &corr, EventType::SandboxStopped, data);
        return false;
    }
    tracing::warn!(sandbox_id = %l.sb.id, tier = l.isolation.as_str(), detail, "sandbox died; destroying");
    // The session that owns it is the one whose next exec would have failed.
    let corr = Corr { pi_session: l.pi_session.clone(), tool_call_id: String::new() };
    let what = match l.backend.name() {
        "firecracker" => "microVM",
        "kubernetes" => "pod",
        "podman" => "container",
        _ => "sandbox process",
    };
    st.emit(&l.sb.id, &corr, EventType::Error, json!({"msg": format!("{what} exited unexpectedly")}));
    // Exactly the path `DELETE` takes: the backend cleans up, the sandbox leaves
    // `live`, and the next heartbeat tells the control plane it is destroyed.
    destroy_with(st, &l.sb.id, data).await
}

const OOM: &str = "OOMKilled";

fn exec_cut(st: &AppState, id: &str, corr: &Corr, ms: i64, why: &str) {
    st.emit(id, corr, EventType::ExecEnd, json!({"exit": null, "duration_ms": ms, "bytes_out": 0, "error": why}));
}

/// Returns why the sandbox died, after it is stopped or gone.
async fn guest_gone(st: &AppState, busy: Option<&InFlight>) -> Option<String> {
    let l = &busy?.0;
    let why = l.backend.why_gone(&l.sb).await?;
    died(st, l).await;
    let _ = l.op.lock().await;
    let what = match why.as_str() {
        OOM => format!("the sandbox ran out of memory and was stopped (limit {} MiB)", l.limits.mem_mib),
        _ => format!("the sandbox was stopped by the cluster ({why})"),
    };
    Some(match l.state() {
        SandboxState::Stopped => format!("{what}; its files are kept, and the next command starts it again"),
        _ => format!("{what}; it is gone, with its files: create a new one"),
    })
}

/// Completes `work` even when the client disconnects.
async fn uncut(work: impl std::future::Future<Output = Response> + Send + 'static) -> Response {
    tokio::spawn(work).await.unwrap_or_else(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response())
}

async fn guest_failed(st: &AppState, busy: Option<&InFlight>, e: &anyhow::Error) -> (String, Response) {
    match guest_gone(st, busy).await {
        Some(why) => (why.clone(), (StatusCode::BAD_GATEWAY, Json(json!({"error": why}))).into_response()),
        None => (e.to_string(), (StatusCode::BAD_GATEWAY, e.to_string()).into_response()),
    }
}

/// Timer loop (§3a): idle stop, idle TTL, archive, delete, max age. Every 5 s,
/// because the smallest useful timer a harness sets is measured in seconds and
/// a sandbox that outlives its `auto_stop` by four seconds costs nothing.
pub fn spawn_reaper(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            reap(&st, now_ms()).await;
        }
    });
}

/// v5 §3a: a *busy* sandbox pushes its usage every 2 s on the event stream
/// (`spawn_guest_events`); this pull covers an idle one, which pushes nothing.
pub fn spawn_usage(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pull_usage(&st).await;
        }
    });
}

async fn pull_usage(st: &AppState) {
    let all: Vec<Arc<Live>> = st.live.lock().await.values().filter(|l| l.running()).cloned().collect();
    let pulls = futures_util::stream::iter(all).for_each_concurrent(16, |l| async move {
        if let Some(u) = l.backend.usage(&l.sb).await {
            *l.usage.lock().expect("usage") = Some(u);
        }
    });
    pulls.await
}

async fn reap(st: &AppState, now: i64) -> Vec<tokio::task::JoinHandle<()>> {
    st.pool.backend().reconcile().await;
    let all: Vec<Arc<Live>> = st.live.lock().await.values().cloned().collect();
    let free = all.into_iter().filter(|l| !l.reaping.swap(true, Ordering::AcqRel));
    free.map(|l| {
        let st = st.clone();
        tokio::spawn(async move {
            let l = Reaping(l);
            reap_one(&st, &l.0, now).await;
        })
    })
    .collect()
}

/// Returns the sandbox to the next tick, also after a panic.
struct Reaping(Arc<Live>);

impl Drop for Reaping {
    fn drop(&mut self) {
        self.0.reaping.store(false, Ordering::Release);
    }
}

async fn reap_one(st: &AppState, l: &Arc<Live>, now: i64) {
    if died(st, l).await {
        return;
    }
    long_running(st, l, now);
    let Some((verb, reason)) = due(
        now,
        l.state(),
        l.isolation == Isolation::Remote,
        l.idle_ms(now),
        now - l.changed_ms(),
        now - l.created_ms,
        l.ttl_secs,
        l.auto_stop_secs,
        l.auto_archive_secs,
        l.auto_delete_secs,
        l.max_age_secs,
    ) else {
        return;
    };
    let detail = (matches!(reason, "auto_stop" | "idle_ttl") && l.over_hold(now))
        .then(|| format!("work in flight held the sandbox for more than {} s", l.max_hold_secs));
    match verb {
        None => {
            tracing::info!(sandbox_id = %l.sb.id, reason, detail, "timer expired; destroying");
            let mut data = json!({"reason": reason});
            if let Some(d) = detail {
                data["detail"] = d.into();
            }
            destroy_with(st, &l.sb.id, data).await;
        }
        // Do not make `max_age` wait behind another verb.
        Some(_) if l.op.try_lock().is_err() => {}
        Some(v) => {
            if let Err(e) = transition_with(st, l, v, reason, detail).await {
                tracing::warn!(sandbox_id = %l.sb.id, error = %format!("{e:#}"), ?v, "timer transition failed");
                // A stop that cannot snapshot must not be retried every
                // 5 s forever; the idle TTL still ends the sandbox.
                l.last_activity.store(now, Ordering::Relaxed);
            }
        }
    }
}

// ------------------------------------------------------------------ v3 snapshots

async fn create_snapshot(State(st): State<AppState>, auth: Auth, body: axum::body::Bytes) -> Response {
    if !auth.admin {
        return (StatusCode::FORBIDDEN, "snapshots need the admin token").into_response();
    }
    let req: proto::CreateSnapshotReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    if !crate::snapshots::valid_name(&req.name) {
        return (StatusCode::BAD_REQUEST, "name must match [a-z0-9][a-z0-9._-]{0,63}").into_response();
    }
    if !(st.caps.vm || st.caps.remote) {
        return (StatusCode::NOT_IMPLEMENTED, "snapshots need the vm or remote tier").into_response();
    }
    // v4c §3a: a template is built for one runtime, and a host pools exactly one.
    // Aliases (`docker`, `firecracker`, `process`) were normalised by serde;
    // absent — or `auto` — means "whatever this host is".
    if let Some(rt) = req.runtime.filter(|r| *r != proto::Isolation::Auto) {
        if rt.as_str() != st.snapshots.runtime {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": format!(
                    "this host builds {} templates, not {}", st.snapshots.runtime, rt.as_str())})),
            )
                .into_response();
        }
    }
    let s = &req.source;
    if let Some(r) = &s.image {
        if let Err(e) = crate::snapshots::check_image_ref(r) {
            return (StatusCode::BAD_REQUEST, e).into_response();
        }
    }
    if s.image.is_none() && s.dockerfile.is_none() && s.sandbox_id.is_none() {
        return (StatusCode::BAD_REQUEST, "source needs image, dockerfile or sandbox_id").into_response();
    }
    if let Some(msg) = st.pool.backend().refuse_template(s) {
        return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
    }
    if let Some(sid) = &s.sandbox_id {
        if st.live_get(sid).await.is_none() {
            return (StatusCode::NOT_FOUND, format!("no sandbox {sid}")).into_response();
        }
    }
    let info = crate::snapshots::new_info(&req.name, req.source.clone(), req.warm, req.memory_snapshot);
    if !st.snapshots.claim(&info).await {
        return (StatusCode::CONFLICT, format!("snapshot {} already exists", req.name)).into_response();
    }
    // The pool learns the target now; it only refills once the build is active.
    st.pool.set_warm(&req.name, req.warm).await;
    crate::snapshots::spawn_build(st.clone(), info.clone(), req.source);
    (StatusCode::ACCEPTED, Json(st.snapshots.stamp(info))).into_response()
}

async fn list_snapshots(State(st): State<AppState>, a: Auth) -> Response {
    if let Some(r) = admin_only(&a) {
        return r;
    }
    let mut v = st.snapshots.list().await;
    for i in &mut v {
        i.warm_ready = st.pool.warm_ready(&i.name).await;
    }
    Json(v).into_response()
}

async fn get_snapshot(State(st): State<AppState>, a: Auth, Path(name): Path<String>) -> Response {
    if let Some(r) = admin_only(&a) {
        return r;
    }
    match st.snapshots.get(&name).await {
        Some(mut i) => {
            i.warm_ready = st.pool.warm_ready(&name).await;
            Json(i).into_response()
        }
        None => (StatusCode::NOT_FOUND, "no such snapshot").into_response(),
    }
}

/// v5.2 `POST /snapshots/{name}/scan` — rescan a template. `202` with the row
/// as it is now; the scan runs in the background (one throwaway sandbox, seconds
/// to a minute on a busy microVM host) and `security.scanned_at` moves when it
/// is done, like a build moves `state`.
async fn scan_snapshot(State(st): State<AppState>, auth: Auth, Path(name): Path<String>) -> Response {
    if !auth.admin {
        return (StatusCode::FORBIDDEN, "snapshots need the admin token").into_response();
    }
    let info = match st.snapshots.get(&name).await {
        Some(i) if i.state == proto::SnapshotState::Active => i,
        Some(_) => {
            return (StatusCode::CONFLICT, Json(json!({"error": format!("template \"{name}\" is not active")})))
                .into_response()
        }
        None => {
            return (StatusCode::NOT_FOUND, Json(json!({"error": format!("unknown template \"{name}\"")})))
                .into_response()
        }
    };
    let st2 = st.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::scan::run(&st2, &name).await {
            tracing::warn!(template = %name, error = %e, "template security scan failed");
        }
    });
    (StatusCode::ACCEPTED, Json(info)).into_response()
}

/// The refusal message when `trust: untrusted` asks for a template graded `F`.
fn insecure_for(trust: proto::Trust, template: &str, found: Option<&proto::SnapshotInfo>) -> Option<String> {
    let sec = found?.security.as_ref()?;
    if trust != proto::Trust::Untrusted || sec.grade != "F" {
        return None;
    }
    let failed: Vec<&str> =
        sec.findings.iter().filter(|c| !c.ok && c.class == "boundary").map(|c| c.id.as_str()).collect();
    Some(format!(
        "template {template} failed its security scan ({}); trust=untrusted cannot use it — fix the template, or run it trusted",
        failed.join(", ")
    ))
}

/// v4 §3a `PUT /snapshots/{name}` — how many restored sandboxes this host keeps
/// ready for this template. `base` is allowed; anything else must exist.
async fn update_snapshot(
    State(st): State<AppState>,
    auth: Auth,
    Path(name): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if !auth.admin {
        return (StatusCode::FORBIDDEN, "snapshots need the admin token").into_response();
    }
    let req: proto::UpdateSnapshotReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let Some(mut info) = st.snapshots.set_warm(&name, req.warm).await else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": format!("unknown template \"{name}\"")}))).into_response();
    };
    st.pool.set_warm(&name, req.warm).await;
    // design: only a workspace-agnostic pool (microVMs) can fill a template
    // nobody has asked for yet — a container pool needs the workspace, which
    // only a create request carries, so there the number fills the workspaces
    // the pool has served (`set_warm` above) and a new one at its first create.
    let backend = st.pool.backend();
    if backend.name() == "kubernetes" {
        if info.state == proto::SnapshotState::Active {
            let image = if name == crate::snapshots::BASE { String::new() } else { backend.template_image(&info) };
            st.pool.spawn_refill(name.clone(), String::new(), image, None);
        }
    } else if !backend.pool_by_workspace() {
        let dir = st.snapshots.dir_of(&name);
        // `base` boots the host's own rootfs until its memory has been captured;
        // every other template is the directory the build wrote.
        let snap = (name != crate::snapshots::BASE || crate::snapshots::has_memory(&dir))
            .then_some(crate::backend::SnapshotRef { dir });
        st.pool.spawn_refill(name.clone(), String::new(), String::new(), snap);
    }
    info.warm_ready = st.pool.warm_ready(&name).await;
    Json(info).into_response()
}

async fn delete_snapshot(State(st): State<AppState>, auth: Auth, Path(name): Path<String>) -> Response {
    if !auth.admin {
        return StatusCode::FORBIDDEN.into_response();
    }
    if name == crate::snapshots::BASE {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "base is the built-in image"}))).into_response();
    }
    // Deleting the rootfs a live microVM has open would not break it today (the
    // inode survives), but the next `start` would have nothing to restore.
    let users: Vec<String> =
        st.live.lock().await.values().filter(|l| l.sb.template == name).map(|l| l.sb.id.clone()).collect();
    if !users.is_empty() {
        return (StatusCode::CONFLICT, Json(json!({"error": format!("in use by {}", users.join(", "))})))
            .into_response();
    }
    let row = st.snapshots.get(&name).await;
    match st.snapshots.remove(&name).await {
        true if st.pool.backend().name() == "kubernetes" => {
            if let Some(row) = row.filter(|r| r.source.image.is_none()) {
                let image = st.pool.backend().template_image(&row);
                tracing::info!(template = %name, %image, "template deleted; its image, if it was built, stays in the registry");
            }
            st.pool.drain_template(&name).await;
            StatusCode::NO_CONTENT.into_response()
        }
        true => {
            // Unconditional: a Firecracker host still builds the rootfs with its
            // own podman, so it holds a tag per snapshot too. The call tolerates
            // a missing image, so "no podman here" costs one failed exec.
            crate::snapshots::forget_podman_image(&name);
            // A build still running for this name was cancelled by `remove`; its
            // work tree is ours to take away (it can be over a gigabyte).
            let _ = std::fs::remove_dir_all(crate::snapshots::build_dir(&st.cfg, &name));
            st.pool.drain_template(&name).await;
            StatusCode::NO_CONTENT.into_response()
        }
        false => (StatusCode::NOT_FOUND, "no such snapshot").into_response(),
    }
}

// ------------------------------------------------------------------ v3 preview

async fn create_preview(
    State(st): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let req: proto::CreatePreviewReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    if st.live_get(&id).await.is_none() {
        return (StatusCode::NOT_FOUND, "no such sandbox").into_response();
    }
    let exp = (now_ms() / 1000) as u64 + req.ttl_secs.unwrap_or(st.cfg.token_ttl_secs);
    let info = proto::PreviewInfo {
        url: format!("{}/preview/{id}/{}/", st.cfg.public_base(), req.port),
        token: crate::preview::mint(&st.cfg.token, &id, req.port, exp),
        port: req.port,
        expires_at: rfc3339_millis(exp as i64 * 1000),
    };
    st.emit(&id, &Corr::from_headers(&headers), EventType::PreviewCreated, json!({"port": req.port}));
    Json(info).into_response()
}

/// `/preview/<id>/<port>[/<rest>]` → `(id, port, rest)`.
fn split_preview(path: &str) -> Option<(String, u16, String)> {
    let rest = path.strip_prefix("/preview/")?;
    let (id, rest) = rest.split_once('/')?;
    let (port, rest) = match rest.split_once('/') {
        Some((p, r)) => (p, r),
        None => (rest, ""),
    };
    Some((id.to_string(), port.parse().ok()?, rest.to_string()))
}

/// No bearer token here: this is a URL a human pastes into a browser. The token
/// arrives once in the query, becomes a cookie scoped to this sandbox and port,
/// and everything after that is an ordinary reverse proxy hop to the guest's
/// `/proxy/<port>/...`.
async fn preview_proxy(State(st): State<AppState>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let Some((id, port, rest)) = split_preview(&path) else {
        return (StatusCode::NOT_FOUND, "not a preview path").into_response();
    };
    let query = req.uri().query().unwrap_or("").to_string();
    // Owned up front: a borrow of the request cannot be held across an await
    // (its body is Send but not Sync).
    let (cookie, xhdr) = {
        let h = req.headers();
        let get = |n| h.get(n).and_then(|v: &axum::http::HeaderValue| v.to_str().ok()).map(str::to_string);
        (get("cookie"), get("x-sbx-preview"))
    };
    let presented = crate::preview::presented(
        (!query.is_empty()).then_some(query.as_str()),
        cookie.as_deref(),
        xhdr.as_deref(),
        &id,
        port,
    );
    let Some((token, from_query)) = presented else {
        return (StatusCode::UNAUTHORIZED, "preview token missing").into_response();
    };
    if !crate::preview::verify(&st.cfg.token, &token, &id, port, (now_ms() / 1000) as u64) {
        return (StatusCode::UNAUTHORIZED, "preview token invalid or expired").into_response();
    }
    // Move the token out of the URL: it would otherwise reach the dev server's
    // logs and every `Referer` the page sends.
    if from_query {
        let q = crate::preview::strip_token(&query);
        let to = if q.is_empty() { path.clone() } else { format!("{path}?{q}") };
        return (
            StatusCode::FOUND,
            [
                (axum::http::header::LOCATION, to),
                (
                    axum::http::header::SET_COOKIE,
                    format!(
                        "{}={token}; Path=/preview/{id}/{port}/; HttpOnly; SameSite=Lax",
                        crate::preview::cookie_name(&id, port)
                    ),
                ),
            ],
        )
            .into_response();
    }

    let (conn, token) = match agent_conn(&st, &id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let busy = st.touch(&id, &Corr::default()).await;
    // A macOS native sandbox's server listens on the host's loopback and its shim
    // is not allowed to dial loopback (policy/seatbelt.sb.tmpl), so qafas, which
    // is outside the sandbox, connects to the port itself. On Linux the server
    // listens in the sandbox's own network namespace (M46), where only the shim's
    // `/proxy/{port}` reaches it, as on the other tiers.
    // The direct hop is to the dev server, not to the guest, so it carries no
    // agent token — and `strip_client_auth` below would drop it anyway.
    let (conn, token, agent_path) = if cfg!(target_os = "macos") && matches!(conn, Connector::Unix(_)) {
        (Connector::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], port))), None, rest.to_string())
    } else {
        (conn, token, format!("proxy/{port}/{rest}"))
    };
    let (mut parts, body) = req.into_parts();
    // The preview cookie and any bearer token authenticate the caller to *us*;
    // what listens on the other side is code the agent wrote (finding 2).
    agent_core::proxy::strip_client_auth(&mut parts.headers);
    if parts.headers.get(axum::http::header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket")) {
        return match WebSocketUpgrade::from_request_parts(&mut parts, &st).await {
            Ok(ws) => ws.on_upgrade(move |c| relay(st, id, conn, token, agent_path, Corr::default(), busy, c)),
            Err(e) => e.into_response(),
        };
    }
    let pq = if query.is_empty() { format!("/{agent_path}") } else { format!("/{agent_path}?{query}") };
    match send(&st, &conn, token.as_deref(), &pq, Request::from_parts(parts, body)).await {
        Ok(r) => held(r, busy),
        Err(e) => uncut(async move { guest_failed(&st, busy.as_ref(), &e).await.1 }).await,
    }
}

async fn client_event(
    State(st): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let ev: ClientEvent = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    if !ev.data.is_object() {
        return (StatusCode::BAD_REQUEST, "data must be a JSON object").into_response();
    }
    st.emit(&id, &Corr::from_headers(&headers), ev.r#type, ev.data);
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /sandboxes/{id}/processes` (protocol §3 v2). The agent answers it in
/// both tiers, so this is the same proxy hop as everything else.
async fn processes(State(st): State<AppState>, auth: Auth, Path(id): Path<String>, req: Request) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (conn, token) = match agent_conn(&st, &id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match send(&st, &conn, token.as_deref(), "/processes", req).await {
        Ok(r) => r,
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

/// Events from the egress proxy container. It knows the peer address; only we
/// know which sandbox has it.
async fn internal_events(State(st): State<AppState>, auth: Auth, Json(evs): Json<Vec<Event>>) -> Response {
    if !auth.admin {
        return StatusCode::FORBIDDEN.into_response();
    }
    // peer IP → (sandbox id, the session that created it), so `egress.*` carries
    // the same attribution every other event does (§1).
    let mut by_ip: HashMap<String, (String, String)> = HashMap::new();
    for l in st.live.lock().await.values() {
        let Some(ip) = l.backend.peer_ip(&l.sb) else { continue };
        // Late events of a stopped sandbox must not take the address of a running one.
        if l.running() || !by_ip.contains_key(&ip.to_string()) {
            by_ip.insert(ip.to_string(), (l.sb.id.clone(), l.pi_session.clone()));
        }
    }
    for mut ev in evs {
        if ev.sandbox_id.is_empty() {
            if let Some((id, session)) = ev.data.get("peer").and_then(|p| p.as_str()).and_then(|p| by_ip.get(p)) {
                ev.sandbox_id = id.clone();
                if ev.pi_session.is_empty() {
                    ev.pi_session = session.clone();
                }
                if ev.tool_call_id.is_empty() {
                    ev.tool_call_id = crate::events::egress_call(id, &ev.data);
                }
            }
        }
        let _ = st.bus.send(ev);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The running sandbox at `ip`, as the shared egress proxies need it.
fn peer_of(live: &HashMap<String, Arc<Live>>, ip: std::net::IpAddr) -> Option<crate::proxy::PeerInfo> {
    live.values()
        .find(|l| l.running() && l.backend.peer_ip(&l.sb) == Some(ip))
        .map(|l| crate::proxy::PeerInfo { egress_allow: l.egress_allow.clone(), trust: l.trust })
}

/// `GET /internal/egress/peer?ip=`: the proxy container's half of
/// `peer_lookup`, on the same admin token as `/internal/events`. 404 for an
/// address no running sandbox has.
async fn internal_peer(State(st): State<AppState>, auth: Auth, uri: Uri) -> Response {
    if !auth.admin {
        return StatusCode::FORBIDDEN.into_response();
    }
    let ip = uri.query().unwrap_or("").split('&').find_map(|kv| kv.strip_prefix("ip=")).and_then(|v| v.parse().ok());
    let Some(ip) = ip else {
        return (StatusCode::BAD_REQUEST, "ip= must be an address").into_response();
    };
    match peer_of(&*st.live.lock().await, ip) {
        Some(p) => Json(p).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn events_ws(State(st): State<AppState>, a: Auth, ws: WebSocketUpgrade) -> Response {
    stream_events(st, a, None, ws)
}

/// A tunnel host is reachable only under `/sandboxes/{id}/`, so it needs its own stream.
async fn sandbox_events_ws(
    State(st): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    stream_events(st, Auth { admin: false, sandbox: Some(id.clone()) }, Some(id), ws)
}

fn stream_events(st: AppState, a: Auth, only: Option<String>, ws: WebSocketUpgrade) -> Response {
    let mut rx = st.bus.subscribe();
    ws.on_upgrade(move |sock| async move {
        let (mut tx, mut client) = sock.split();
        let mut closing = st.closing.subscribe();
        let gone_after = st.ws_ping * 2;
        // Time of the oldest unanswered ping.
        let mut asked: Option<tokio::time::Instant> = None;
        let mut absent = 0;
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + st.ws_ping, st.ws_ping);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let (msg, last) = tokio::select! {
                biased;
                m = client.next() => match m {
                    // The next read after a Close sends the answer.
                    Some(Ok(_)) => {
                        asked = None;
                        continue;
                    }
                    _ => return,
                },
                // Send before the events, because a backlog can take longer than a ping.
                _ = tick.tick() => {
                    // The last event comes after the backend is done, so check more than once.
                    match &only {
                        Some(id) if st.live_get(id).await.is_none() => absent += 1,
                        _ => absent = 0,
                    }
                    if (absent > 1 && rx.is_empty()) || asked.is_some_and(|t| t.elapsed() >= gone_after) {
                        break;
                    }
                    (AxMsg::Ping(Default::default()), false)
                }
                ev = rx.recv() => {
                    let ev = match ev {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!(dropped = n, "client event stream lagged");
                            continue;
                        }
                        Err(_) => break,
                    };
                    // A scoped token streams its own sandbox only; host-level events
                    // (empty `sandbox_id`) stay with the admin.
                    if !a.allows(&ev.sandbox_id) {
                        continue;
                    }
                    let Ok(txt) = serde_json::to_string(&ev) else { continue };
                    (AxMsg::Text(txt.into()), only.is_some() && ev.r#type == EventType::SandboxDestroyed)
                }
                _ = async { drop(closing.wait_for(|c| *c).await) } => break,
            };
            let ping = matches!(msg, AxMsg::Ping(_));
            if !matches!(tokio::time::timeout(gone_after, tx.send(msg)).await, Ok(Ok(()))) {
                return;
            }
            if ping {
                asked = asked.or_else(|| Some(tokio::time::Instant::now()));
            }
            if last {
                break;
            }
        }
        // Drop a client that does not answer the close.
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            let _ = tx.close().await;
            while let Some(Ok(_)) = client.next().await {}
        })
        .await;
    })
}

const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

type GuestEvents = tokio_tungstenite::WebSocketStream<Conn>;

/// One attempt at a sandbox's own `/events/ws`, bounded so a wedged guest
/// cannot hold up the request that is waiting on it. Create and `start` await
/// the first one before answering, so the stream is subscribed by the time the
/// client's first command runs; a failure is only logged, the redial loop keeps
/// trying.
async fn dial_guest_events(id: &str, conn: &Connector, token: Option<&str>) -> Option<GuestEvents> {
    let dial = async {
        let io = conn.connect().await?;
        let mut req =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request("ws://sandbox/events/ws")?;
        if let Some(Ok(t)) = token.map(str::parse) {
            req.headers_mut().insert(proto::HDR_AGENT_TOKEN, t);
        }
        anyhow::Ok(tokio_tungstenite::client_async(req, io).await?.0)
    };
    let r = tokio::time::timeout(std::time::Duration::from_secs(2), dial).await;
    r.map_err(|_| anyhow::anyhow!("timed out"))
        .and_then(|r| r)
        .map_err(|e| tracing::debug!(sandbox_id = %id, error = %e, "no in-guest event stream"))
        .ok()
}

/// Republishes a VM-tier sandbox's own `/events/ws` onto this daemon's bus,
/// with the host id filled in, for as long as the sandbox runs.
///
/// The guest cannot POST to us: it sits on an internal network whose only exit
/// is the egress proxy (D7). So the direction is inverted — we pull, over the
/// connector we already have. `first` is the already-open stream from
/// `dial_guest_events`; when a stream ends the loop redials, until the sandbox
/// is gone, not running, or a newer loop has taken over (`events_gen`).
pub fn spawn_guest_events(st: AppState, l: Arc<Live>, first: Option<GuestEvents>) {
    let started_gen = l.events_gen.load(Ordering::Relaxed);
    tokio::spawn(async move {
        let id = l.sb.id.clone();
        let mut stream = first;
        loop {
            if let Some(s) = stream.take() {
                pump_guest_events(&st, &id, s).await;
                tracing::debug!(sandbox_id = %id, "guest event stream ended");
            }
            // ponytail: fixed 1 s, no backoff — a guest that never serves the
            // stream costs one failed dial a second until it stops; add backoff
            // if that ever shows up in a profile.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if l.events_gen.load(Ordering::Relaxed) != started_gen || st.live_get(&id).await.is_none() {
                return;
            }
            match l.state() {
                // These wake through `transition(Start)`, which bumps the
                // generation and spawns a fresh loop.
                SandboxState::Stopped | SandboxState::Archived | SandboxState::Destroyed => return,
                // The guest is frozen and its stream is the one a resume keeps:
                // wait it out rather than dial a VM that cannot answer.
                SandboxState::Paused => continue,
                _ => {}
            }
            stream = dial_guest_events(&id, &l.sb.connector, l.sb.agent_token.as_deref()).await;
            // The dial can take 2 s: a stop and start inside it hands the same
            // address to a new loop, and this stream would double every event.
            if l.events_gen.load(Ordering::Relaxed) != started_gen {
                return;
            }
        }
    });
}

const MAX_GUEST_EVENT: usize = 64 * 1024;

async fn pump_guest_events(st: &AppState, id: &str, mut stream: GuestEvents) {
    while let Some(Ok(m)) = stream.next().await {
        let TgMsg::Text(t) = m else {
            if matches!(m, TgMsg::Close(_)) {
                break;
            }
            continue; // Ping/Pong/Binary say nothing about the sandbox
        };
        match serde_json::from_str::<Event>(&t) {
            // The control plane refuses the whole batch with such an event.
            Ok(ev) if !ev.data.is_object() => tracing::warn!(sandbox_id = id, "guest event without object data"),
            Ok(mut ev) => {
                if t.len() > MAX_GUEST_EVENT {
                    st.metrics.guest_event_oversized();
                    tracing::warn!(
                        sandbox_id = id,
                        bytes = t.len(),
                        r#type = ev.r#type.as_str(),
                        "guest event too large"
                    );
                    if ev.r#type != EventType::SecurityAlert {
                        continue;
                    }
                    // Padding a command must not hide its alert.
                    let short = |k: &str| ev.data[k].as_str().map(|v| v.chars().take(256).collect::<String>());
                    ev.data = json!({"rule": short("rule"), "severity": short("severity"), "msg": short("msg"),
                                     "evidence": {"dropped_bytes": t.len()}});
                }
                ev.host_id = st.cfg.host_id.clone();
                ev.sandbox_id = id.to_string();
                // `died` must not report the end of this session command again.
                if ev.r#type == EventType::ExecEnd {
                    if let Some(l) = st.live_get(id).await {
                        let mut hold = l.in_flight.lock().expect("in flight");
                        let same = |w: &&mut Work| w.command.is_some() && w.corr.tool_call_id == ev.tool_call_id;
                        if let Some(w) = hold.work.values_mut().find(same) {
                            w.command = None;
                        }
                    }
                }
                // v5.1 §1: the guest pushes its own usage while an exec is
                // live. Taking it here is what makes `SandboxInfo.usage`
                // follow a burst instead of waiting for the 5 s pull, which
                // stays as the only sample an idle sandbox ever produces.
                if ev.r#type == EventType::SandboxUsage {
                    if let Ok(u) = serde_json::from_value::<proto::SandboxUsage>(ev.data.clone()) {
                        if let Some(l) = st.live_get(id).await {
                            *l.usage.lock().expect("usage") = Some(u);
                        }
                    }
                }
                let _ = st.bus.send(ev);
            }
            Err(e) => tracing::debug!(error = %e, "unparsable guest event"),
        }
    }
}

// ------------------------------------------------------------------ agent proxy

/// The connector to talk to a sandbox's guest, or the response to send instead.
///
/// v4 transparent start (D23): a `stopped` sandbox is woken here rather than in
/// every SDK and harness, so an idle-stopped sandbox looks like a slow first
/// call. `paused` and `archived` are explicit states and stay a 409.
/// `transition` holds the per-sandbox `op` lock and is idempotent, so concurrent
/// requests wake it exactly once.
/// v4: the podman tier's guest also wants `X-Sbx-Agent-Token`, so the secret
/// travels with the connector — every hop below adds it.
async fn agent_conn(st: &AppState, id: &str) -> Result<(Connector, Option<String>), Response> {
    let Some(l) = st.live_get(id).await else {
        return Err((StatusCode::NOT_FOUND, "no such sandbox").into_response());
    };
    if l.state() == SandboxState::Stopped {
        if let Err(e) = transition_for_client(st, &l, Verb::Start, "use").await {
            st.emit(id, &Corr::default(), EventType::Error, json!({"msg": e.to_string()}));
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("cannot wake the sandbox: {e}")})),
            )
                .into_response());
        }
    }
    if !l.running() {
        return Err((StatusCode::CONFLICT, Json(json!({"error": format!("sandbox is {}", state_name(l.state()))})))
            .into_response());
    }
    Ok((l.sb.connector.clone(), l.sb.agent_token.clone()))
}

fn content_length(h: &HeaderMap) -> u64 {
    h.get(axum::http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// The `path=` of an agent request, for the log line and the `fs.*` events.
/// Decoded by the same extractor the guest's own `/fs/*` handlers use, so the
/// two can never disagree about an escaped path. Empty for a request that has
/// none, which is most of them.
fn query_path(uri: &Uri) -> String {
    axum::extract::Query::<agent_core::fs::PathQ>::try_from_uri(uri).map(|q| q.0.path).unwrap_or_default()
}

/// Sends one request to the agent. Only `Connector::Tcp` goes through the pooled
/// client; `Unix` (the native shim's socket) and `Relay` (rootful podman/Docker)
/// connect per request, and vsock keeps one idle connection per sandbox
/// (`Keepalive`) and handshakes afresh when a call finds it busy.
/// `pq` is the agent path, i.e. everything after `/agent` plus the query.
async fn send(
    st: &AppState,
    conn: &Connector,
    token: Option<&str>,
    pq: &str,
    mut req: Request,
) -> anyhow::Result<Response> {
    if let Some(t) = token {
        req.headers_mut().insert(proto::HDR_AGENT_TOKEN, t.parse()?);
    }
    match conn.tcp_authority() {
        Some(authority) => {
            *req.uri_mut() = format!("http://{authority}{pq}").parse()?;
            let resp = st.agent.request(req).await?;
            Ok(resp.map(axum::body::Body::new).into_response())
        }
        None => {
            // The sandbox's kept-open connection when it is idle; otherwise a
            // fresh one, so a second call never queues behind a long exec.
            let pool = conn.keepalive();
            let mut sender = match pool {
                Some(k) => k.take().await,
                None => None,
            };
            if sender.is_none() {
                let io: Conn = conn.connect().await?;
                let (s, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                sender = Some(s);
            }
            let mut sender = sender.expect("a sender either taken or just built");
            *req.uri_mut() = pq.parse()?;
            req.headers_mut().insert(axum::http::header::HOST, "sandbox".parse()?);
            let resp = sender.send_request(req).await?;
            // Back straight away: `is_ready` stays false until this response's
            // body is done, so the next taker only gets it once it is usable.
            if let Some(k) = pool {
                k.put(sender).await;
            }
            Ok(resp.map(axum::body::Body::new).into_response())
        }
    }
}

async fn agent_http(
    State(st): State<AppState>,
    auth: Auth,
    Path((id, rest)): Path<(String, String)>,
    req: Request,
) -> Response {
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (conn, token) = match agent_conn(&st, &id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let corr = Corr::from_headers(req.headers());
    let busy = st.touch(&id, &corr).await;
    let started = std::time::Instant::now();
    let method = req.method().clone();
    let path = query_path(req.uri());
    let req_bytes = content_length(req.headers());
    // The guest buffers `/fs/tar` and `/fs/write` whole and, on the remote tier,
    // extracts onto a tmpfs — so the cap is enforced here as well as at the far
    // end: `content-length` up front, the stream itself after.
    let cap = st.cfg.max_upload_mb * 1024 * 1024;
    if req_bytes > cap {
        let msg = format!("body over SBX_MAX_UPLOAD_MB ({} MiB)", st.cfg.max_upload_mb);
        return (StatusCode::PAYLOAD_TOO_LARGE, msg).into_response();
    }
    let req = {
        let (parts, body) = req.into_parts();
        let limited = http_body_util::Limited::new(body, cap as usize);
        Request::from_parts(parts, axum::body::Body::new(limited))
    };
    // Strip the `/sandboxes/{id}/agent` prefix: the agent serves `/fs/list`,
    // not the routed path.
    let pq = match req.uri().query() {
        Some(q) => format!("/{rest}?{q}"),
        None => format!("/{rest}"),
    };

    // `POST /exec` is the only route whose body we look at: it is small, and it
    // is what makes exec.start meaningful.
    let req = if rest == "exec" && method == axum::http::Method::POST {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, 8 * 1024 * 1024).await else {
            return (StatusCode::BAD_REQUEST, "exec body too large").into_response();
        };
        if let Ok(er) = serde_json::from_slice::<ExecReq>(&bytes) {
            st.emit(&id, &corr, EventType::ExecStart, json!({"cmd": er.cmd, "cwd": er.cwd, "pty": false}));
        }
        Request::from_parts(parts, axum::body::Body::from(bytes))
    } else {
        req
    };

    let session = rest.strip_prefix("sessions/").and_then(|r| r.strip_suffix("/exec"));
    let resp = match send(&st, &conn, token.as_deref(), &pq, req).await {
        Ok(r) => r,
        Err(e) => {
            let exec = method == axum::http::Method::POST && (rest == "exec" || session.is_some());
            let failed = async move {
                let (why, answer) = guest_failed(&st, busy.as_ref(), &e).await;
                st.emit(&id, &corr, EventType::Error, json!({"msg": why}));
                if exec {
                    exec_cut(&st, &id, &corr, started.elapsed().as_millis() as i64, &why);
                }
                answer
            };
            return uncut(failed).await;
        }
    };

    let resp = match (rest.as_str(), &method) {
        ("exec", &axum::http::Method::POST) => {
            let (parts, body) = resp.into_parts();
            let bytes = axum::body::to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
            let exit = serde_json::from_slice::<ExecResp>(&bytes).map(|r| r.exit).unwrap_or(-1);
            st.emit(
                &id,
                &corr,
                EventType::ExecEnd,
                json!({
                    "exit": exit,
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "bytes_out": bytes.len(),
                }),
            );
            Response::from_parts(parts, axum::body::Body::from(bytes))
        }
        ("fs/read", _) => {
            let bytes = content_length(resp.headers());
            st.emit(&id, &corr, EventType::FileRead, json!({"path": path, "bytes": bytes}));
            resp
        }
        ("fs/write", &axum::http::Method::PUT) | ("fs/tar", &axum::http::Method::PUT) => {
            st.emit(&id, &corr, EventType::FileWrite, json!({"path": path, "bytes": req_bytes}));
            resp
        }
        // An `async` session command continues without a request.
        _ if session.is_some() && resp.status() == StatusCode::ACCEPTED => {
            let (parts, body) = resp.into_parts();
            let bytes = axum::body::to_bytes(body, 64 * 1024).await.unwrap_or_default();
            let started: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            if let (Some(sid), Some(cid), Some(b)) = (session, started["command_id"].as_str(), &busy) {
                hold_command(st.clone(), InFlight::new(&b.0, &corr, Some(now_ms())), sid.to_string(), cid.to_string());
            }
            Response::from_parts(parts, axum::body::Body::from(bytes))
        }
        _ => resp,
    };
    held(resp, busy)
}

fn held(resp: Response, busy: Option<InFlight>) -> Response {
    resp.map(|b| {
        axum::body::Body::new(b.map_frame(move |f| {
            let _ = &busy;
            f
        }))
    })
}

const COMMAND_POLL: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 50 } else { 5000 });
/// Stop the wait after this many polls in a row fail, because a loaded guest can miss one.
const COMMAND_MISSES: u32 = 12;

fn hold_command(st: AppState, busy: InFlight, sid: String, cid: String) {
    tokio::spawn(async move {
        let l = &busy.0;
        let mut misses = 0;
        while misses < COMMAND_MISSES {
            tokio::time::sleep(COMMAND_POLL).await;
            if st.live_get(&l.sb.id).await.is_none() {
                return;
            }
            // A microVM command continues after a resume or a wake.
            if !l.running() {
                continue;
            }
            match crate::backend::command_running(&l.sb.connector, l.sb.agent_token.as_deref(), &sid, &cid).await {
                Ok(true) => misses = 0,
                Ok(false) => return,
                Err(_) => misses += 1,
            }
        }
        tracing::warn!(sandbox_id = %l.sb.id, sid, cid, "guest does not answer for a running command; not held");
    });
}

async fn agent_ws(
    State(st): State<AppState>,
    auth: Auth,
    uri: Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // The route patterns differ in how many segments they capture, so the id
    // comes off the path rather than out of an extractor.
    let id = uri.path().strip_prefix("/sandboxes/").and_then(|r| r.split('/').next()).unwrap_or_default().to_string();
    if !auth.allows(&id) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (conn, token) = match agent_conn(&st, &id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let corr = Corr::from_headers(&headers);
    let busy = st.touch(&id, &corr).await;
    // Everything after `/agent` is the agent path.
    let rest = uri.path().split_once("/agent/").map(|(_, r)| r.to_string()).unwrap_or_default();
    ws.on_upgrade(move |client| relay(st, id, conn, token, rest, corr, busy, client))
}

const RELAY_DIAL: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 300 } else { 30_000 });

#[allow(clippy::too_many_arguments)]
async fn relay(
    st: AppState,
    id: String,
    conn: Connector,
    token: Option<String>,
    rest: String,
    corr: Corr,
    busy: Option<InFlight>,
    client: WebSocket,
) {
    // The correlation headers have to reach the agent too: in-guest telemetry
    // attributes a grandchild to the tool call by reading them off this upgrade.
    let mut request = match tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
        "ws://sandbox/{rest}"
    )) {
        Ok(r) => r,
        Err(e) => {
            st.emit(&id, &corr, EventType::Error, json!({"msg": format!("ws request: {e}")}));
            return;
        }
    };
    if let (Ok(s), Ok(t)) = (corr.pi_session.parse(), corr.tool_call_id.parse()) {
        request.headers_mut().insert(proto::HDR_PI_SESSION, s);
        request.headers_mut().insert(proto::HDR_TOOL_CALL_ID, t);
    }
    if let Some(Ok(t)) = token.as_deref().map(str::parse) {
        request.headers_mut().insert(proto::HDR_AGENT_TOKEN, t);
    }
    let dial = async {
        let io = conn.connect().await?;
        anyhow::Ok(
            tokio_tungstenite::client_async(request, io).await.map_err(|e| anyhow::anyhow!("ws upgrade: {e}"))?.0,
        )
    };
    // The relay sees a client hang-up only when it runs, so the dial needs its own end.
    let dialled = tokio::time::timeout(RELAY_DIAL, dial).await;
    let upstream = match dialled.unwrap_or_else(|_| Err(anyhow::anyhow!("ws upgrade: timed out"))) {
        Ok(s) => s,
        Err(e) => {
            st.emit(&id, &corr, EventType::Error, json!({"msg": e.to_string()}));
            return;
        }
    };

    let (mut cw, mut cr) = client.split();
    let (mut uw, mut ur) = upstream.split();
    let started = std::time::Instant::now();
    let is_exec = rest == "exec/ws";
    let running = std::sync::atomic::AtomicBool::new(false);
    let bytes_out = std::sync::atomic::AtomicUsize::new(0);
    let ended = |f: &str| {
        if let Ok(ExecFrame::Exit { code, duration_ms, .. }) = serde_json::from_str::<ExecFrame>(f) {
            running.store(false, Ordering::Relaxed);
            let data =
                json!({"exit": code, "duration_ms": duration_ms, "bytes_out": bytes_out.load(Ordering::Relaxed)});
            st.emit(&id, &corr, EventType::ExecEnd, data);
        }
    };

    // Both return `true` if the client left.
    let c2u = async {
        while let Some(Ok(m)) = cr.next().await {
            if is_exec {
                if let AxMsg::Text(t) = &m {
                    // The `start` frame is the streaming equivalent of a POST body.
                    if let Ok(ExecFrame::Start { cmd, cwd, pty, .. }) = serde_json::from_str::<ExecFrame>(t) {
                        running.store(true, Ordering::Relaxed);
                        st.emit(
                            &id,
                            &corr,
                            EventType::ExecStart,
                            json!({"cmd": cmd, "cwd": cwd, "pty": pty.is_some()}),
                        );
                    }
                }
            }
            let out = match m {
                AxMsg::Text(t) => TgMsg::Text(t.as_str().into()),
                AxMsg::Binary(b) => TgMsg::Binary(b),
                AxMsg::Ping(b) => TgMsg::Ping(b),
                AxMsg::Pong(b) => TgMsg::Pong(b),
                AxMsg::Close(_) => {
                    // The next read sends the answer.
                    let _ = tokio::time::timeout(CLOSE_WAIT, cr.next()).await;
                    break;
                }
            };
            if uw.send(out).await.is_err() {
                return false;
            }
        }
        true
    };

    let u2c = async {
        while let Some(Ok(m)) = ur.next().await {
            let out = match m {
                TgMsg::Text(t) => {
                    bytes_out.fetch_add(t.len(), Ordering::Relaxed);
                    if is_exec {
                        ended(&t);
                    }
                    AxMsg::Text(t.as_str().into())
                }
                TgMsg::Binary(b) => {
                    bytes_out.fetch_add(b.len(), Ordering::Relaxed);
                    AxMsg::Binary(b)
                }
                TgMsg::Ping(b) => AxMsg::Ping(b),
                TgMsg::Pong(b) => AxMsg::Pong(b),
                TgMsg::Close(_) | TgMsg::Frame(_) => break,
            };
            if cw.send(out).await.is_err() {
                return true;
            }
        }
        if is_exec && bytes_out.load(Ordering::Relaxed) == 0 {
            tracing::debug!(id, elapsed_ms = started.elapsed().as_millis() as u64, "exec ws produced no output");
        }
        false
    };

    // Stop when one end is gone, although the other end can stay open.
    let client_left = tokio::select! {
        left = c2u => left,
        left = u2c => left,
    };
    let mut why = None;
    if client_left {
        drop((cw, cr, busy));
        // The guest closes stdin and the command continues, but no end report follows.
        let _ = tokio::time::timeout(CLOSE_WAIT, uw.close()).await;
        why = Some("the client left before the command ended".to_string());
    } else {
        if running.load(Ordering::Relaxed) {
            why = guest_gone(&st, busy.as_ref()).await;
        }
        drop(busy);
        // A close reason holds at most 123 bytes.
        let reason = why.as_deref().map(|w| w.split(';').next().unwrap_or(w).chars().take(120).collect::<String>());
        let frame = reason.map(|r| axum::extract::ws::CloseFrame { code: 1011, reason: r.into() });
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            let _ = cw.send(AxMsg::Close(frame)).await;
            while let Some(Ok(_)) = cr.next().await {}
        })
        .await;
    }
    if running.load(Ordering::Relaxed) {
        let why = why.as_deref().unwrap_or("the connection to the sandbox ended");
        exec_cut(&st, &id, &corr, started.elapsed().as_millis() as i64, why);
    }
}

/// How long all the parks together may take. systemd gives us
/// `TimeoutStopSec=60`; past this budget a sandbox is destroyed rather than
/// risking a SIGKILL in the middle of a snapshot.
const PARK_BUDGET_SECS: u64 = 45;

/// v4d: stop this sandbox into its snapshot and mark the record so the next
/// start restores it. `transition` takes the per-sandbox `op` lock, so a verb
/// already in flight finishes first, and does the state, the event and the
/// persist exactly as a client `stop` would.
async fn park(st: &AppState, l: &Arc<Live>) -> anyhow::Result<()> {
    transition(st, l, Verb::Stop, "daemon_shutdown").await?;
    let mut rec = crate::livetable::LiveRecord::from(&**l);
    rec.resume_on_start = true;
    let r = crate::livetable::write_rec(&st.cfg, &rec);
    st.record_written(&r);
    Ok(r?)
}

/// Parks what can come back and destroys the rest. Called on shutdown.
pub async fn shutdown(st: &AppState) {
    // Before the parks, which can take a while: a create waiting on its guest
    // must not outlast the stop (systemd gives it 60 s, a cold boot takes 83).
    st.pool.close().await;
    let all: Vec<Arc<Live>> = st.live.lock().await.drain().map(|(_, v)| v).collect();
    for l in &all {
        crate::events::forget_call(&l.sb.id);
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(PARK_BUDGET_SECS);
    let jobs = all.into_iter().map(|l| async move {
        if l.backend.name() == "kubernetes" {
            // Wait for a wake in flight, else its pod runs after we exit.
            let _ = tokio::time::timeout_at(deadline, l.op.lock()).await;
        }
        let rec = crate::livetable::LiveRecord::from(&*l);
        // Only a tier that can take a sandbox back at the next start answers
        // `adopt`: the microVM one, and pods with a volume claim. Everything else
        // still has a container to stop.
        let adoptable = l.backend.adopt(&rec).is_some();
        // A stopped or archived sandbox has no process to leak and a record on
        // disk: destroying it here would make an orderly restart — or a host
        // reboot, where systemd stops us with SIGTERM — lose exactly what the
        // persisted table exists to keep.
        if adoptable && matches!(rec.state, SandboxState::Stopped | SandboxState::Archived) {
            return false;
        }
        // v4d: a running microVM is snapshotted rather than destroyed, and the
        // record says to restore it. `auto_delete_secs: 0` is "ephemeral": it
        // exists only while it runs, so a restart must not resurrect it.
        if adoptable
            && matches!(rec.state, SandboxState::Ready | SandboxState::Busy | SandboxState::Paused)
            && l.auto_delete_secs != Some(0)
        {
            match tokio::time::timeout_at(deadline, park(st, &l)).await {
                Ok(Ok(())) => return true,
                // Its record still says it runs, so the next start removes the pod and keeps the files.
                r if l.backend.name() == "kubernetes" => {
                    tracing::warn!(result = ?r, sandbox_id = %l.sb.id, "park did not finish; left for the next start");
                    return false;
                }
                Ok(Err(e)) => tracing::warn!(
                    error = %e, sandbox_id = %l.sb.id, "park failed; destroying instead"),
                Err(_) => tracing::warn!(
                    sandbox_id = %l.sb.id, "park did not finish in the shutdown budget; destroying instead"),
            }
        }
        st.forget(&l.sb.id);
        if let Err(e) = l.backend.destroy(&l.sb).await {
            tracing::warn!(error = %e, sandbox_id = l.sb.id, "shutdown destroy failed");
        }
        false
    });
    let parked = futures_util::future::join_all(jobs).await.into_iter().filter(|p| *p).count();
    if parked > 0 {
        tracing::info!(parked, "parked {parked} running sandboxes for restart");
    }
    st.pool.drain().await;
    st.scans.stop(st.pool.backend()).await;
    st.closing.send_replace(true);
}

/// For a removed host: unlike `shutdown`, it parks nothing and the daemon continues.
pub async fn evacuate(st: &AppState) {
    st.pool.pause(true).await;
    let ids: Vec<String> = st.live.lock().await.keys().cloned().collect();
    futures_util::future::join_all(ids.iter().map(|id| destroy_inner(st, id, "host_removed"))).await;
}

/// v4d: restart what `shutdown` parked, by the same path `POST /start` takes —
/// so the restore, `ready`, the `sandbox.started` event, the guest telemetry
/// stream and the persist (which clears `resume_on_start`) all happen exactly as
/// they do for a client. Returns how many came back.
///
/// A resume that fails leaves the sandbox `stopped`: the next request wakes it
/// transparently, which is the same retry with a better error path.
pub async fn resume_parked(st: &AppState, ids: &[String]) -> usize {
    let jobs = ids.iter().cloned().map(|id| async move {
        let Some(l) = st.live_get(&id).await else { return 0 };
        match transition(st, &l, Verb::Start, "daemon_restart").await {
            Ok(()) => 1,
            Err(e) => {
                tracing::warn!(error = %e, sandbox_id = %id, "parked sandbox did not resume; it stays stopped");
                // Clears the flag (`From<&Live>` writes it false), so the next
                // shutdown does not keep trying to resurrect it.
                let _ = st.persist(&l);
                0
            }
        }
    });
    futures_util::stream::iter(jobs).buffer_unordered(8).fold(0, |n, one| async move { n + one }).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_is_refused_only_on_an_f_template() {
        let chk = |class: &str, ok: bool| proto::SecurityCheck {
            id: format!("{class}-{ok}"),
            class: class.into(),
            ok,
            detail: String::new(),
        };
        let row = |grade: &str, findings: Vec<proto::SecurityCheck>| {
            let mut i = crate::snapshots::new_info("t", proto::SnapshotSource::default(), 0, false);
            i.security = Some(proto::TemplateSecurity {
                grade: grade.into(),
                scanned_at: String::new(),
                image_digest: String::new(),
                findings,
            });
            i
        };
        let f = row("F", vec![chk("boundary", false), chk("hygiene", false)]);
        let msg = insecure_for(proto::Trust::Untrusted, "t", Some(&f)).expect("refused");
        assert!(msg.contains("boundary-false") && !msg.contains("hygiene"), "{msg}");
        assert!(insecure_for(proto::Trust::Trusted, "t", Some(&f)).is_none(), "trusted may use it");
        let c = row("C", vec![chk("hygiene", false); 3]);
        assert!(insecure_for(proto::Trust::Untrusted, "t", Some(&c)).is_none(), "hygiene alone never refuses");
        let unscanned = crate::snapshots::new_info("t", proto::SnapshotSource::default(), 0, false);
        assert!(insecure_for(proto::Trust::Untrusted, "t", Some(&unscanned)).is_none(), "no grade, no refusal");
    }
    use crate::config::FileConfig;

    fn state() -> AppState {
        state_of("api-test", Caps::default())
    }

    struct Null;
    impl crate::backend::Backend for Null {
        fn name(&self) -> &'static str {
            "null"
        }
        fn create(&self, _s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
            Box::pin(async { anyhow::bail!("no") })
        }
        fn destroy(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// A backend that can hold a sandbox with no process of its own and take it
    /// back at the next start — what the microVM tier is, as far as `shutdown`
    /// and `resume_parked` can tell.
    struct Parkable;
    impl crate::backend::Backend for Parkable {
        fn name(&self) -> &'static str {
            "firecracker"
        }
        fn create(&self, _s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
            Box::pin(async { anyhow::bail!("no") })
        }
        fn destroy(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn adopt(&self, rec: &crate::livetable::LiveRecord) -> Option<Sandbox> {
            Some(Sandbox {
                id: rec.id.clone(),
                template: rec.template.clone(),
                workspace_path: rec.workspace_path.clone(),
                connector: Connector::Tcp("127.0.0.1:1".parse().expect("addr")),
                agent_token: None,
                peer_ip: rec.peer_ip,
                created_at: rec.created_at.clone(),
                ready_at: None,
                boot_ms: 0,
            })
        }
        fn supports_lifecycle(&self, _v: Verb) -> bool {
            true
        }
        fn stop(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn start(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// `tag` keeps one test's snapshot records out of the next one's directory.
    fn state_of(tag: &str, caps: Caps) -> AppState {
        state_with(tag, caps, Arc::new(Null))
    }

    fn state_with(tag: &str, caps: Caps, backend: Arc<dyn crate::backend::Backend>) -> AppState {
        let mut c = Config::resolve(FileConfig::default());
        // The snapshot store writes records; keep the tests out of the real state dir.
        c.state_dir = std::env::temp_dir().join(format!("sbx-{tag}-{}", std::process::id())).display().to_string();
        let cfg = Arc::new(c);
        let bus = crate::events::bus();
        AppState::new(
            cfg.clone(),
            Pool::new(
                backend,
                crate::pool::Policy { base: 0, recent_secs: 3600, recent_max: 4 },
                bus.clone(),
                "h".into(),
                cfg.default_limits(),
            ),
            bus,
            caps,
        )
    }

    #[test]
    fn scoped_tokens_only_open_their_own_sandbox() {
        let secret = "dev";
        let now = 1_000u64;
        let tok = hmac_token::mint(secret, "sbx_a", now + 60);
        let a = Auth { admin: false, sandbox: hmac_token::verify(secret, &tok, now) };
        assert!(a.allows("sbx_a"));
        assert!(!a.allows("sbx_b"));
        assert!(Auth { admin: true, sandbox: None }.allows("anything"));
        assert_eq!(hmac_token::verify(secret, &tok, now + 61), None, "expiry is enforced");
    }

    #[test]
    fn bearer_header_or_query_token() {
        let mut h = HeaderMap::new();
        let uri: Uri = "/events/ws".parse().unwrap();
        assert_eq!(presented_token(&h, &uri), None);
        h.insert(axum::http::header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(presented_token(&h, &uri).as_deref(), Some("abc"));

        // The query fallback exists for WebSocket clients that cannot set
        // headers, and for nothing else: on a plain GET there is no token at
        // all, so the extractor answers 401.
        let uri: Uri = "/events/ws?token=xyz".parse().unwrap();
        assert_eq!(presented_token(&HeaderMap::new(), &uri), None);
        let mut ws = HeaderMap::new();
        ws.insert(axum::http::header::UPGRADE, "WebSocket".parse().unwrap());
        assert_eq!(presented_token(&ws, &uri).as_deref(), Some("xyz"));
    }

    /// Finding 1: a scoped token is one sandbox's, not the host's.
    #[tokio::test]
    async fn a_scoped_token_sees_one_sandbox_and_no_host_wide_route() {
        let st = state();
        live_for(&st, "sbx_a").await;
        live_for(&st, "sbx_b").await;
        let scoped = || Auth { admin: false, sandbox: Some("sbx_a".into()) };
        let admin = || Auth { admin: true, sandbox: None };

        let mine = list(State(st.clone()), scoped()).await.0;
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id, "sbx_a");
        assert_eq!(list(State(st.clone()), admin()).await.0.len(), 2);

        for r in [
            pool_stats(State(st.clone()), scoped()).await,
            policy(State(st.clone()), scoped()).await,
            list_snapshots(State(st.clone()), scoped()).await,
            get_snapshot(State(st.clone()), scoped(), Path("snap".into())).await,
        ] {
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }
        assert_eq!(pool_stats(State(st.clone()), admin()).await.status(), StatusCode::OK);
        assert_eq!(policy(State(st), admin()).await.status(), StatusCode::OK);
    }

    /// Finding 5: an oversize upload is refused here, not in the guest's RAM.
    #[tokio::test]
    async fn an_oversize_upload_is_413_before_it_reaches_the_guest() {
        let st = state();
        live_for(&st, "sbx_up").await;
        let put = |len: u64| {
            let mut req = Request::new(axum::body::Body::empty());
            *req.method_mut() = axum::http::Method::PUT;
            *req.uri_mut() = "/sandboxes/sbx_up/agent/fs/tar?path=/w".parse().unwrap();
            req.headers_mut().insert(axum::http::header::CONTENT_LENGTH, len.into());
            req
        };
        let over = (st.cfg.max_upload_mb + 1) * 1024 * 1024;
        let r = agent_http(
            State(st.clone()),
            Auth { admin: true, sandbox: None },
            Path(("sbx_up".into(), "fs/tar".into())),
            put(over),
        )
        .await;
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Under the cap it gets as far as the (dead) connector, i.e. past this check.
        let r = agent_http(
            State(st),
            Auth { admin: true, sandbox: None },
            Path(("sbx_up".into(), "fs/tar".into())),
            put(1024),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    }

    /// v4 §2: the forward is a pipe. The body below never ends, so a handler
    /// that collected it before dialling the guest would hang here instead of
    /// failing at the (dead) connector.
    #[tokio::test]
    async fn the_agent_forward_streams_and_never_collects_the_body() {
        let st = state();
        live_for(&st, "sbx_stream").await;
        let endless =
            futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(axum::body::Bytes::from_static(&[0u8; 8192])));
        let mut req = Request::new(axum::body::Body::from_stream(endless));
        *req.method_mut() = axum::http::Method::PUT;
        *req.uri_mut() = "/sandboxes/sbx_stream/agent/fs/tar?path=/w".parse().unwrap();

        let call = agent_http(
            State(st),
            Auth { admin: true, sandbox: None },
            Path(("sbx_stream".into(), "fs/tar".into())),
            req,
        );
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), call)
            .await
            .expect("the forward buffered the body instead of streaming it");
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    }

    /// v4 §2: every hop to a podman guest proves it is qafas. A sandbox with
    /// no token (native, firecracker) sends no header at all.
    #[tokio::test]
    async fn the_agent_forward_carries_the_per_sandbox_token() {
        // Stands in for the guest: echoes back what it was asked with.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/processes",
                axum::routing::get(|h: HeaderMap| async move {
                    h.get(proto::HDR_AGENT_TOKEN).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string()
                }),
            );
            axum::serve(l, app).await.unwrap()
        });

        let st = state();
        live_at(&st, "sbx_tok", Connector::Tcp(addr), Some("s3cret"), None, "").await;
        live_at(&st, "sbx_none", Connector::Tcp(addr), None, None, "").await;
        let seen = |id: &'static str| {
            let st = st.clone();
            async move {
                let r = processes(
                    State(st),
                    Auth { admin: true, sandbox: None },
                    Path(id.into()),
                    Request::new(axum::body::Body::empty()),
                )
                .await;
                assert_eq!(r.status(), StatusCode::OK);
                let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                String::from_utf8_lossy(&b).into_owned()
            }
        };
        assert_eq!(seen("sbx_tok").await, "s3cret");
        assert_eq!(seen("sbx_none").await, "-");
    }

    #[test]
    fn path_query_is_decoded_for_file_events() {
        let uri: Uri = "/x?path=%2FUsers%2Fme%2Fa+b.txt".parse().unwrap();
        assert_eq!(query_path(&uri), "/Users/me/a b.txt");
        assert_eq!(query_path(&"/x".parse::<Uri>().unwrap()), "");
    }

    #[tokio::test]
    async fn unknown_sandbox_is_404_not_a_panic() {
        let st = state();
        assert!(agent_conn(&st, "sbx_missing").await.is_err());
        assert!(st.list().await.is_empty());
        assert!(st.touch("sbx_missing", &Corr::default()).await.is_none());
    }

    /// The timer table of §3a, in one place. `s` is seconds as milliseconds.
    #[test]
    fn the_timers_do_what_the_contract_says() {
        let s = |n: i64| n * 1000;
        let d = |state, remote, idle, since, age, ttl, stop, arch, del, max| {
            due(0, state, remote, s(idle), s(since), s(age), ttl, stop, arch, del, max)
        };
        let ready = SandboxState::Ready;

        // Nothing set but the default idle TTL: destroy when idle past it.
        assert_eq!(d(ready, true, 10, 10, 10, 3600, None, None, None, None), None);
        assert_eq!(d(ready, true, 4000, 10, 10, 3600, None, None, None, None), Some((None, "idle_ttl")));

        // auto_stop owns idleness; the TTL then does not destroy.
        assert_eq!(d(ready, true, 60, 10, 10, 30, Some(30), None, None, None), Some((Some(Verb::Stop), "auto_stop")));
        assert_eq!(d(ready, true, 20, 10, 10, 30, Some(30), None, None, None), None, "not idle long enough for either");
        // v4: on every tier, not just remote — an idle native sandbox sleeps too.
        assert_eq!(d(ready, false, 60, 10, 10, 30, Some(30), None, None, None), Some((Some(Verb::Stop), "auto_stop")));
        // v4 defaults, as `create` resolves them: sleep at 30 min, and the TTL
        // never gets a look in while sleeping is on.
        let (stop_d, del_d) = (Some(1800u64), Some(86400u64));
        assert_eq!(
            d(ready, false, 1801, 10, 10, 3600, stop_d, None, del_d, None),
            Some((Some(Verb::Stop), "auto_stop"))
        );
        assert_eq!(
            d(ready, false, 5000, 10, 10, 3600, stop_d, None, del_d, None),
            Some((Some(Verb::Stop), "auto_stop")),
            "past the TTL as well: it still sleeps"
        );
        // `auto_stop_secs: 0` switches sleeping off and hands idleness back to the TTL.
        assert_eq!(d(ready, false, 4000, 10, 10, 3600, Some(0), None, del_d, None), Some((None, "idle_ttl")));
        assert_eq!(d(ready, false, 10, 10, 10, 3600, Some(0), None, del_d, None), None);

        // max_age wins from any state, however busy the sandbox is.
        assert_eq!(d(ready, true, 0, 0, 100, 3600, Some(9999), None, None, Some(60)), Some((None, "max_age")));
        assert_eq!(d(SandboxState::Stopped, true, 0, 0, 100, 0, None, None, None, Some(60)), Some((None, "max_age")));

        // Stopped: archive after auto_archive, delete after auto_delete, and
        // `auto_delete_secs: 0` means the moment it stops.
        let stopped = SandboxState::Stopped;
        assert_eq!(d(stopped, true, 0, 10, 10, 3600, None, Some(60), None, None), None);
        assert_eq!(
            d(stopped, true, 0, 90, 90, 3600, None, Some(60), None, None),
            Some((Some(Verb::Archive), "auto_archive"))
        );
        assert_eq!(d(stopped, false, 0, 90, 90, 3600, None, Some(60), None, None), None, "archiving stays remote-only");
        // A slept sandbox is destroyed a day later, not immediately.
        assert_eq!(d(stopped, false, 0, 3600, 3600, 3600, stop_d, None, del_d, None), None);
        assert_eq!(d(stopped, false, 0, 90_000, 90_000, 3600, stop_d, None, del_d, None), Some((None, "auto_delete")));
        // `max_age_secs: 0` is "no limit", not "destroy at once".
        assert_eq!(d(ready, false, 0, 0, 99_999, 0, Some(0), None, None, Some(0)), None);
        assert_eq!(d(stopped, true, 0, 0, 0, 3600, None, Some(60), Some(0), None), Some((None, "auto_delete")));
        assert_eq!(
            d(stopped, true, 0, 90, 90, 3600, None, Some(60), Some(30), None),
            Some((None, "auto_delete")),
            "delete beats archive when both are due"
        );
        // A stopped sandbox is never destroyed by the idle TTL: it is not idle, it is off.
        assert_eq!(d(stopped, true, 99999, 10, 10, 3600, None, None, None, None), None);

        // Archived: only auto_delete and max_age reach it.
        let arch = SandboxState::Archived;
        assert_eq!(d(arch, true, 0, 99999, 99999, 3600, None, Some(1), None, None), None);
        assert_eq!(d(arch, true, 0, 90, 90, 3600, None, None, Some(30), None), Some((None, "auto_delete")));
    }

    /// `/metrics` must render on a daemon that has done nothing at all, and is
    /// only open to a loopback peer (§3 v4).
    #[tokio::test]
    async fn metrics_render_on_an_idle_daemon_and_need_a_token_off_loopback() {
        use axum::extract::ConnectInfo;
        let st = state();
        let scrape = |ip: [u8; 4], token: Option<&str>| {
            let mut req = Request::new(axum::body::Body::empty());
            req.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((ip, 5000))));
            if let Some(t) = token {
                req.headers_mut().insert(axum::http::header::AUTHORIZATION, format!("Bearer {t}").parse().unwrap());
            }
            req
        };

        // The default config listens on loopback: open, whoever the peer is.
        let r = metrics(State(st.clone()), scrape([127, 0, 0, 1], None)).await;
        assert_eq!(r.status(), StatusCode::OK);

        let mut tunnelled = st.clone();
        tunnelled.cfg = Arc::new(Config { tunnel: true, ..(*st.cfg).clone() });
        for (token, want) in [(None, 401), (Some("wrong"), 401), (Some(st.cfg.token.as_str()), 200)] {
            let r = metrics(State(tunnelled.clone()), scrape([127, 0, 0, 1], token)).await;
            assert_eq!(r.status(), want, "{token:?} with the tunnel on");
        }

        // A worker bound to 0.0.0.0 wants the token even from a loopback peer: a
        // port forwarder in front rewrites the source address.
        let mut wide = (*st.cfg).clone();
        wide.listen = "0.0.0.0:7700".parse().unwrap();
        let mut worker = st.clone();
        worker.cfg = Arc::new(wide);
        let r = metrics(State(worker.clone()), scrape([127, 0, 0, 1], None)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "non-loopback listener requires the token");

        let tok = worker.cfg.token.clone();
        let r = metrics(State(worker), scrape([10, 0, 0, 9], Some(&tok))).await;
        assert_eq!(r.status(), StatusCode::OK);

        // And the v4 series are all on the page, per tier, for one live sandbox.
        live_for(&st, "sbx_m").await;
        let body = axum::body::to_bytes(metrics(State(st), scrape([127, 0, 0, 1], None)).await.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        for want in [
            "sbx_sandboxes{tier=\"native\",state=\"ready\"} 1",
            "sbx_sandbox_age_seconds_max{tier=\"native\"}",
            "sbx_sandbox_idle_seconds_max{tier=\"native\"}",
            "sbx_create_duration_ms_count",
            "sbx_pool_hit_total{hit=\"true\"}",
            "sbx_build_info{version=",
            "sbx_uptime_seconds",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
    }

    /// The long-running rule fires once per multiple of the threshold, on the
    /// same alert path as every other rule (§1.1).
    #[tokio::test]
    async fn long_running_alerts_once_per_multiple() {
        let mut st = state();
        let mut cfg = Config::resolve(FileConfig::default());
        cfg.long_running_secs = 60;
        st.cfg = Arc::new(cfg);
        let mut rx = st.bus.subscribe();

        let l = live_for(&st, "sbx_lr").await;
        let now = now_ms();
        long_running(&st, &l, now); // 0 s in: nothing
        assert!(rx.try_recv().is_err());

        long_running(&st, &l, now + 61_000);
        let e = rx.try_recv().expect("an alert at the first multiple");
        assert_eq!(e.r#type, EventType::SecurityAlert);
        assert_eq!(e.data["rule"], proto::rules::SANDBOX_LONG_RUNNING);
        assert_eq!(e.data["severity"], "medium");
        assert_eq!(e.data["threshold_secs"], 60);
        assert_eq!(e.data["tier"], "native");

        long_running(&st, &l, now + 90_000);
        assert!(rx.try_recv().is_err(), "still the first multiple");
        long_running(&st, &l, now + 121_000);
        assert!(rx.try_recv().is_ok(), "and again at the second");

        // A stopped sandbox is not running, so it cannot be long-running.
        l.set_state(SandboxState::Stopped);
        long_running(&st, &l, now + 999_000);
        assert!(rx.try_recv().is_err());
    }

    /// A `Live` with no backend behind it: enough for the reaper's arithmetic.
    async fn live_for(st: &AppState, id: &str) -> Arc<Live> {
        live_at(st, id, Connector::Tcp("127.0.0.1:1".parse().unwrap()), None, None, "").await
    }

    /// The same, pointed at a connector that answers, with or without the
    /// per-sandbox agent token.
    async fn live_at(
        st: &AppState,
        id: &str,
        conn: Connector,
        token: Option<&str>,
        peer_ip: Option<&str>,
        pi_session: &str,
    ) -> Arc<Live> {
        let l = Arc::new(Live {
            sb: Sandbox {
                id: id.into(),
                template: "base".into(),
                workspace_path: "/w".into(),
                connector: conn,
                agent_token: token.map(str::to_string),
                peer_ip: peer_ip.map(|p| p.parse().expect("peer ip")),
                created_at: now_rfc3339(),
                ready_at: None,
                boot_ms: 1,
            },
            pi_session: pi_session.to_string(),
            isolation: Isolation::Native,
            backend: st.pool.backend().clone(),
            last_activity: AtomicI64::new(now_ms()),
            in_flight: Default::default(),
            max_hold_secs: st.cfg.max_hold_secs,
            reaping: Default::default(),
            ttl_secs: 3600,
            name: id.into(),
            labels: Default::default(),
            created_ms: now_ms(),
            auto_stop_secs: Some(1800),
            auto_archive_secs: None,
            auto_delete_secs: Some(86400),
            max_age_secs: None,
            size: proto::sizes::DEFAULT.into(),
            limits: st.cfg.default_limits(),
            enforcement: "kernel".into(),
            usage: Default::default(),
            env: Default::default(),
            egress_allow: Vec::new(),
            trust: proto::Trust::Trusted,
            long_running_fired: Default::default(),
            events_gen: Default::default(),
            state: std::sync::Mutex::new((SandboxState::Ready, now_ms())),
            op: Mutex::new(()),
        });
        st.live.lock().await.insert(id.to_string(), l.clone());
        l
    }

    /// The guest's event stream ending is not the end of the sandbox's reporting:
    /// the loop redials, and stops once a newer generation owns the stream.
    #[tokio::test]
    async fn guest_events_redial_until_superseded() {
        use std::sync::atomic::AtomicUsize;
        // A guest that says one thing per connection and hangs up.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let n = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                n.fetch_add(1, Ordering::Relaxed);
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { continue };
                let ev = Event {
                    id: "01".into(),
                    ts: now_rfc3339(),
                    host_id: String::new(),
                    sandbox_id: String::new(),
                    pi_session: String::new(),
                    tool_call_id: String::new(),
                    r#type: EventType::SecurityAlert,
                    data: json!({"rule": "t"}),
                };
                let odd = Event { data: json!("not an object"), ..ev.clone() };
                let _ = ws.send(TgMsg::Text(serde_json::to_string(&odd).unwrap().into())).await;
                let _ = ws.send(TgMsg::Text(serde_json::to_string(&ev).unwrap().into())).await;
                let _ = ws.close(None).await;
            }
        });

        let st = state();
        let l = live_at(&st, "sbx_redial", Connector::Tcp(addr), None, None, "").await;
        let mut rx = st.bus.subscribe();
        let first = dial_guest_events("sbx_redial", &l.sb.connector, None).await;
        assert!(first.is_some());
        spawn_guest_events(st.clone(), l.clone(), first);

        // The first stream's event, then one more from the redial 1 s later.
        for _ in 0..2 {
            let e = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv()).await.expect("event").unwrap();
            assert_eq!(e.sandbox_id, "sbx_redial", "stamped with the sandbox, not the guest's guess");
            assert_eq!(e.data["rule"], "t", "an event without an object goes no further");
        }

        // A new generation retires the loop: it may finish the dial it is in the
        // middle of, but then the accept count stops growing.
        l.events_gen.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let seen = accepts.load(Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        assert_eq!(accepts.load(Ordering::Relaxed), seen, "no redial after the generation moved on");
    }

    /// A dial that lands after a newer loop took over is dropped, not pumped:
    /// otherwise a stop/start inside the 2 s dial delivers every event twice.
    #[tokio::test]
    async fn a_superseded_loops_late_dial_delivers_nothing() {
        use std::sync::atomic::AtomicUsize;
        // A guest that is slow to complete the handshake, then speaks.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let n = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                n.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { continue };
                let ev = Event {
                    id: "01".into(),
                    ts: now_rfc3339(),
                    host_id: String::new(),
                    sandbox_id: String::new(),
                    pi_session: String::new(),
                    tool_call_id: String::new(),
                    r#type: EventType::SecurityAlert,
                    data: json!({"rule": "t"}),
                };
                let _ = ws.send(TgMsg::Text(serde_json::to_string(&ev).unwrap().into())).await;
                let _ = ws.close(None).await;
            }
        });

        let st = state();
        let l = live_at(&st, "sbx_late", Connector::Tcp(addr), None, None, "").await;
        let mut rx = st.bus.subscribe();
        spawn_guest_events(st.clone(), l.clone(), None);
        // The loop's 1 s sleep ends and its dial starts; supersede it mid-dial.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(accepts.load(Ordering::Relaxed), 1, "the old loop is mid-dial");
        l.events_gen.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(2000)).await;
        assert!(rx.try_recv().is_err(), "the stale stream was dropped, not pumped");
    }

    /// A pause does not end the loop: it neither dials nor exits while the
    /// sandbox is frozen, and redials once it runs again (a resume spawns no
    /// loop of its own).
    #[tokio::test]
    async fn guest_events_wait_out_a_pause() {
        use std::sync::atomic::AtomicUsize;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let n = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                n.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    let _ = ws.close(None).await;
                }
            }
        });

        let st = state();
        let l = live_at(&st, "sbx_pause", Connector::Tcp(addr), None, None, "").await;
        l.set_state(SandboxState::Paused);
        // The first stream ended while paused: nothing to read, loop in its sleep.
        spawn_guest_events(st.clone(), l.clone(), None);
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        assert_eq!(accepts.load(Ordering::Relaxed), 0, "no dial while paused");

        l.set_state(SandboxState::Ready);
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(accepts.load(Ordering::Relaxed) >= 1, "the loop survived the pause and redialed");
    }

    /// N3: `egress.*` arrives from the proxy with a peer address and nothing
    /// else. It must leave with the sandbox *and* the session that owns it (§1).
    #[tokio::test]
    async fn an_egress_event_is_attributed_to_the_peer_s_session() {
        let st = state();
        live_at(&st, "sbx_eg", Connector::Tcp("127.0.0.1:1".parse().unwrap()), None, Some("172.16.11.2"), "e2e-alerts")
            .await;
        let mut rx = st.bus.subscribe();
        let ev = |peer: &str| Event {
            id: "01".into(),
            ts: now_rfc3339(),
            host_id: "h".into(),
            sandbox_id: String::new(),
            pi_session: String::new(),
            tool_call_id: String::new(),
            r#type: EventType::EgressDeny,
            data: json!({"host": "example.org", "port": 443, "peer": peer}),
        };
        let auth = Auth { admin: true, sandbox: None };
        internal_events(State(st.clone()), auth, Json(vec![ev("172.16.11.2"), ev("172.16.11.9")])).await;

        let known = rx.try_recv().expect("the known peer");
        assert_eq!(known.sandbox_id, "sbx_eg");
        assert_eq!(known.pi_session, "e2e-alerts");
        let unknown = rx.try_recv().expect("an unknown peer still reaches the bus");
        assert_eq!(unknown.sandbox_id, "");
        assert_eq!(unknown.pi_session, "");
    }

    /// A new address at each start must move egress attribution and release the old address.
    #[tokio::test]
    async fn egress_follows_a_sandbox_whose_address_changed_across_stop_and_start() {
        // The fake guest answers 200 to every request, also to CONNECT.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = l.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok(n @ 1..) = s.read(&mut buf).await {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                        if !buf[..n].starts_with(b"CONNECT") {
                            return;
                        }
                    }
                });
            }
        });
        for relay in [None, Some(guest)] {
            let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let n = starts.clone();
            let (sock, _) = crate::backend::podman::tests::fake_engine(true, move |m, p| {
                if m == "POST" && p.ends_with("/start") {
                    n.fetch_add(1, Ordering::SeqCst);
                }
                let ip = format!("10.89.0.{}", 1 + n.load(Ordering::SeqCst));
                let inspect = json!({"NetworkSettings": {
                    "Networks": {"sbx-internal": {"IPAddress": ip}},
                    "Ports": {"7777/tcp": [{"HostPort": guest.port().to_string()}]}}});
                (200, inspect.to_string())
            })
            .await;
            let backend = Arc::new(crate::backend::podman::tests::podman_at(sock, relay));
            let st = state_with("api-moved", Caps { vm: true, ..Default::default() }, backend.clone());
            let spec = Spec {
                id: "sbx_mv".into(),
                template: "base".into(),
                workspace_path: "/home/agent".into(),
                egress_allow: Vec::new(),
                image: String::new(),
                snapshot: None,
                env: Default::default(),
                pi_session: String::new(),
                limits: st.cfg.default_limits(),
                trust: Default::default(),
            };
            let sb = backend.create(spec).await.unwrap();
            let first = sb.peer_ip.map(|ip| ip.to_string());
            assert_eq!(first.as_deref(), Some("10.89.0.2"));
            let l = live_at(&st, "sbx_mv", sb.connector, None, first.as_deref(), "sess").await;
            transition(&st, &l, Verb::Stop, "api").await.unwrap();
            transition(&st, &l, Verb::Start, "api").await.unwrap();

            let look = st.peer_lookup();
            assert!(look("10.89.0.3".parse().unwrap()).await.unwrap().is_some(), "relay={relay:?}: its new address");
            assert!(look("10.89.0.2".parse().unwrap()).await.unwrap().is_none(), "relay={relay:?}: no longer its own");
            let mut rx = st.bus.subscribe();
            let ev = new_event("h", "", &Corr::default(), EventType::EgressDeny, json!({"peer": "10.89.0.3"}));
            internal_events(State(st.clone()), Auth { admin: true, sandbox: None }, Json(vec![ev])).await;
            let got = rx.recv().await.unwrap();
            assert_eq!((got.sandbox_id.as_str(), got.pi_session.as_str()), ("sbx_mv", "sess"), "relay={relay:?}");
            let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        }
    }

    struct Shape {
        name: &'static str,
        guest: std::net::SocketAddr,
        stops: bool,
        mounts: bool,
    }
    impl crate::backend::Backend for Shape {
        fn name(&self) -> &'static str {
            self.name
        }
        fn pool_by_workspace(&self) -> bool {
            self.mounts
        }
        fn supports_lifecycle(&self, _v: Verb) -> bool {
            self.stops
        }
        fn create(&self, s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
            Box::pin(async move {
                Ok(Sandbox {
                    id: s.id,
                    template: s.template,
                    workspace_path: s.workspace_path,
                    connector: Connector::Tcp(self.guest),
                    agent_token: None,
                    peer_ip: None,
                    created_at: now_rfc3339(),
                    ready_at: None,
                    boot_ms: 0,
                })
            })
        }
        fn destroy(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn alive(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, bool> {
            Box::pin(async { false })
        }
    }

    #[tokio::test]
    async fn a_create_reports_its_workspace_mode_and_only_a_stoppable_sandbox_auto_stops() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, Router::new().fallback(|| async { "ok" })).await.unwrap() });
        for (name, stops, mounts, mode, auto_stop) in
            [("podman", true, true, "mount", 60), ("kubernetes", false, false, "upload", 0)]
        {
            let tag = format!("api-shape-{name}");
            let backend = Arc::new(Shape { name, guest, stops, mounts });
            let st = state_with(&tag, Caps { vm: true, ..Default::default() }, backend);
            let body = json!({"template": "base", "auto_stop_secs": 60, "host_id": "ignored"}).to_string();
            let r = create_inner(st.clone(), HeaderMap::new(), body.into()).await;
            assert_eq!(r.status(), StatusCode::CREATED);
            let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
            let r: CreateSandboxResp = serde_json::from_slice(&bytes).unwrap();
            assert_eq!((r.workspace_mode.as_str(), r.backend.as_str()), (mode, name));
            let info = r.info.unwrap();
            assert_eq!(info.auto_stop_secs, Some(auto_stop), "{name}");

            let idle =
                |ms| due(0, SandboxState::Ready, false, ms, ms, ms, 3600, info.auto_stop_secs, None, Some(86400), None);
            let want = if stops { Some((Some(Verb::Stop), "auto_stop")) } else { None };
            assert_eq!(idle(61_000), want, "{name}");
            if !stops {
                assert_eq!(idle(3_601_000), Some((None, "idle_ttl")));
            }
            let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        }
    }

    fn admin() -> Auth {
        Auth { admin: true, sandbox: None }
    }

    async fn reply(r: Response) -> (StatusCode, String) {
        let (code, body) = (r.status(), axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap());
        (code, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn eventually<F: std::future::Future<Output = bool>>(what: &str, mut is: impl FnMut() -> F) {
        let until = async {
            while !is().await {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), until).await.expect(what);
    }

    async fn post_template(st: &AppState, body: serde_json::Value) -> (StatusCode, String) {
        reply(create_snapshot(State(st.clone()), admin(), body.to_string().into()).await).await
    }

    async fn built(st: &AppState, name: &str) -> proto::SnapshotInfo {
        eventually(name, || async {
            st.snapshots.get(name).await.is_none_or(|i| i.state != proto::SnapshotState::Building)
        })
        .await;
        st.snapshots.get(name).await.expect(name)
    }

    fn on_cluster(tag: &str, k: crate::backend::kubernetes::Kubernetes) -> AppState {
        let st = state_with(tag, Caps { vm: true, ..Default::default() }, Arc::new(k));
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        std::fs::create_dir_all(st.snapshots.dir_of("")).unwrap();
        st
    }

    fn images(pod: &serde_json::Value) -> (String, String) {
        let of = |k: &str| pod["spec"][k][0]["image"].as_str().unwrap().to_string();
        (of("containers"), of("initContainers"))
    }

    #[tokio::test]
    async fn kubernetes_refuses_what_it_does_not_have() {
        use crate::backend::kubernetes::tests as fake;
        let (k, api) = fake::fake_cluster(|_, _| fake::running()).await;
        let st = on_cluster("api-k8s-refuse", k);
        for (source, want) in [
            (json!({"sandbox_id": "sbx_any"}), vec!["running sandbox", "an image or a Dockerfile"]),
            (json!({"dockerfile": "FROM a:1"}), vec!["SBX_K8S_BUILD_NAMESPACE and SBX_K8S_BUILD_REGISTRY"]),
        ] {
            let (code, msg) = post_template(&st, json!({"name": "t1", "source": source})).await;
            assert_eq!(code, StatusCode::CONFLICT, "{msg}");
            assert!(msg.starts_with("{\"error\":") && want.iter().all(|w| msg.contains(w)), "{msg}");
        }
        assert!(st.snapshots.get("t1").await.is_none(), "and claims no name");
        assert!(api.lock().unwrap().pods.is_empty());

        let (bare, _) = fake::fake_cluster_with(|_, _| fake::running(), |_| {}, 200).await;
        let bare = on_cluster("api-k8s-bare", bare);
        live_for(&bare, "sbx_b").await;
        for verb in [Verb::Stop, Verb::Start] {
            let (code, msg) = reply(lifecycle(bare.clone(), admin(), "sbx_b".into(), verb).await).await;
            let want = format!("{} needs a storage class on this cluster: set SBX_K8S_STORAGE_CLASS", verb.as_str());
            assert!(code == StatusCode::CONFLICT && msg.contains(&want), "{msg}");
        }
        let _ = std::fs::remove_dir_all(&bare.cfg.state_dir);

        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        for verb in [Verb::Pause, Verb::Resume, Verb::Archive] {
            let got = reply(lifecycle(st.clone(), admin(), id.clone(), verb).await).await;
            let want = format!(r#"{{"error":"{} needs the remote tier"}}"#, verb.as_str());
            assert_eq!(got, (StatusCode::CONFLICT, want));
        }
        assert!(destroy_inner(&st, &id, "requested").await);
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn an_image_template_on_kubernetes_is_proved_by_a_pod_and_then_used_by_every_sandbox() {
        use crate::backend::kubernetes::{pod_name, tests as fake};
        let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = ran.clone();
        let status = move |pod: &serde_json::Value, _| {
            log.lock().unwrap().push(images(pod).0);
            fake::running()
        };
        let (k, api) = fake::fake_cluster(status).await;
        let st = on_cluster("api-k8s-image", k);
        let image = "node:22-bookworm";
        let (code, row) = post_template(&st, json!({"name": "node22", "warm": 1, "source": {"image": image}})).await;
        assert_eq!(code, StatusCode::ACCEPTED);
        assert!(row.contains(r#""state":"building""#), "{row}");
        let row = built(&st, "node22").await;
        assert_eq!((row.state, row.error, row.memory_snapshot), (proto::SnapshotState::Active, None, false));
        assert_eq!(row.security.unwrap().grade, "A", "scanned before it is active");
        assert_eq!(ran.lock().unwrap()[0], image, "in a pod of its own image");
        assert!(api.lock().unwrap().jobs.is_empty());

        let warm = |n: u32| {
            let st = st.clone();
            async move { eventually("warm pods", || async { st.pool.warm_ready("node22").await == n }).await }
        };
        warm(1).await;
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "node22"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        warm(1).await;
        let both = (image.to_string(), "reg/base:1".to_string());
        {
            let a = api.lock().unwrap();
            assert_eq!(a.pods.len(), 2, "the scan pod is gone");
            assert!(a.pods.values().all(|(p, _)| images(p) == both));
            assert!(a.claims[&pod_name(&id)]["metadata"]["annotations"].to_string().contains(image));
        }
        for verb in [Verb::Stop, Verb::Start] {
            assert!(lifecycle(st.clone(), admin(), id.clone(), verb).await.status().is_success());
        }
        assert_eq!(images(&api.lock().unwrap().pods[&pod_name(&id)].0), both, "the same image after a stop");

        let scans = ran.lock().unwrap().len();
        let r = scan_snapshot(State(st.clone()), admin(), Path("node22".into())).await;
        assert_eq!(r.status(), StatusCode::ACCEPTED);
        eventually("a second scan", || async { ran.lock().unwrap().len() > scans }).await;

        let put = |n: u32| {
            let body = json!({"warm": n}).to_string().into();
            update_snapshot(State(st.clone()), admin(), Path("node22".into()), body)
        };
        assert_eq!(put(2).await.status(), StatusCode::OK);
        warm(2).await;

        let delete = || delete_snapshot(State(st.clone()), admin(), Path("node22".into()));
        let (code, msg) = reply(delete().await).await;
        assert!(code == StatusCode::CONFLICT && msg.contains(&id), "{msg}");
        assert!(destroy_inner(&st, &id, "requested").await);
        assert_eq!(delete().await.status(), StatusCode::NO_CONTENT);
        eventually("no pod left", || async { api.lock().unwrap().pods.is_empty() }).await;
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_template_on_kubernetes_runs_by_the_digest_that_was_scanned() {
        use crate::backend::kubernetes::{pod_name, tests as fake};
        let digest = format!("sha256:{}", "ab".repeat(32));
        let moved = format!("sha256:{}", "cd".repeat(32));
        let now = Arc::new(std::sync::Mutex::new(digest.clone()));
        let on_node = now.clone();
        let status = move |pod: &serde_json::Value, _| {
            let image = images(pod).0;
            let d = image.split_once('@').map_or_else(|| on_node.lock().unwrap().clone(), |(_, d)| d.to_string());
            let mut s = fake::running();
            s["containerStatuses"] = json!([{"imageID": format!("docker-pullable://node@{d}")}]);
            s
        };
        let (k, api) = fake::fake_cluster(status).await;
        let st = on_cluster("api-k8s-digest", k);
        post_template(&st, json!({"name": "node22", "source": {"image": "node:22"}})).await;
        let want = format!("node@{digest}");
        let row = built(&st, "node22").await;
        assert_eq!((row.error, row.security.unwrap().image_digest), (None, want.clone()));

        *now.lock().unwrap() = moved;
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "node22"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        assert_eq!(images(&api.lock().unwrap().pods[&pod_name(&id)].0).0, want);
        // All fake pods have one address, so a pool refill can take it from the scan.
        let mut scanned = crate::scan::run(&st, "node22").await;
        for _ in 0..3 {
            if scanned.is_ok() {
                break;
            }
            scanned = crate::scan::run(&st, "node22").await;
        }
        assert_eq!(scanned.unwrap().image_digest, want, "a later scan stays on it");
        assert!(destroy_inner(&st, &id, "requested").await);
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn an_image_that_cannot_be_a_template_on_kubernetes_says_why() {
        use crate::backend::kubernetes::tests as fake;
        let pull = json!({"phase": "Pending", "containerStatuses": [{"name": "sandbox", "image": "no/such:1",
                          "state": {"waiting": {"reason": "ErrImagePull", "message": "not found"}}}]});
        for (tag, status, exec, want) in [
            ("pull", pull, 200, "cannot pull image no/such:1: ErrImagePull: not found"),
            ("bash", fake::running(), 400, "No such file or directory (os error 2)); it needs /bin/bash"),
            ("volume", fake::running(), 299, "adds a writable volume at /data"),
        ] {
            let (k, api) = fake::fake_cluster_with(move |_, _| status.clone(), |_| {}, exec).await;
            let st = on_cluster(&format!("api-k8s-bad-{tag}"), k);
            post_template(&st, json!({"name": "bad", "source": {"image": "no/such:1"}})).await;
            let row = built(&st, "bad").await;
            assert_eq!(row.state, proto::SnapshotState::Error);
            assert!(row.error.as_deref().unwrap().contains(want), "{:?}", row.error);
            let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "bad"}).to_string().into()).await;
            assert_eq!(r.status(), StatusCode::CONFLICT);
            assert!(api.lock().unwrap().pods.is_empty(), "{tag}: its pod is removed");
            let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        }
    }

    #[tokio::test]
    async fn a_dockerfile_template_on_kubernetes_is_built_by_a_job_and_pulled_by_its_tag() {
        use crate::backend::kubernetes::tests as fake;
        let settings = |k: &mut crate::config::K8s| {
            (k.build_namespace, k.build_registry) = ("bld".into(), "reg.build:5000/t".into());
            k.build_registry_pull = "localhost:30500/t".into();
        };
        let (k, api) = fake::fake_cluster_with(|_, _| fake::running(), settings, 200).await;
        let st = on_cluster("api-k8s-dockerfile", k);
        let ended =
            |kind: &str| json!({"conditions": [{"type": kind, "status": "True", "reason": "BackoffLimitExceeded"}]});
        let post = |name: &str, dockerfile: &str| {
            let (st, body) = (st.clone(), json!({"name": name, "source": {"dockerfile": dockerfile}}));
            async move { assert_eq!(post_template(&st, body).await.0, StatusCode::ACCEPTED) }
        };

        api.lock().unwrap().job_status = ended("Complete");
        post("good", "FROM a:1").await;
        assert_eq!(built(&st, "good").await.state, proto::SnapshotState::Active);
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "good"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        {
            let a = api.lock().unwrap();
            assert!(a.jobs.is_empty(), "the Job is removed");
            let job = &a.posted_jobs[0];
            let tag = job["metadata"]["name"].as_str().unwrap().strip_prefix("qafas-build-").unwrap();
            let args = job["spec"]["template"]["spec"]["containers"][0]["args"].to_string();
            assert!(args.contains(&format!("name=reg.build:5000/t/good:{tag},push=true")), "{args}");
            let pod = &a.pods[&crate::backend::kubernetes::pod_name(&id)].0;
            assert_eq!(images(pod), (format!("localhost:30500/t/good:{tag}"), "reg/base:1".into()));
        }

        {
            let mut a = api.lock().unwrap();
            a.job_status = ended("Failed");
            a.build_pod = Some(json!({"metadata": {"name": "build-1"}, "status": {"phase": "Failed",
                "containerStatuses": [{"name": "buildkit", "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]}}));
            a.build_log = "#1 start\n\nerror: failed to solve: a:2: not found\n".into();
        }
        post("broken", "FROM a:2").await;
        let row = built(&st, "broken").await;
        assert_eq!(row.state, proto::SnapshotState::Error);
        let why = "the image build failed: buildkit exited 1 Error\n#1 start\nerror: failed to solve: a:2: not found";
        assert_eq!(row.error.as_deref(), Some(why));
        assert!(api.lock().unwrap().jobs.is_empty());

        api.lock().unwrap().job_status = json!({"active": 1});
        api.lock().unwrap().build_pod = Some(json!({"metadata": {"name": "build-1"}, "status": fake::running()}));
        post("gone", "FROM a:3").await;
        eventually("a Job", || async { api.lock().unwrap().jobs.len() == 1 }).await;
        let r = delete_snapshot(State(st.clone()), admin(), Path("gone".into())).await;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        post_template(&st, json!({"name": "gone", "source": {"image": "b:1"}})).await;
        assert_eq!(built(&st, "gone").await.state, proto::SnapshotState::Active);
        eventually("a cancelled Job", || async { api.lock().unwrap().jobs.is_empty() }).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let row = st.snapshots.get("gone").await.unwrap();
        assert_eq!((row.state, row.source.image.as_deref()), (proto::SnapshotState::Active, Some("b:1")));
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn an_evacuated_host_has_no_sandbox_and_fills_its_pool_again_when_taken_back() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, Router::new().fallback(|| async { "ok" })).await.unwrap() });
        let backend = Arc::new(Shape { name: "kubernetes", guest, stops: false, mounts: false });
        let mut st = state_with("api-evacuate", Caps { vm: true, ..Default::default() }, backend.clone());
        let policy = crate::pool::Policy { base: 2, recent_secs: 0, recent_max: 0 };
        st.pool = crate::pool::Pool::new(backend, policy, st.bus.clone(), "h".into(), st.cfg.default_limits());
        let warm = |n: u32| {
            let st = st.clone();
            async move {
                let until = async {
                    while st.pool.warm_ready("base").await != n {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(std::time::Duration::from_secs(5), until).await.expect("pool size");
            }
        };
        st.pool.spawn_refill("base".into(), String::new(), String::new(), None);
        warm(2).await;
        live_for(&st, "sbx_e1").await;
        live_for(&st, "sbx_e2").await.set_state(SandboxState::Stopped);

        evacuate(&st).await;
        assert!(st.live.lock().await.is_empty(), "stopped ones too");
        assert_eq!(st.pool.warm_ready("base").await, 0);
        st.pool.reconcile().await;
        assert_eq!(st.pool.warm_ready("base").await, 0, "and it stays empty");
        st.pool.pause(false).await;
        warm(2).await;
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_guest_event_over_the_cap_is_dropped_but_its_alert_is_not() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(l.accept().await.unwrap().0).await.unwrap();
            let ev = |ty, data| new_event("", "", &Corr::default(), ty, data);
            let pad = "x".repeat(MAX_GUEST_EVENT);
            for e in [
                ev(EventType::ProcessStart, json!({"argv": [pad]})),
                ev(
                    EventType::SecurityAlert,
                    json!({"rule": "t", "severity": "high", "msg": pad, "evidence": {"cmd": pad}}),
                ),
                ev(EventType::ProcessStart, json!({"argv": ["ls"]})),
            ] {
                ws.send(TgMsg::Text(serde_json::to_string(&e).unwrap().into())).await.unwrap();
            }
            std::future::pending::<()>().await;
        });
        let st = state();
        let live = live_at(&st, "sbx_big", Connector::Tcp(addr), None, None, "").await;
        let mut rx = st.bus.subscribe();
        let first = dial_guest_events("sbx_big", &live.sb.connector, None).await;
        spawn_guest_events(st.clone(), live, first);
        let mut next =
            async || tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        let alert = next().await;
        assert_eq!(
            (alert.r#type, &alert.data["rule"], &alert.data["severity"]),
            (EventType::SecurityAlert, &json!("t"), &json!("high"))
        );
        assert!(alert.data.to_string().len() < 1024 && alert.sandbox_id == "sbx_big");
        assert_eq!(next().await.data["argv"][0], "ls");
        assert!(st.metrics.render(&Gauges::default()).contains("sbx_guest_events_oversized_total 2\n"));
    }

    #[tokio::test]
    async fn a_client_event_must_carry_an_object() {
        let st = state();
        let mut rx = st.bus.subscribe();
        let post = |body: &'static str| {
            let auth = Auth { admin: false, sandbox: Some("sbx_a".into()) };
            client_event(State(st.clone()), auth, Path("sbx_a".into()), HeaderMap::new(), body.into())
        };
        for data in [r#""x""#, "1", "[]", "null", "true"] {
            let body: &'static str = format!(r#"{{"type":"browser.navigate","data":{data}}}"#).leak();
            assert_eq!(post(body).await.status(), StatusCode::BAD_REQUEST, "{data}");
        }
        assert!(rx.try_recv().is_err(), "none reached the bus");
        assert_eq!(post(r#"{"type":"browser.navigate","data":{}}"#).await.status(), StatusCode::NO_CONTENT);
        assert_eq!(rx.try_recv().unwrap().sandbox_id, "sbx_a");
    }

    #[tokio::test]
    async fn one_sandboxs_event_stream_never_carries_another() {
        let st = state();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("ws://{}", l.local_addr().unwrap());
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let scoped = hmac_token::mint(&st.cfg.token, "sbx_a", (now_ms() / 1000) as u64 + 60);

        for token in [&scoped, &st.cfg.token] {
            let url = format!("{base}/sandboxes/sbx_a/events/ws?token={token}");
            let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            for id in ["sbx_b", "", "sbx_a"] {
                st.emit(id, &Corr::default(), EventType::Error, json!({"msg": id}));
            }
            let first = ws.next().await.unwrap().unwrap();
            let ev: Event = serde_json::from_str(first.to_text().unwrap()).unwrap();
            assert_eq!(ev.sandbox_id, "sbx_a", "B's event and the host's own were sent first, and are not here");
        }

        for (url, code) in [
            (format!("{base}/sandboxes/sbx_b/events/ws?token={scoped}"), 403),
            (format!("{base}/sandboxes/sbx_a/events/ws"), 401),
        ] {
            match tokio_tungstenite::connect_async(url.as_str()).await.unwrap_err() {
                tokio_tungstenite::tungstenite::Error::Http(r) => assert_eq!(r.status().as_u16(), code, "{url}"),
                e => panic!("{url}: {e}"),
            }
        }
    }

    /// Hard rule: every event carries `tool_call_id`. The proxy sees a
    /// connection, not a request, so `egress.*` gets the tool call that was
    /// current at the sandbox when the connection opened — and a request without
    /// one leaves it be. The interleaving is the one seen on the Mac vm tier:
    /// A's tunnel closes, B starts, and only then does A's `egress.allow` arrive.
    #[tokio::test]
    async fn egress_events_carry_the_tool_call_current_when_they_opened() {
        let st = state();
        let dead = || Connector::Tcp("127.0.0.1:1".parse().unwrap());
        live_at(&st, "sbx_tc", dead(), None, Some("172.16.12.2"), "sess").await;
        live_at(&st, "sbx_tc_idle", dead(), None, Some("172.16.12.6"), "sess").await;
        let forward = |tool_call: &str| {
            let mut req = Request::new(axum::body::Body::empty());
            *req.uri_mut() = "/sandboxes/sbx_tc/agent/fs/list?path=/w".parse().unwrap();
            req.headers_mut().insert(proto::HDR_PI_SESSION, "sess".parse().unwrap());
            if !tool_call.is_empty() {
                req.headers_mut().insert(proto::HDR_TOOL_CALL_ID, tool_call.parse().unwrap());
            }
            agent_http(
                State(st.clone()),
                Auth { admin: true, sandbox: None },
                Path(("sbx_tc".into(), "fs/list".into())),
                req,
            )
        };
        // The guest is a dead port: the forward fails, but it was a forward.
        assert_eq!(forward("tc-1").await.status(), StatusCode::BAD_GATEWAY);
        let after_a = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(forward("tc-2").await.status(), StatusCode::BAD_GATEWAY);
        forward("").await;
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        // A's tunnel opened 20 ms into A, before B: that is all the allow says.
        let a_tunnel = after_a.elapsed().as_millis() as u64 - 20;

        let mut rx = st.bus.subscribe();
        let ev = |ty, peer: &str, duration_ms: Option<u64>| {
            let mut data = json!({"host": "example.org", "port": 443, "peer": peer});
            if let Some(ms) = duration_ms {
                data["duration_ms"] = json!(ms);
            }
            Event {
                id: "01".into(),
                ts: now_rfc3339(),
                host_id: "h".into(),
                sandbox_id: String::new(),
                pi_session: String::new(),
                tool_call_id: String::new(),
                r#type: ty,
                data,
            }
        };
        let evs = vec![
            ev(EventType::EgressAllow, "172.16.12.2", Some(a_tunnel)),
            ev(EventType::EgressAllow, "172.16.12.2", Some(0)),
            ev(EventType::EgressDeny, "172.16.12.2", None),
            ev(EventType::EgressDeny, "172.16.12.6", None),
        ];
        internal_events(State(st.clone()), Auth { admin: true, sandbox: None }, Json(evs)).await;
        let mut got = Vec::new();
        for _ in 0..3 {
            let e = rx.try_recv().expect("an egress event");
            assert_eq!((e.sandbox_id.as_str(), e.pi_session.as_str()), ("sbx_tc", "sess"));
            got.push(e.tool_call_id);
        }
        assert_eq!(got[0], "tc-1", "A's tunnel is A's, though it arrived during B");
        assert_eq!(got[1..], ["tc-2", "tc-2"], "the newest call, kept across a request without one");
        let idle = rx.try_recv().expect("the neighbour's");
        assert_eq!((idle.sandbox_id.as_str(), idle.tool_call_id.as_str()), ("sbx_tc_idle", ""), "nothing ran there");
    }

    /// The call table is as big as the live table: every way a sandbox leaves
    /// (`DELETE`, the reaper's timers and its death check, which all end in
    /// `destroy_inner`, and shutdown) takes its row with it.
    #[tokio::test]
    async fn every_destroy_path_forgets_the_sandboxs_tool_call() {
        struct Dead;
        impl crate::backend::Backend for Dead {
            fn name(&self) -> &'static str {
                "null"
            }
            fn create(&self, _s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
                Box::pin(async { anyhow::bail!("no") })
            }
            fn destroy(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn alive(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, bool> {
                Box::pin(async { false })
            }
            fn death(&self, s: &Sandbox) -> Option<String> {
                (s.id == "sbx_fc_died").then(|| "OOMKilled".to_string())
            }
        }
        let st = state_with("api-calls", Caps::default(), Arc::new(Dead));
        let ids = ["sbx_fc_del", "sbx_fc_died", "sbx_fc_timer", "sbx_fc_down"];
        let mut lives = Vec::new();
        for id in ids {
            lives.push(live_for(&st, id).await);
            crate::events::note_call(id, &Corr { pi_session: String::new(), tool_call_id: format!("tc-{id}") });
            assert_eq!(crate::events::egress_call(id, &json!({})), format!("tc-{id}"));
        }
        assert_eq!(
            destroy(State(st.clone()), Auth { admin: true, sandbox: None }, Path(ids[0].into())).await.status(),
            204
        );
        let gone = live_for(&st, "sbx_fc_gone").await;
        let mut rx = st.bus.subscribe();
        assert!(died(&st, &lives[1]).await, "the death check destroys it");
        assert!(died(&st, &gone).await);
        let mut why = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if e.r#type == EventType::SandboxDestroyed {
                why.push(e.data);
            }
        }
        assert_eq!(why, [json!({"reason": "died", "detail": "OOMKilled"}), json!({"reason": "died"})]);
        assert!(destroy_inner(&st, ids[2], "auto_delete").await);
        shutdown(&st).await;
        for id in ids {
            assert_eq!(crate::events::egress_call(id, &json!({})), "", "{id} left its tool call behind");
        }
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// E1: the shared proxies learn a sandbox's own names from the live table —
    /// in process on the remote tier, over `/internal/egress/peer` from the
    /// proxy container — and only for a running sandbox, only with the admin
    /// token. A re-adopted record keeps them.
    #[tokio::test]
    async fn the_shared_proxies_learn_a_sandboxs_names_from_the_daemon() {
        let st = state_with("api-peer", Caps::default(), Arc::new(Parkable));
        let base = live_for(&st, "sbx_pa").await;
        let rec = crate::livetable::LiveRecord {
            egress_allow: vec!["only-a.example".into()],
            trust: proto::Trust::Untrusted,
            peer_ip: "10.89.0.2".parse().ok(),
            ..crate::livetable::LiveRecord::from(&*base)
        };
        assert!(st.adopt(&rec, st.pool.backend().clone()).await);
        let again = crate::livetable::LiveRecord::from(&*st.live_get("sbx_pa").await.unwrap());
        assert_eq!((&again.egress_allow, again.trust), (&rec.egress_allow, rec.trust), "the next write keeps them");
        live_at(&st, "sbx_pb", Connector::Tcp("127.0.0.1:1".parse().unwrap()), None, Some("10.89.0.3"), "").await;
        let want = |allow: &[&str], trust| {
            Ok(Some(crate::proxy::PeerInfo { egress_allow: allow.iter().map(|s| s.to_string()).collect(), trust }))
        };
        let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };

        let direct = st.peer_lookup();
        assert_eq!(direct(ip("10.89.0.2")).await, want(&["only-a.example"], proto::Trust::Untrusted));
        assert_eq!(direct(ip("10.89.0.3")).await, want(&[], proto::Trust::Trusted));
        assert_eq!(direct(ip("10.89.0.9")).await, Ok(None));

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink = format!("http://{}/internal/events", l.local_addr().unwrap());
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let http = |tok: &str| crate::proxy::http_peer(&sink, crate::events::http_client(), tok.into()).unwrap();
        let admin = http(&st.cfg.token);
        assert_eq!(admin(ip("10.89.0.2")).await, want(&["only-a.example"], proto::Trust::Untrusted));
        assert_eq!(admin(ip("10.89.0.9")).await, Ok(None), "an address nobody has");
        // A refusal is a lookup that failed, not an address nobody has (D34).
        let scoped = hmac_token::mint(&st.cfg.token, "sbx_pa", (now_ms() / 1000) as u64 + 60);
        let refused = http(&scoped)(ip("10.89.0.2")).await;
        assert!(refused.as_ref().is_err_and(|e| e.contains("403")), "a sandbox's own token cannot ask: {refused:?}");
        assert!(http("nope")(ip("10.89.0.2")).await.is_err());

        // A stopped container's address may already be someone else's.
        st.live_get("sbx_pa").await.unwrap().set_state(SandboxState::Stopped);
        assert_eq!(admin(ip("10.89.0.2")).await, Ok(None));
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// v4d: the flag that resurrects a sandbox is never inferred from one.
    #[tokio::test]
    async fn the_park_flag_is_never_derived_from_a_live() {
        let st = state();
        let l = live_for(&st, "sbx_flag").await;
        assert!(!crate::livetable::LiveRecord::from(&*l).resume_on_start);
    }

    /// v4d: SIGTERM stops a running microVM into its snapshot and says so in the
    /// record, instead of destroying it. An ephemeral sandbox
    /// (`auto_delete_secs: 0`) exists only while it runs, so it still goes.
    #[tokio::test]
    async fn shutdown_parks_a_running_sandbox_its_backend_can_take_back() {
        let st = state_with("api-park", Caps::default(), Arc::new(Parkable));
        let _ = std::fs::remove_dir_all(crate::livetable::dir(&st.cfg));
        let keep = live_for(&st, "sbx_park").await;
        st.persist(&keep).unwrap();
        // Same sandbox, made ephemeral: `adopt` is the one way to build a `Live`
        // with different timers without another constructor.
        let eph = live_for(&st, "sbx_eph").await;
        let rec =
            crate::livetable::LiveRecord { auto_delete_secs: Some(0), ..crate::livetable::LiveRecord::from(&*eph) };
        assert!(st.adopt(&rec, st.pool.backend().clone()).await);
        st.persist(&st.live_get("sbx_eph").await.expect("live")).unwrap();

        shutdown(&st).await;

        let table: HashMap<String, crate::livetable::LiveRecord> =
            crate::livetable::load_all(&st.cfg).records.into_iter().map(|r| (r.id.clone(), r)).collect();
        let parked = table.get("sbx_park").expect("the running sandbox is parked, not destroyed");
        assert_eq!(parked.state, SandboxState::Stopped);
        assert!(parked.resume_on_start, "and the next start restores it");
        assert_eq!(keep.state(), SandboxState::Stopped);
        assert!(!table.contains_key("sbx_eph"), "an ephemeral sandbox is destroyed, not parked");
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// The backend hears about the shutdown before the first park, not after the
    /// last: a boot waiting on its guest would otherwise sit through every
    /// snapshot write.
    #[tokio::test]
    async fn shutdown_tells_the_backend_before_it_parks_anything() {
        use std::sync::atomic::{AtomicU8, Ordering};
        // 0 = nothing yet; 1 = told; 2 = a stop ran after being told; 3 = a stop ran too early.
        struct Order(AtomicU8, Parkable);
        impl crate::backend::Backend for Order {
            fn name(&self) -> &'static str {
                "firecracker"
            }
            fn create(&self, s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
                self.1.create(s)
            }
            fn destroy(&self, s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
                self.1.destroy(s)
            }
            fn adopt(&self, rec: &crate::livetable::LiveRecord) -> Option<Sandbox> {
                self.1.adopt(rec)
            }
            fn supports_lifecycle(&self, v: Verb) -> bool {
                self.1.supports_lifecycle(v)
            }
            fn stop(&self, s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
                let told = self.0.load(Ordering::SeqCst) == 1;
                self.0.store(if told { 2 } else { 3 }, Ordering::SeqCst);
                self.1.stop(s)
            }
            fn begin_shutdown(&self) {
                self.0.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst).ok();
            }
        }
        let order = Arc::new(Order(AtomicU8::new(0), Parkable));
        let st = state_with("api-told", Caps::default(), order.clone());
        let _ = std::fs::remove_dir_all(crate::livetable::dir(&st.cfg));
        let l = live_for(&st, "sbx_told").await;
        st.persist(&l).unwrap();
        shutdown(&st).await;
        assert_eq!(l.state(), SandboxState::Stopped, "it was parked");
        assert_eq!(order.0.load(Ordering::SeqCst), 2, "and the backend had been told before the park ran");
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// Restart on Kubernetes, in the order of `main`.
    #[tokio::test]
    async fn a_worker_restart_on_kubernetes_brings_its_sandboxes_back_on_their_claims() {
        use crate::backend::kubernetes::{pod_name, tests as fake};
        let (k, api) = fake::fake_cluster(|_, _| fake::running()).await;
        let next = Arc::new(fake::restarted(&k));
        let caps = || Caps { vm: true, ..Default::default() };
        let st = state_with("api-k8s-restart", caps(), Arc::new(k));
        let _ = std::fs::remove_dir_all(crate::livetable::dir(&st.cfg));
        let create = |body: serde_json::Value| {
            let st = st.clone();
            async move {
                let r = create_inner(st, HeaderMap::new(), body.to_string().into()).await;
                assert_eq!(r.status(), StatusCode::CREATED);
                let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
                serde_json::from_slice::<CreateSandboxResp>(&bytes).unwrap()
            }
        };
        let kept = create(json!({"template": "base", "auto_stop_secs": 60, "egress_allow": ["a.example"]})).await;
        assert_eq!(kept.info.as_ref().unwrap().auto_stop_secs, Some(60));
        let slept = create(json!({"template": "base"})).await.id;
        let lost = create(json!({"template": "base"})).await.id;
        let ephemeral = create(json!({"template": "base", "auto_delete_secs": 0})).await.id;
        let admin = || Auth { admin: true, sandbox: None };
        for id in [&slept, &lost] {
            assert_eq!(lifecycle(st.clone(), admin(), id.clone(), Verb::Stop).await.status(), StatusCode::NO_CONTENT);
        }
        let r = lifecycle(st.clone(), admin(), slept.clone(), Verb::Pause).await;
        assert_eq!(r.status(), StatusCode::CONFLICT);

        shutdown(&st).await;
        {
            let mut a = api.lock().unwrap();
            assert!(a.pods.is_empty(), "nothing runs while the worker is away");
            assert!(!a.claims.contains_key(&pod_name(&ephemeral)));
            assert_eq!(a.claims.len(), 3);
            a.claims.remove(&pod_name(&lost));
        }

        let records = crate::livetable::load_all(&st.cfg).records;
        let claims = next.claims(&records).await.unwrap();
        let (adopt, gone) = crate::livetable::plan(&st.cfg, records, |_| false, |id| claims.contains(&pod_name(id)));
        assert_eq!(gone.iter().map(|r| &r.id).collect::<Vec<_>>(), [&lost]);
        next.hold(&adopt);
        next.reconcile_pods().await.unwrap();
        let st = state_with("api-k8s-restart", caps(), next.clone());
        for rec in &adopt {
            assert!(st.adopt(rec, next.clone()).await);
        }
        let parked: Vec<String> = adopt.iter().filter(|r| r.resume_on_start).map(|r| r.id.clone()).collect();
        assert_eq!(parked, std::slice::from_ref(&kept.id), "what the client stopped stays stopped");
        assert_eq!(resume_parked(&st, &parked).await, 1);

        let l = st.live_get(&kept.id).await.unwrap();
        assert_eq!(
            (l.state(), st.live_get(&slept).await.unwrap().state()),
            (SandboxState::Ready, SandboxState::Stopped)
        );
        let peer = "127.0.0.1".parse().unwrap();
        assert_eq!(st.peer_lookup()(peer).await.unwrap().unwrap().egress_allow, ["a.example"]);
        let mut rx = st.bus.subscribe();
        let ev = new_event("h", "", &Corr::default(), EventType::EgressDeny, json!({"peer": "127.0.0.1"}));
        internal_events(State(st.clone()), admin(), Json(vec![ev])).await;
        let named = async {
            loop {
                let e = rx.recv().await.unwrap();
                if e.r#type == EventType::EgressDeny {
                    return e.sandbox_id;
                }
            }
        };
        assert_eq!(named.await, kept.id);

        assert!(agent_conn(&st, &slept).await.is_ok(), "use wakes a re-adopted one");
        assert_eq!(api.lock().unwrap().pods.len(), 2);
        for id in [&kept.id, &slept] {
            assert!(destroy_inner(&st, id, "requested").await);
        }
        let a = api.lock().unwrap();
        assert!(a.pods.is_empty() && a.claims.is_empty());
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_sandbox_on_kubernetes_outlives_its_pod_and_a_worker_crash() {
        use crate::backend::kubernetes::{pod_name, tests as fake};
        let evicted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gone = evicted.clone();
        let status = move |_: &serde_json::Value, _| match gone.load(Ordering::SeqCst) {
            true => json!({"phase": "Failed", "reason": "Evicted"}),
            false => fake::running(),
        };
        let (k, api) = fake::fake_cluster(status).await;
        let next = Arc::new(fake::restarted(&k));
        let st = on_cluster("api-k8s-crash", k);
        let create = |body: serde_json::Value| {
            let st = st.clone();
            async move {
                let r = create_inner(st, HeaderMap::new(), body.to_string().into()).await;
                serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id
            }
        };
        let kept = create(json!({"template": "base"})).await;
        let ephemeral = create(json!({"template": "base", "auto_delete_secs": 0})).await;
        let mut rx = st.bus.subscribe();
        evicted.store(true, Ordering::SeqCst);
        st.pool.backend().reconcile().await;
        for id in [&kept, &ephemeral] {
            let l = st.live_get(id).await.unwrap();
            assert_eq!(died(&st, &l).await, *id == ephemeral);
        }
        let mut seen = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if matches!(e.r#type, EventType::SandboxStopped | EventType::SandboxDestroyed) {
                seen.push((e.r#type, e.sandbox_id, e.data));
            }
        }
        let why = json!({"reason": "died", "detail": "Evicted"});
        assert_eq!(
            seen,
            [
                (EventType::SandboxStopped, kept.clone(), why.clone()),
                (EventType::SandboxDestroyed, ephemeral.clone(), why)
            ]
        );
        assert_eq!(api.lock().unwrap().claims.keys().collect::<Vec<_>>(), [&pod_name(&kept)]);
        assert!(api.lock().unwrap().pods.is_empty());
        assert_eq!(crate::livetable::load_all(&st.cfg).records[0].state, SandboxState::Stopped);

        evicted.store(false, Ordering::SeqCst);
        assert!(agent_conn(&st, &kept).await.is_ok(), "use brings it back");
        assert_eq!(st.live_get(&kept).await.unwrap().state(), SandboxState::Ready);

        let records = crate::livetable::load_all(&st.cfg).records;
        assert_eq!((records.len(), records[0].state), (1, SandboxState::Ready));
        let claims = next.claims(&records).await.unwrap();
        let (adopt, lost) = crate::livetable::plan(&st.cfg, records, |_| false, |id| claims.contains(&pod_name(id)));
        assert!(lost.is_empty());
        next.hold(&adopt);
        next.reconcile_pods().await.unwrap();
        assert!(api.lock().unwrap().pods.is_empty(), "swept");
        let st = state_with("api-k8s-crash", Caps { vm: true, ..Default::default() }, next.clone());
        assert!(st.adopt(&adopt[0], next).await);
        assert_eq!(st.live_get(&kept).await.unwrap().state(), SandboxState::Stopped);
        assert_eq!(crate::livetable::load_all(&st.cfg).records[0].state, SandboxState::Stopped, "and on disk");
        assert!(agent_conn(&st, &kept).await.is_ok());

        api.lock().unwrap().fail_deletes(2);
        shutdown(&st).await;
        assert_eq!(api.lock().unwrap().claims.len(), 1);
        assert_eq!(crate::livetable::load_all(&st.cfg).records.len(), 1);
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_does_not_cut_a_stop_short_on_kubernetes() {
        use crate::backend::kubernetes::tests as fake;
        let (k, api) = fake::fake_cluster(|_, _| fake::running()).await;
        let st = state_with("api-k8s-hangup", Caps { vm: true, ..Default::default() }, Arc::new(k));
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let id = serde_json::from_slice::<CreateSandboxResp>(&bytes).unwrap().id;
        let l = st.live_get(&id).await.unwrap();
        let stop = lifecycle(st.clone(), Auth { admin: true, sandbox: None }, id, Verb::Stop);
        assert!(futures_util::FutureExt::now_or_never(stop).is_none(), "dropped at its first await");
        let done = async {
            while l.state() != SandboxState::Stopped {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), done).await.expect("the stop finishes");
        assert!(api.lock().unwrap().pods.is_empty());
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_wake_in_flight_at_shutdown_leaves_the_claim_and_no_pod() {
        use crate::backend::kubernetes::tests as fake;
        let slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = slow.clone();
        let (k, api) = fake::fake_cluster(move |_, _| match s.load(Ordering::SeqCst) {
            true => json!({"phase": "Pending"}),
            false => fake::running(),
        })
        .await;
        let st = state_with("api-k8s-wake", Caps { vm: true, ..Default::default() }, Arc::new(k));
        let _ = std::fs::remove_dir_all(crate::livetable::dir(&st.cfg));
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let id = serde_json::from_slice::<CreateSandboxResp>(&bytes).unwrap().id;
        transition(&st, &st.live_get(&id).await.unwrap(), Verb::Stop, "api").await.unwrap();
        slow.store(true, Ordering::SeqCst);
        let wake = tokio::spawn({
            let (st, id) = (st.clone(), id.clone());
            async move { agent_conn(&st, &id).await.is_ok() }
        });
        while api.lock().unwrap().pods.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        shutdown(&st).await;
        {
            let a = api.lock().unwrap();
            assert_eq!((a.pods.len(), a.claims.len()), (0, 1));
        }
        assert!(!wake.await.unwrap());
        let left = crate::livetable::load_all(&st.cfg).records;
        assert_eq!((left.len(), left[0].state), (1, SandboxState::Stopped));
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_death_is_reported_by_what_died() {
        for (name, want) in [
            ("firecracker", "microVM exited unexpectedly"),
            ("kubernetes", "pod exited unexpectedly"),
            ("podman", "container exited unexpectedly"),
            ("native", "sandbox process exited unexpectedly"),
        ] {
            let guest = "127.0.0.1:1".parse().unwrap();
            let backend = Arc::new(Shape { name, guest, stops: false, mounts: false });
            let st = state_with(&format!("api-died-{name}"), Caps::default(), backend);
            let l = live_for(&st, "sbx_dead").await;
            let mut rx = st.bus.subscribe();
            assert!(died(&st, &l).await);
            let e = rx.recv().await.unwrap();
            assert_eq!((e.r#type, e.data), (EventType::Error, json!({"msg": want})));
            let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        }
    }

    /// v4d: and the start clears the flag, so a sandbox is resurrected once.
    #[tokio::test]
    async fn a_resumed_sandbox_stops_being_parked() {
        let st = state_with("api-resume", Caps::default(), Arc::new(Parkable));
        let _ = std::fs::remove_dir_all(crate::livetable::dir(&st.cfg));
        let l = live_for(&st, "sbx_res").await;
        l.set_state(SandboxState::Stopped);
        let rec = crate::livetable::LiveRecord { resume_on_start: true, ..crate::livetable::LiveRecord::from(&*l) };
        crate::livetable::write_rec(&st.cfg, &rec).expect("write");

        assert_eq!(resume_parked(&st, &["sbx_res".to_string()]).await, 1);
        assert_eq!(l.state(), SandboxState::Ready);
        let back = crate::livetable::load_all(&st.cfg).records;
        assert_eq!(back.len(), 1);
        assert!(!back[0].resume_on_start, "a started sandbox is no longer parked");
        // An id that did not come back at all is skipped, not a panic.
        assert_eq!(resume_parked(&st, &["sbx_gone".to_string()]).await, 0);
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// v4: a stopped sandbox is woken by use, a paused one is not (§3a).
    #[tokio::test]
    async fn a_stopped_sandbox_wakes_on_use_and_a_paused_one_does_not() {
        let st = state();
        let l = live_for(&st, "sbx_wake").await;

        // The Null backend cannot start anything, so the wake fails — but it is
        // attempted, which is what distinguishes `stopped` from `paused`.
        l.set_state(SandboxState::Stopped);
        let err = agent_conn(&st, "sbx_wake").await.expect_err("wake fails on a null backend");
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);

        l.set_state(SandboxState::Paused);
        let err = agent_conn(&st, "sbx_wake").await.expect_err("paused stays 409");
        assert_eq!(err.status(), StatusCode::CONFLICT);

        l.set_state(SandboxState::Ready);
        assert!(agent_conn(&st, "sbx_wake").await.is_ok());
    }

    async fn served(tag: &str) -> (AppState, Arc<Live>, std::net::SocketAddr) {
        use agent_core::{rules::Rules, serve, spawn::Hardened, Ctx, Emitter};
        let listen = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let guest = listen().await.unwrap();
        let conn = Connector::Tcp(guest.local_addr().unwrap());
        let ctx = Ctx::new(Hardened::default(), Emitter::null(), Rules::guest("/tmp", "/tmp/nohome"));
        // The route accepts an upgrade and never answers.
        let mute = Router::new().route("/proxy/1/", any(std::future::pending::<Response>));
        let app = Router::new().merge(mute).fallback_service(serve::app(ctx, serve::bus()));
        tokio::spawn(async move { axum::serve(guest, app).await.unwrap() });

        let st = state_with(tag, Caps::default(), Arc::new(Parkable));
        let l = live_at(&st, "sbx_b", conn, None, None, "").await;
        let api = listen().await.unwrap();
        let addr = api.local_addr().unwrap();
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
        (st, l, addr)
    }

    type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

    async fn dial(st: &AppState, addr: std::net::SocketAddr, path: &str) -> Client {
        let url = format!("ws://{addr}{path}?token={}", st.cfg.token);
        tokio_tungstenite::connect_async(url).await.unwrap().0
    }

    /// Uses its own socket, so a drop is a client hang-up.
    async fn post_raw(
        st: &AppState,
        addr: std::net::SocketAddr,
        path: &str,
        body: serde_json::Value,
    ) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt;
        let (mut s, body) = (tokio::net::TcpStream::connect(addr).await.unwrap(), body.to_string());
        let head = format!(
            "POST /sandboxes/sbx_b/agent/{path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            st.cfg.token,
            body.len()
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s
    }

    async fn answer(mut s: tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    async fn holds(l: &Arc<Live>, n: usize) {
        eventually(&format!("{n} in flight"), || async { l.in_flight() == n }).await;
    }

    fn until_file(tag: &str) -> (String, std::path::PathBuf) {
        let f = std::env::temp_dir().join(format!("sbx-until-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        (format!("while [ ! -e '{}' ]; do sleep 0.05; done", f.display()), f)
    }

    const HOUR: i64 = 3_600_000;

    async fn reaped(st: &AppState, now: i64) {
        futures_util::future::join_all(reap(st, now).await).await;
    }

    #[tokio::test]
    async fn a_guest_that_never_answers_delays_no_other_sandbox() {
        let mute = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let conn = Connector::Tcp(mute.local_addr().unwrap());
        let t = std::time::Instant::now();
        assert!(crate::backend::guest_usage(&conn, None).await.is_none());
        assert!(t.elapsed() < crate::backend::ASK_TOTAL + std::time::Duration::from_secs(1), "{:?}", t.elapsed());

        struct Slow(Connector);
        impl crate::backend::Backend for Slow {
            fn name(&self) -> &'static str {
                "slow"
            }
            fn create(&self, _s: Spec) -> crate::backend::BoxFut<'_, anyhow::Result<Sandbox>> {
                Box::pin(async { anyhow::bail!("no") })
            }
            fn destroy(&self, _s: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn usage(&self, sb: &Sandbox) -> crate::backend::BoxFut<'_, Option<proto::SandboxUsage>> {
                let mute = sb.id == "sbx_0";
                Box::pin(async move {
                    match mute {
                        true => crate::backend::guest_usage(&self.0, None).await,
                        false => Some(Default::default()),
                    }
                })
            }
            fn stop(&self, sb: &Sandbox) -> crate::backend::BoxFut<'_, anyhow::Result<()>> {
                let mute = sb.id == "sbx_0";
                Box::pin(async move {
                    match mute {
                        true => std::future::pending().await,
                        false => Ok(()),
                    }
                })
            }
        }
        let st = state_with("slow-stop", Caps::default(), Arc::new(Slow(conn.clone())));
        for n in 0..20 {
            live_at(&st, &format!("sbx_{n}"), conn.clone(), None, None, "").await;
        }
        let pull = tokio::spawn({
            let st = st.clone();
            async move { pull_usage(&st).await }
        });
        let quick = |what: &'static str, is: fn(&Live) -> bool| {
            let st = st.clone();
            async move {
                let t = std::time::Instant::now();
                eventually(what, || async { st.live.lock().await.values().filter(|l| is(l)).count() == 19 }).await;
                assert!(t.elapsed() < std::time::Duration::from_secs(2), "{what}: {:?}", t.elapsed());
            }
        };
        quick("usage", |l| l.usage.lock().unwrap().is_some()).await;
        for _ in 0..2 {
            let t = std::time::Instant::now();
            drop(reap(&st, now_ms() + HOUR).await);
            assert!(t.elapsed() < std::time::Duration::from_secs(1), "the reaper waits for nobody");
        }
        quick("stops", |l| l.state() == SandboxState::Stopped).await;
        pull.await.unwrap();
    }

    #[tokio::test]
    async fn a_create_whose_record_cannot_be_written_fails_and_leaves_nothing() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, Router::new().fallback(|| async { "ok" })).await.unwrap() });
        let backend = Arc::new(Shape { name: "podman", stops: true, mounts: false, guest });
        let mut st = state_with("full-disk", Caps { vm: true, ..Default::default() }, backend);
        let mut cfg = (*st.cfg).clone();
        cfg.state_dir = "/dev/null/full".into();
        st.cfg = Arc::new(cfg);
        let mut rx = st.bus.subscribe();
        let body = json!({"template": "base"}).to_string();
        let r = create_inner(st.clone(), HeaderMap::new(), body.into()).await;
        let (status, why) = reply(r).await;
        assert!(status.is_server_error() && why.contains("state directory"), "{status} {why}");
        assert!(st.live.lock().await.is_empty());
        let gone = async { while rx.recv().await.unwrap().r#type != EventType::SandboxDestroyed {} };
        tokio::time::timeout(std::time::Duration::from_secs(5), gone).await.expect("the backend destroyed it");
        assert!(st.metrics.render(&Gauges::default()).contains("sbx_state_write_failing 1"));
    }

    #[tokio::test]
    async fn an_exec_longer_than_auto_stop_is_not_stopped_and_the_idle_clock_starts_at_its_end() {
        let (st, l, addr) = served("busy-exec").await;
        let (cmd, done) = until_file("exec");
        let s = post_raw(&st, addr, "exec", json!({"cmd": cmd, "cwd": "/tmp"})).await;
        holds(&l, 1).await;
        reaped(&st, now_ms() + HOUR).await;
        assert_eq!((l.state(), l.idle_secs(now_ms() + HOUR)), (SandboxState::Ready, 0));

        let before = now_ms();
        std::fs::write(&done, "").unwrap();
        assert!(answer(s).await.starts_with("HTTP/1.1 200"));
        holds(&l, 0).await;
        assert!(l.last_activity.load(Ordering::Relaxed) >= before, "stamped when the work ended");
        reaped(&st, now_ms() + 1_790_000).await;
        assert_eq!(l.state(), SandboxState::Ready, "the whole idle time starts at the end");
        reaped(&st, now_ms() + 1_801_000).await;
        assert_eq!(l.state(), SandboxState::Stopped);
        let _ = std::fs::remove_file(done);
    }

    #[tokio::test]
    async fn work_holds_the_idle_ttl_but_not_max_age_nor_a_stop() {
        let st = state_with("busy-ttl", Caps::default(), Arc::new(Parkable));
        let conn = || Connector::Tcp("127.0.0.1:1".parse().unwrap());
        let with = |id: &'static str, max_age| {
            let st = st.clone();
            async move {
                let l = Arc::into_inner({
                    let l = live_at(&st, id, conn(), None, None, "").await;
                    st.live.lock().await.remove(id);
                    l
                });
                let l = Arc::new(Live { auto_stop_secs: Some(0), max_age_secs: max_age, ..l.unwrap() });
                st.live.lock().await.insert(id.into(), l.clone());
                l
            }
        };
        let ttl = with("sbx_ttl", None).await;
        let busy = InFlight::new(&ttl, &Corr::default(), None);
        reaped(&st, now_ms() + 2 * HOUR).await;
        assert!(st.live_get("sbx_ttl").await.is_some());
        drop(busy);
        reaped(&st, now_ms() + 2 * HOUR).await;
        assert!(st.live_get("sbx_ttl").await.is_none());

        let old = with("sbx_old", Some(60)).await;
        let _busy = InFlight::new(&old, &Corr::default(), None);
        reaped(&st, now_ms() + 61_000).await;
        assert!(st.live_get("sbx_old").await.is_none(), "a hard cap stays hard");

        let l = live_at(&st, "sbx_stop", conn(), None, None, "").await;
        let _busy = InFlight::new(&l, &Corr::default(), None);
        let r = lifecycle(st.clone(), Auth { admin: true, sandbox: None }, "sbx_stop".into(), Verb::Stop).await;
        assert_eq!((r.status(), l.state()), (StatusCode::NO_CONTENT, SandboxState::Stopped));

        let l = live_at(&st, "sbx_paused", conn(), None, None, "").await;
        let _busy = InFlight::new(&l, &Corr::default(), None);
        l.set_state(SandboxState::Paused);
        reaped(&st, now_ms() + HOUR).await;
        assert_eq!(l.state(), SandboxState::Stopped, "a paused guest does no work");
    }

    #[tokio::test]
    async fn an_open_websocket_holds_the_sandbox_until_either_end_is_gone() {
        let (st, l, addr) = served("busy-ws").await;
        let start = |cmd: &str| {
            let f = json!({"type": "start", "cmd": cmd, "cwd": "/tmp", "env": {}, "pty": {"cols": 80, "rows": 24}});
            TgMsg::Text(f.to_string().into())
        };
        let path = "/sandboxes/sbx_b/agent/exec/ws";

        let mut shell = dial(&st, addr, path).await;
        shell.send(start("exec sleep 30")).await.unwrap();
        holds(&l, 1).await;
        reaped(&st, now_ms() + HOUR).await;
        assert_eq!(l.state(), SandboxState::Ready);
        drop(shell);
        holds(&l, 0).await;

        let mut deaf = dial(&st, addr, path).await;
        holds(&l, 1).await;
        deaf.send(start("true")).await.unwrap();
        holds(&l, 0).await;
        drop(deaf);
    }

    #[tokio::test]
    async fn a_hang_up_and_every_failure_release_the_sandbox() {
        let (st, l, addr) = served("busy-err").await;
        let (cmd, done) = until_file("hangup");
        let s = post_raw(&st, addr, "exec", json!({"cmd": cmd, "cwd": "/tmp"})).await;
        holds(&l, 1).await;
        drop(s);
        holds(&l, 0).await;
        std::fs::write(&done, "").unwrap();
        let _ = std::fs::remove_file(done);

        let exp = (now_ms() / 1000) as u64 + 60;
        let url = format!("ws://{addr}/preview/sbx_b/1/");
        let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
        let token = crate::preview::mint(&st.cfg.token, "sbx_b", 1, exp);
        req.headers_mut().insert("x-sbx-preview", token.parse().unwrap());
        let ws = tokio_tungstenite::connect_async(req).await.unwrap().0;
        holds(&l, 1).await;
        holds(&l, 0).await;
        drop(ws);

        let gone = live_for(&st, "sbx_gone").await;
        let ws = dial(&st, addr, "/sandboxes/sbx_gone/agent/exec/ws").await;
        holds(&gone, 0).await;
        drop(ws);
        let req = Request::builder().method("POST").body(axum::body::Body::from("{}")).unwrap();
        let auth = Auth { admin: true, sandbox: None };
        let r = agent_http(State(st.clone()), auth, Path(("sbx_gone".into(), "exec".into())), req).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        drop(r);
        holds(&gone, 0).await;
    }

    #[tokio::test]
    async fn an_event_stream_ends_with_its_client_its_sandbox_or_the_daemon() {
        let (mut st, _, _) = served("ws-end").await;
        st.ws_ping = std::time::Duration::from_millis(200);
        let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = api.local_addr().unwrap();
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
        let base = st.bus.receiver_count();
        let subs = |n: usize| {
            let bus = st.bus.clone();
            async move { eventually(&format!("{n} subscribers"), || async { bus.receiver_count() == base + n }).await }
        };
        async fn end(ws: &mut Client) {
            let closed = async { while ws.next().await.is_some_and(|m| m.is_ok()) {} };
            tokio::time::timeout(std::time::Duration::from_secs(1), closed).await.expect("no close");
        }
        let (root, own) = ("/events/ws", "/sandboxes/sbx_b/events/ws");
        for path in [root, own] {
            let mut polite = dial(&st, addr, path).await;
            subs(1).await;
            polite.close(None).await.unwrap();
            end(&mut polite).await;
            subs(0).await;

            // The client reads nothing, so it answers no ping.
            let mute = dial(&st, addr, path).await;
            subs(1).await;
            subs(0).await;
            drop(mute);
        }

        let (mut all, mut one) = (dial(&st, addr, root).await, dial(&st, addr, own).await);
        subs(2).await;
        let alive = async {
            loop {
                tokio::select! { _ = all.next() => {}, _ = one.next() => {} }
            }
        };
        assert!(tokio::time::timeout(st.ws_ping * 5, alive).await.is_err());
        subs(2).await;
        destroy_inner(&st, "sbx_b", "requested").await;
        let last = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let TgMsg::Text(t) = one.next().await.unwrap().unwrap() {
                    break t;
                }
            }
        });
        assert!(last.await.unwrap().contains("sandbox.destroyed"), "its last event");
        end(&mut one).await;
        subs(1).await;
        shutdown(&st).await;
        end(&mut all).await;
        subs(0).await;
    }

    #[tokio::test]
    async fn a_client_that_closes_an_exec_is_answered_while_the_command_runs() {
        let (st, _, addr) = served("ws-exec-close").await;
        let (cmd, done) = until_file("close");
        let mut rx = st.bus.subscribe();
        let mut ws = dial(&st, addr, "/sandboxes/sbx_b/agent/exec/ws").await;
        let f = json!({"type": "start", "cmd": cmd, "cwd": "/tmp", "env": {}});
        ws.send(TgMsg::Text(f.to_string().into())).await.unwrap();
        while rx.recv().await.unwrap().r#type != EventType::ExecStart {}
        ws.close(None).await.unwrap();
        let closed = async { while ws.next().await.is_some_and(|m| m.is_ok()) {} };
        tokio::time::timeout(std::time::Duration::from_secs(1), closed).await.expect("no close");
        let end = async {
            loop {
                let e = rx.recv().await.unwrap();
                if e.r#type == EventType::ExecEnd {
                    break e;
                }
            }
        };
        let e = tokio::time::timeout(std::time::Duration::from_secs(5), end).await.expect("the trace closes");
        assert!(e.data["exit"].is_null() && e.data["error"].as_str().unwrap().contains("client left"), "{}", e.data);
        std::fs::write(&done, "").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let _ = std::fs::remove_file(done);
    }

    #[tokio::test]
    async fn an_exec_that_kills_its_pod_says_why_and_closes_its_trace() {
        use crate::backend::kubernetes::tests as fake;
        for (reason, storage, says, state) in [
            ("OOMKilled", true, "ran out of memory and was stopped (limit 2048 MiB); its files are kept", true),
            ("OOMKilled", false, "ran out of memory and was stopped (limit 2048 MiB); it is gone", false),
            ("Evicted", true, "stopped by the cluster (Evicted); its files are kept", true),
        ] {
            let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let d = dead.clone();
            let status = move |_: &serde_json::Value, _| match d.load(Ordering::SeqCst) {
                true => json!({"phase": "Failed", "containerStatuses":
                               [{"name": "sandbox", "state": {"terminated": {"exitCode": 137, "reason": reason}}}]}),
                false => fake::running(),
            };
            let class = if storage { "local-path" } else { "" };
            let (k, _) = fake::fake_cluster_with(status, |k| k.storage_class = class.into(), 200).await;
            let st = on_cluster(&format!("api-k8s-gone-{reason}-{storage}"), k);
            let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
            let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let guest = Connector::Tcp(l.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut [0u8; 4096]).await;
                    dead.store(true, Ordering::SeqCst);
                }
            });
            let old = st.live.lock().await.remove(&id).unwrap();
            let sb = Sandbox { connector: guest.clone(), ..old.sb.clone() };
            let live = live_at(&st, &id, guest, None, None, "s1").await;
            st.live.lock().await.remove(&id);
            let mut live = Arc::into_inner(live).unwrap();
            (live.sb, live.backend) = (sb, old.backend.clone());
            let live = Arc::new(live);
            st.live.lock().await.insert(id.clone(), live.clone());

            let mut rx = st.bus.subscribe();
            let req = Request::builder()
                .method("POST")
                .header(proto::HDR_PI_SESSION, "s1")
                .header(proto::HDR_TOOL_CALL_ID, "tc1")
                .body(axum::body::Body::from(json!({"cmd": "hog", "cwd": "/w"}).to_string()))
                .unwrap();
            let _async = InFlight::new(&live, &Corr { pi_session: "s1".into(), tool_call_id: "tc0".into() }, Some(1));
            let only = reason == "OOMKilled" && storage;
            if only {
                live.in_flight.lock().unwrap().work.clear();
            }
            let auth = Auth { admin: true, sandbox: None };
            let r = agent_http(State(st.clone()), auth, Path((id.clone(), "exec".into())), req).await;
            let (code, body) = reply(r).await;
            assert!(code == StatusCode::BAD_GATEWAY && body.contains(says), "{code} {body}");
            assert!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["error"].is_string());
            let now = st.live_get(&id).await.map(|l| l.state());
            assert_eq!(now, state.then_some(SandboxState::Stopped));

            let (mut alerts, mut ends) = (Vec::new(), Vec::new());
            while let Ok(e) = rx.try_recv() {
                match e.r#type {
                    EventType::SecurityAlert => alerts.push(e),
                    EventType::ExecEnd => {
                        ends.push((e.tool_call_id, e.data["exit"].is_null(), e.data["error"].is_string()))
                    }
                    _ => {}
                }
            }
            let want = if only { vec!["tc1"] } else { vec!["tc0", "tc1"] };
            assert_eq!(ends, want.iter().map(|t| (t.to_string(), true, true)).collect::<Vec<_>>());
            assert_eq!(alerts.len(), usize::from(reason == "OOMKilled"));
            if let Some(a) = alerts.first() {
                assert_eq!(
                    (a.data["rule"].as_str(), a.data["resource"].as_str()),
                    (Some("resource.limit"), Some("memory"))
                );
                assert_eq!((a.data["limit_mib"].as_u64(), a.data["scope"].as_str()), (Some(2048), Some("sandbox")));
                assert_eq!((a.pi_session.as_str(), a.tool_call_id.as_str()), ("s1", if only { "tc1" } else { "" }));
            }
            let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        }
    }

    #[tokio::test]
    async fn a_response_body_holds_the_sandbox_until_it_is_dropped() {
        let st = state();
        let l = live_for(&st, "sbx_body").await;
        let r = held("x".into_response(), st.touch("sbx_body", &Corr::default()).await);
        assert_eq!(l.in_flight(), 1);
        drop(r);
        assert_eq!(l.in_flight(), 0);
    }

    #[tokio::test]
    async fn an_async_session_command_holds_the_sandbox_and_an_idle_session_does_not() {
        let (st, l, addr) = served("busy-session").await;
        let r = answer(post_raw(&st, addr, "sessions", json!({"id": "s1", "cwd": "/tmp"})).await).await;
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        holds(&l, 0).await;

        let (cmd, done) = until_file("session");
        let r = answer(post_raw(&st, addr, "sessions/s1/exec", json!({"cmd": cmd, "async": true})).await).await;
        assert!(r.starts_with("HTTP/1.1 202") && r.contains("command_id"), "{r}");
        holds(&l, 1).await;
        tokio::time::sleep(COMMAND_POLL * 6).await;
        reaped(&st, now_ms() + HOUR).await;
        assert_eq!((l.state(), l.in_flight()), (SandboxState::Ready, 1));

        std::fs::write(&done, "").unwrap();
        holds(&l, 0).await;
        reaped(&st, now_ms() + HOUR).await;
        assert_eq!(l.state(), SandboxState::Stopped, "the shell is still open, with nothing to do");
        let _ = std::fs::remove_file(done);
    }

    /// The 409 for a verb this tier does not have names the verb (§3a).
    #[tokio::test]
    async fn pause_names_itself_in_the_409() {
        let st = state();
        live_for(&st, "sbx_v").await;
        let auth = || Auth { admin: true, sandbox: None };
        for (verb, want) in [(Verb::Pause, StatusCode::CONFLICT), (Verb::Archive, StatusCode::CONFLICT)] {
            let r = lifecycle(st.clone(), auth(), "sbx_v".into(), verb).await;
            assert_eq!(r.status(), want);
            let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let text = String::from_utf8_lossy(&b).to_string();
            assert!(text.contains(&format!("{} needs the remote tier", verb.as_str())), "{text}");
        }
    }

    /// §3a template resolution, all four outcomes. Pure, so no daemon needed.
    #[test]
    fn template_resolution_never_falls_back_silently() {
        use crate::snapshots::new_info;
        let src = proto::SnapshotSource::default;
        assert_eq!(resolve_template("base", None), Ok(Resolved::BuiltIn));

        let mut active = new_info("node22", src(), 0, false);
        active.state = proto::SnapshotState::Active;
        assert_eq!(resolve_template("node22", Some(&active)), Ok(Resolved::Snapshot));

        let building = new_info("node22", src(), 0, false);
        assert_eq!(
            resolve_template("node22", Some(&building)),
            Err((StatusCode::CONFLICT, "snapshot node22 is building".into()))
        );

        let mut failed = new_info("node22", src(), 0, false);
        failed.state = proto::SnapshotState::Error;
        failed.error = Some("podman pull refused".into());
        assert_eq!(
            resolve_template("node22", Some(&failed)),
            Err((StatusCode::CONFLICT, "snapshot node22 failed: podman pull refused".into()))
        );

        assert_eq!(resolve_template("nope", None), Err((StatusCode::NOT_FOUND, "unknown template \"nope\"".into())));
    }

    /// §3a: `base` is a row like any other on the read paths, and not deletable.
    #[tokio::test]
    async fn base_is_listed_and_fetchable_but_never_deleted() {
        let st = state();
        let admin = || Auth { admin: true, sandbox: None };
        let rows = st.snapshots.list().await;
        let base = rows.first().expect("base leads the list");
        let listed = list_snapshots(State(st.clone()), admin()).await;
        assert_eq!(listed.status(), StatusCode::OK);
        assert_eq!((base.name.as_str(), base.kind.as_str()), ("base", "image"));
        assert_eq!(base.state, proto::SnapshotState::Active);
        assert_eq!(base.source.image.as_deref(), Some(st.cfg.template_image.as_str()));

        let got = get_snapshot(State(st.clone()), admin(), Path("base".into())).await;
        assert_eq!(got.status(), StatusCode::OK);

        let del = delete_snapshot(State(st.clone()), admin(), Path("base".into())).await;
        assert_eq!(del.status(), StatusCode::BAD_REQUEST);
        // Still there afterwards.
        assert!(st.snapshots.get("base").await.is_some());
    }

    /// v4c §3a: a template is built for one runtime and a host pools one, so a
    /// build aimed at the other runtime is a `409`, not a silent build here.
    #[tokio::test]
    async fn create_snapshot_refuses_another_hosts_runtime() {
        let st = state_of("api-rt", Caps { vm: true, ..Caps::default() });
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        let st = state_of("api-rt", Caps { vm: true, ..Caps::default() });
        let admin = || Auth { admin: true, sandbox: None };
        let post = |name: &str, rt: &str| {
            let body = axum::body::Bytes::from(format!(r#"{{"name":"{name}","source":{{"image":"node:22"}}{rt}}}"#));
            create_snapshot(State(st.clone()), admin(), body)
        };

        let r = post("a", r#","runtime":"remote""#).await;
        assert_eq!(r.status(), StatusCode::CONFLICT);
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&b), r#"{"error":"this host builds vm templates, not remote"}"#);

        // The alias means the same runtime, and an absent one accepts anything.
        assert_eq!(post("b", r#","runtime":"docker""#).await.status(), StatusCode::ACCEPTED);
        assert_eq!(post("c", "").await.status(), StatusCode::ACCEPTED);
        assert_eq!(st.snapshots.get("b").await.unwrap().runtime, "vm");
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// v4 §3a `PUT /snapshots/{name}`: admin only, `base` allowed, unknown 404,
    /// and the number survives a restart of the store.
    #[tokio::test]
    async fn put_snapshot_sets_the_warm_target() {
        let st = state();
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
        let st = state();
        let body = |n: u32| axum::body::Bytes::from(format!(r#"{{"warm":{n}}}"#));
        let put = |a: Auth, name: &str, n: u32| update_snapshot(State(st.clone()), a, Path(name.to_string()), body(n));

        let scoped = Auth { admin: false, sandbox: Some("sbx_a".into()) };
        assert_eq!(put(scoped, "base", 3).await.status(), StatusCode::FORBIDDEN);
        let admin = || Auth { admin: true, sandbox: None };
        assert_eq!(put(admin(), "nope", 3).await.status(), StatusCode::NOT_FOUND);

        assert_eq!(put(admin(), "base", 3).await.status(), StatusCode::OK);
        assert_eq!(st.snapshots.get("base").await.unwrap().warm, 3);

        // A named snapshot has to exist before its target can be set.
        let mut info = crate::snapshots::new_info("node22", proto::SnapshotSource::default(), 0, false);
        info.state = proto::SnapshotState::Active;
        assert!(st.snapshots.claim(&info).await);
        assert_eq!(put(admin(), "node22", 2).await.status(), StatusCode::OK);

        // Both numbers are on disk, not just in this process.
        let reloaded = crate::snapshots::Store::load(&st.cfg, "vm");
        assert_eq!(reloaded.get("node22").await.unwrap().warm, 2);
        assert_eq!(reloaded.get("base").await.unwrap().warm, 3, "base's number is kept too");
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    /// D34: the routes' variables go on top of the request's own `env`, so a
    /// caller can replace neither a placeholder nor a CA path; a sandbox no
    /// route applies to, and a host without routes, get the request's `env`
    /// exactly and no CA call.
    #[test]
    fn route_variables_go_on_top_of_the_requests_env() {
        let p: proto::EgressPolicy = serde_json::from_value(json!({"routes": [
            {"name": "gh", "hosts": ["github.com"], "secret": "env://PATH", "env": "GH_TOKEN"}]}))
        .unwrap();
        let dir = std::env::temp_dir().join(format!("sbx-api-routes-{}", std::process::id()));
        let ca = crate::intercept::Ca::load_or_create(&dir).unwrap();
        let ic =
            crate::intercept::Intercept::new(crate::intercept::resolve_routes(&p).unwrap(), ca, String::new()).unwrap();
        let asked: BTreeMap<String, String> =
            [("GH_TOKEN", "mine"), ("SSL_CERT_FILE", "/x"), ("KEEP", "1")].map(|(k, v)| (k.into(), v.into())).into();
        let (env, ca) = route_env(Some(&ic), &asked, proto::Trust::Trusted, "/tmp/qafas-ca");
        assert!(env["GH_TOKEN"].starts_with("qafas_ph_gh_"), "{env:?}");
        assert_eq!((env["SSL_CERT_FILE"].as_str(), env["KEEP"].as_str()), ("/tmp/qafas-ca/bundle.pem", "1"));
        assert_eq!(ca.as_deref(), Some(ic.ca_pem()));
        assert!(!format!("{env:?}").contains(&std::env::var("PATH").unwrap()), "the placeholder, not the secret");
        assert_eq!(route_env(Some(&ic), &asked, proto::Trust::Untrusted, "/d"), (asked.clone(), None));
        assert_eq!(route_env(None, &asked, proto::Trust::Trusted, "/d"), (asked.clone(), None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_hang_up_while_a_death_is_handled_does_not_cut_it() {
        use crate::backend::kubernetes::tests as fake;
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = dead.clone();
        let status = move |_: &serde_json::Value, _| match d.load(Ordering::SeqCst) {
            true => json!({"phase": "Failed", "containerStatuses":
                           [{"name": "sandbox", "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]}),
            false => fake::running(),
        };
        let (k, api) = fake::fake_cluster_with(status, |k| k.storage_class = "local-path".into(), 200).await;
        let st = on_cluster("api-k8s-cut", k);
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = Connector::Tcp(l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut [0u8; 4096]).await;
                dead.store(true, Ordering::SeqCst);
            }
        });
        let old = st.live.lock().await.remove(&id).unwrap();
        let sb = Sandbox { connector: guest.clone(), ..old.sb.clone() };
        let live = live_at(&st, &id, guest, None, None, "s1").await;
        st.live.lock().await.remove(&id);
        let mut live = Arc::into_inner(live).unwrap();
        (live.sb, live.backend) = (sb, old.backend.clone());
        let live = Arc::new(live);
        st.live.lock().await.insert(id.clone(), live.clone());

        let mut rx = st.bus.subscribe();
        let exec = || {
            Request::builder()
                .method("POST")
                .header(proto::HDR_PI_SESSION, "s1")
                .header(proto::HDR_TOOL_CALL_ID, "tc1")
                .body(axum::body::Body::from(json!({"cmd": "hog", "cwd": "/w"}).to_string()))
                .unwrap()
        };
        let auth = || Auth { admin: true, sandbox: None };
        api.lock().unwrap().fail_deletes(2);
        let call = agent_http(State(st.clone()), auth(), Path((id.clone(), "exec".into())), exec());
        let cut = tokio::time::timeout(std::time::Duration::from_millis(120), call).await;
        assert!(cut.is_err(), "the request was still in died() when the client left");
        eventually("stopped", || async { live.state() == SandboxState::Stopped }).await;
        let (mut alerts, mut ends) = (0, 0);
        let traced = async {
            while ends == 0 {
                match rx.recv().await.unwrap().r#type {
                    EventType::SecurityAlert => alerts += 1,
                    EventType::ExecEnd => ends += 1,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), traced).await.expect("no exec.end");
        assert_eq!((alerts, ends), (1, 1));

        live.set_state(SandboxState::Ready);
        reaped(&st, now_ms()).await;
        assert_eq!((live.state(), api.lock().unwrap().pods.len()), (SandboxState::Stopped, 0));
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_slow_client_that_reads_keeps_its_event_stream_through_a_backlog() {
        let (mut st, _, _) = served("ws-busy").await;
        st.ws_ping = std::time::Duration::from_millis(200);
        let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = api.local_addr().unwrap();
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
        let base = st.bus.receiver_count();
        let mut ws = dial(&st, addr, "/events/ws").await;
        eventually("subscribed", || async { st.bus.receiver_count() > base }).await;
        // Big events arrive faster than the client reads, for more than two pings.
        let bus = st.bus.clone();
        let feed = tokio::spawn(async move {
            let blob = "x".repeat(256 * 1024);
            let until = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            while std::time::Instant::now() < until {
                let _ = bus.send(new_event("h", "sbx_b", &Corr::default(), EventType::FileRead, json!({"b": blob})));
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        });
        let started = std::time::Instant::now();
        let (mut events, mut pings) = (0, 0);
        while started.elapsed() < std::time::Duration::from_secs(5) {
            match tokio::time::timeout(std::time::Duration::from_millis(500), ws.next()).await {
                Ok(Some(Ok(TgMsg::Text(_)))) => events += 1,
                Ok(Some(Ok(TgMsg::Ping(_)))) => pings += 1,
                Ok(Some(Ok(TgMsg::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                    panic!("closed after {:?}, {events} events and {pings} pings", started.elapsed())
                }
                _ => {}
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        feed.abort();
        assert!(events > 10 && pings > 5, "{events} events, {pings} pings");
    }

    #[tokio::test]
    async fn work_holds_the_timers_for_at_most_the_cap() {
        let (st, _, addr) = served("max-hold").await;
        let conn = st.live_get("sbx_b").await.unwrap().sb.connector.clone();
        let hour = |n: i64| now_ms() + n * HOUR + 1000;
        for (cap, stop) in [(43_200, Some(0)), (43_200, None), (0, None)] {
            let l = live_at(&st, "sbx_b", conn.clone(), None, None, "").await;
            st.live.lock().await.remove("sbx_b");
            let l = Arc::new(Live {
                max_hold_secs: cap,
                auto_stop_secs: stop.or(Some(1800)),
                ..Arc::into_inner(l).unwrap()
            });
            st.live.lock().await.insert("sbx_b".into(), l.clone());
            let mut rx = st.bus.subscribe();
            let shell = dial(&st, addr, "/sandboxes/sbx_b/agent/exec/ws").await;
            holds(&l, 1).await;
            reaped(&st, hour(11)).await;
            assert_eq!((l.state(), l.idle_secs(hour(11))), (SandboxState::Ready, 0), "under the cap");
            reaped(&st, hour(if cap == 0 { 10_000 } else { 12 })).await;
            let mut ended = Vec::new();
            while let Ok(e) = rx.try_recv() {
                if matches!(e.r#type, EventType::SandboxStopped | EventType::SandboxDestroyed) {
                    ended.push((e.r#type, e.data["reason"].clone(), e.data["detail"].clone()));
                }
            }
            let why = json!("work in flight held the sandbox for more than 43200 s");
            match (cap, stop) {
                (0, _) => assert_eq!((l.state(), ended.len()), (SandboxState::Ready, 0)),
                (_, None) => assert_eq!(ended, [(EventType::SandboxStopped, json!("auto_stop"), why)]),
                _ => assert_eq!(ended, [(EventType::SandboxDestroyed, json!("idle_ttl"), why)]),
            }
            drop(shell);
            holds(&l, 0).await;
        }
    }

    #[tokio::test]
    async fn a_gap_in_the_work_starts_the_cap_again() {
        let st = state();
        let l = live_for(&st, "sbx_gap").await;
        let first = InFlight::new(&l, &Corr::default(), None);
        l.in_flight.lock().unwrap().since -= 13 * HOUR;
        l.state.lock().unwrap().1 -= 13 * HOUR;
        let second = InFlight::new(&l, &Corr::default(), None);
        drop(first);
        assert!(l.over_hold(now_ms()), "the second overlaps the first");
        assert!(l.idle_secs(now_ms()) < 60, "but it was used just now");
        drop(second);
        let _third = InFlight::new(&l, &Corr::default(), None);
        assert!(!l.over_hold(now_ms()));
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_does_not_cut_a_delete() {
        use crate::backend::kubernetes::tests as fake;
        let (k, api) = fake::fake_cluster(|_, _| fake::running()).await;
        let st = on_cluster("api-k8s-cut-delete", k);
        let r = create_inner(st.clone(), HeaderMap::new(), json!({"template": "base"}).to_string().into()).await;
        let id = serde_json::from_str::<CreateSandboxResp>(&reply(r).await.1).unwrap().id;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let app = router(st.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        api.lock().unwrap().fail_deletes(1);
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head =
            format!("DELETE /sandboxes/{id} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\n\r\n", st.cfg.token);
        tokio::io::AsyncWriteExt::write_all(&mut s, head.as_bytes()).await.unwrap();
        eventually("the delete starts", || async { st.live_get(&id).await.is_none() }).await;
        drop(s);
        eventually("claim and record go", || async {
            !api.lock().unwrap().claims.keys().any(|c| c.contains(&crate::backend::kubernetes::pod_name(&id)))
                && !crate::livetable::load_all(&st.cfg).records.iter().any(|r| r.id == id)
        })
        .await;
        let _ = std::fs::remove_dir_all(&st.cfg.state_dir);
    }

    #[tokio::test]
    async fn a_reaper_task_that_panics_gives_its_sandbox_back() {
        let st = state();
        let l = live_for(&st, "sbx_panic").await;
        l.reaping.store(true, Ordering::Release);
        let held = Reaping(l.clone());
        let r = tokio::spawn(async move {
            let _held = held;
            panic!("on purpose");
        });
        assert!(r.await.is_err() && !l.reaping.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn an_async_command_that_the_guest_reported_is_not_ended_twice() {
        use agent_core::{rules::Rules, serve, spawn::Hardened, Ctx};
        let guest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let conn = Connector::Tcp(guest.local_addr().unwrap());
        let bus = serve::bus();
        let ctx =
            Ctx::new(Hardened::default(), serve::emitter(&bus, "h", "sbx_twice"), Rules::guest("/tmp", "/tmp/nohome"));
        let app = serve::app(ctx.clone(), bus);
        tokio::spawn(async move { axum::serve(guest, app).await.unwrap() });
        let st = state();
        let l = live_at(&st, "sbx_twice", conn.clone(), None, None, "").await;
        let events = dial_guest_events("sbx_twice", &conn, None).await.unwrap();
        let mut rx = st.bus.subscribe();
        let pump = tokio::spawn({
            let st = st.clone();
            async move { pump_guest_events(&st, "sbx_twice", events).await }
        });
        let corr = |t: &str| Corr { pi_session: "s".into(), tool_call_id: t.into() };
        let _ended = InFlight::new(&l, &corr("tc1"), Some(1));
        let _runs = InFlight::new(&l, &corr("tc2"), Some(1));
        ctx.ev.emit(&corr("tc1"), EventType::ExecEnd, json!({"exit": 0}));
        while rx.recv().await.unwrap().r#type != EventType::ExecEnd {}
        let left: Vec<_> = {
            let hold = l.in_flight.lock().unwrap();
            hold.work.values().filter(|w| w.command.is_some()).map(|w| w.corr.tool_call_id.clone()).collect()
        };
        assert_eq!(left, ["tc2"], "`died` reports these only");
        pump.abort();
    }
}
