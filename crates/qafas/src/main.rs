//! qafas: the host daemon. `serve` is the API, the tiers and the pool;
//! `proxy` is the same binary running as the egress proxy (a container in the
//! podman backend, in process in the native and Firecracker ones); `doctor`
//! reports what this host can do; `bench` is a thin latency probe.

mod api;
mod backend;
mod bench;
mod config;
mod doctor;
mod events;
mod intercept;
mod join;
mod livetable;
mod metrics;
mod policy;
mod pool;
mod preview;
mod proxy;
mod ready;
mod sblog;
mod scan;
mod seatbelt;
mod shim;
mod snapshots;
mod tls;
mod tools;
mod tunnel;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

use config::Config;

#[derive(Parser)]
#[command(name = "qafas", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the sandbox API (default).
    Serve,
    /// Run the egress proxy.
    Proxy {
        /// Where to POST `egress.*` events; omit to only log them.
        #[arg(long)]
        sink: Option<String>,
        #[arg(long, default_value = "0.0.0.0:3128")]
        listen: SocketAddr,
        /// Also relay CONNECTs from the host onto the sandbox network (rootful podman on Linux).
        #[arg(long, requires = "relay_net")]
        relay: Option<SocketAddr>,
        /// The sandbox network, e.g. 10.89.0.0/24: relay peers must be outside it, targets inside.
        #[arg(long)]
        relay_net: Option<String>,
    },
    /// Report what this host can serve, and why not, for the rest.
    Doctor {
        /// `{checks, caps, configured, serving}` for installers (v4c §3a).
        #[arg(long)]
        json: bool,
    },
    /// Exit 0 when the local daemon answers; for a probe in an image without a shell.
    Ready,
    /// The native tier's in-sandbox agent (spawned by `serve`, never by hand).
    Shim {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Measure exec round trip against a running daemon.
    Bench {
        /// Base URL of a running qafas.
        #[arg(long, default_value = "http://127.0.0.1:7700")]
        url: String,
        #[arg(long, default_value = "auto")]
        isolation: String,
        #[arg(long, default_value_t = 200)]
        count: u32,
        /// Workspace to give the sandbox; defaults to the current directory.
        #[arg(long)]
        workspace: Option<String>,
    },
}

fn init_logging(to_stderr: bool) {
    // Structured JSON with the fields the runbooks grep for. `RUST_LOG=info` by
    // default; `SBX_LOG_PRETTY=1` for a human at a terminal. The daemon logs to
    // stdout (runbooks and e2e.yml scrape it); `doctor` logs to stderr so that
    // `doctor --json` leaves stdout to the JSON document.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let out = if to_stderr { BoxMakeWriter::new(std::io::stderr) } else { BoxMakeWriter::new(std::io::stdout) };
    let b = tracing_subscriber::fmt().with_env_filter(filter).with_writer(out);
    if std::env::var("SBX_LOG_PRETTY").as_deref() == Ok("1") {
        b.init();
    } else {
        b.json().flatten_event(true).init();
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cmd = Cli::parse().cmd.unwrap_or(Cmd::Serve);
    // `ready` prints one line at most.
    if !matches!(cmd, Cmd::Ready) {
        init_logging(matches!(cmd, Cmd::Doctor { .. }));
    }
    // The shim runs inside the sandbox with a curated environment and no config.
    if let Cmd::Shim { socket } = cmd {
        return shim::run(socket).await;
    }
    let mut cfg = Config::load()?;
    if matches!(cmd, Cmd::Serve) {
        // Check before the join, so a bad id does not use up the token.
        if cfg.on_kubernetes() {
            backend::kubernetes::check_host_id(&cfg.host_id)?;
        }
        join::apply(&mut cfg).await?;
        if cfg.on_kubernetes() {
            backend::kubernetes::check_worker_token(&cfg.token)?;
        }
    }
    let cfg = Arc::new(cfg);
    match cmd {
        Cmd::Proxy { sink, listen, relay, relay_net } => {
            if let (Some(relay), Some(net)) = (relay, relay_net) {
                let net =
                    proxy::parse_cidr(&net).ok_or_else(|| anyhow::anyhow!("--relay-net {net:?} is not a CIDR"))?;
                let l = tokio::net::TcpListener::bind(relay).await?;
                tracing::info!(%relay, ?net, "agent relay listening");
                tokio::spawn(async move {
                    if let Err(e) = proxy::serve_relay(l, net).await {
                        tracing::error!(error = %e, "agent relay died");
                    }
                });
            }
            // The daemon's own certificate, when its API (and so the sink) is TLS.
            let sink_ca = std::env::var("SBX_SINK_CA").ok().filter(|p| !p.is_empty()).map(String::into_bytes);
            proxy::run(
                listen,
                &cfg.policy,
                sink,
                sink_ca,
                cfg.token.clone(),
                cfg.host_id.clone(),
                None,
                None,
                Vec::new(),
                None,
            )
            .await
        }
        Cmd::Doctor { json } => doctor::run(cfg, json).await,
        Cmd::Ready => {
            if let Err(e) = ready::check(cfg.listen.port()).await {
                eprintln!("not ready: {e:#}");
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Shim { .. } => unreachable!("handled above"),
        Cmd::Bench { url, isolation, count, workspace } => bench::run(&cfg, &url, &isolation, count, workspace).await,
        Cmd::Serve => serve(cfg).await,
    }
}

async fn serve(cfg: Arc<Config>) -> anyhow::Result<()> {
    let checks = doctor::run_checks(&cfg).await;
    let caps = doctor::caps(&cfg, &checks);
    for c in &checks {
        if c.ok {
            tracing::info!(check = c.name, detail = %c.detail, "host capability");
        } else {
            tracing::warn!(check = c.name, detail = %c.detail, "host capability missing");
        }
    }
    if let Some(why) = doctor::kubernetes_refusal(&checks) {
        anyhow::bail!("{why}");
    }
    if caps.tiers().is_empty() {
        anyhow::bail!("no tier available on this host; run `qafas doctor`");
    }
    // An unknown SBX_VM_RUNTIME is a refusal, never a quiet run under the engine's default.
    if let Some(why) = doctor::vm_runtime_refusal(&checks, &caps) {
        anyhow::bail!("{why}; run `qafas doctor`");
    }
    tracing::info!(tiers = ?caps.tiers(), "serving");

    let bus = events::bus();

    // TLS material first: the fingerprint goes into /healthz, the create reply and
    // the host registration, so every client can pin without a side channel — and
    // the egress proxy started below pins this same certificate for its event sink.
    let tls = if cfg.tls {
        rustls::crypto::ring::default_provider()
            .install_default()
            .map_err(|_| anyhow::anyhow!("a rustls crypto provider is already installed"))?;
        Some(tls::load_or_generate(&cfg)?)
    } else {
        None
    };

    // D34: routes, their secrets and the egress CA, before any proxy starts
    // (the proxy container gets them in its environment). A route whose secret
    // cannot be read stops the daemon here, naming the route.
    let intercept = intercept::init(&cfg)?;

    let kube = match caps.vm && cfg.on_kubernetes() {
        true => Some(Arc::new(backend::kubernetes::Kubernetes::new(cfg.clone())?)),
        false => None,
    };

    if let Some(k) = &kube {
        tokio::select! {
            _ = k.take_lease() => {}
            _ = terminate() => return Ok(()),
        }
        let k = k.clone();
        tokio::spawn(async move {
            let holder = k.keep_lease().await;
            tracing::error!(holder, "another worker took this host id's lease; stopping without a cleanup");
            std::process::exit(1);
        });
    }

    // The persisted sandbox table, read before anything sweeps: it is the only
    // Read before any sweep: it says which jails, archives, claims and /30 slots have an owner.
    let (records, complete) = livetable::load_all(&cfg);
    if let (Some(k), false) = (&kube, complete) {
        tracing::error!(
            dir = %livetable::dir(&cfg).display(),
            "not every sandbox record is readable; no volume claim is swept until a start that reads them all",
        );
        k.records_missing.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let claims = match &kube {
        Some(k) => k.claims(&records).await?,
        None => Default::default(),
    };
    let (adopt, gone) = livetable::plan(
        &cfg,
        records,
        |p| caps.remote && p.exists(),
        |id| claims.contains(&backend::kubernetes::pod_name(id)),
    );
    if let Some(k) = &kube {
        k.hold(&adopt);
        k.reconcile_pods().await?;
    }

    // The pooled backend: one of them, chosen by which container/VM tier the
    // host serves. `caps` already made them exclusive (D25: remote wins over vm),
    // so this is a lookup, not a preference. The native tier has no pool.
    let pooled: Arc<dyn backend::Backend> = if let Some(k) = &kube {
        k.clone()
    } else if caps.vm {
        let p = backend::podman::Podman::new(cfg.clone())?;
        // Idempotent: the internal network plus the egress proxy container.
        p.ensure_infra().await?;
        Arc::new(p)
    } else {
        #[cfg(target_os = "linux")]
        {
            if caps.remote {
                Arc::new(backend::firecracker::Firecracker::new(cfg.clone(), &adopt)?)
            } else {
                Arc::new(backend::Unavailable)
            }
        }
        #[cfg(not(target_os = "linux"))]
        Arc::new(backend::Unavailable)
    };

    let policy =
        pool::Policy { base: cfg.pool_size, recent_secs: cfg.pool_recent_secs, recent_max: cfg.pool_recent_max };
    let pool = pool::Pool::new(pooled.clone(), policy, bus.clone(), cfg.host_id.clone(), cfg.default_limits());
    let mut state = api::AppState::new(cfg.clone(), pool, bus.clone(), caps);
    // A build the previous run was killed in the middle of left a work tree and
    // an export container behind; neither has an owner now.
    snapshots::sweep_builds(&cfg);
    state.pool.load_warm(state.snapshots.warm_targets().await).await;
    state.tls_fingerprint = tls.as_ref().map(|t| t.fingerprint.clone()).unwrap_or_default();
    state.host_caps = doctor::host_caps(&cfg, &checks);

    // Before any pod exists: start the egress proxy and prove that NetworkPolicy holds.
    if let Some(k) = &kube {
        spawn_proxy(&state, tls.as_ref(), intercept.clone(), k.own_addresses().await?, Some(k.pods.clone()));
        let canary = tokio::net::TcpListener::bind(("0.0.0.0", backend::kubernetes::CANARY_PORT)).await?;
        tokio::spawn(async move { axum::serve(canary, axum::Router::new().fallback(|| async { "canary" })).await });
        k.probe_network().await?;
    }

    if caps.native {
        // Anything a previous run left behind is killed before we start, so a
        // crashed daemon cannot leak a process group into the next session.
        let n = backend::native::sweep_leftovers(&cfg.scratch_dir);
        if n > 0 {
            tracing::warn!(groups = n, "killed process groups left by a previous run");
        }
        let native = Arc::new(backend::native::Native::new(cfg.clone(), bus.clone())?);
        sblog::spawn(native.reg.clone());
        state.native = Some(native);
    }

    state.metrics.spawn(bus.clone());
    events::spawn_egress_rules(bus.clone(), cfg.host_id.clone());
    api::spawn_reaper(state.clone());
    api::spawn_usage(state.clone());

    // A microVM pool is not tied to a workspace, so it can be warm before the
    // first request — but v4 captures `base`'s memory first, so the pool fills
    // with restores rather than with boots.
    if !pooled.pool_by_workspace() {
        let st = state.clone();
        tokio::spawn(async move {
            snapshots::ensure_base_memory(&st).await;
            scan::ensure_base(&st).await;
            let dir = st.snapshots.dir_of(snapshots::BASE);
            let snap = crate::snapshots::has_memory(&dir).then_some(backend::SnapshotRef { dir });
            st.pool.spawn_refill(snapshots::BASE.into(), String::new(), String::new(), snap);
            if st.pool.backend().name() == "kubernetes" {
                for t in st.snapshots.list().await {
                    if t.name != snapshots::BASE && t.state == proto::SnapshotState::Active {
                        let image = st.pool.backend().template_image(&t);
                        st.pool.spawn_refill(t.name, String::new(), image, None);
                    }
                }
            }
        });
    }
    // v5.2: a container pool fills per workspace, so nothing waits on this scan.
    if pooled.name() == "podman" {
        let st = state.clone();
        tokio::spawn(async move { scan::ensure_base(&st).await });
    }

    let http = events::http_client_with(tls::client_config(&cfg.ca_file)?);
    events::spawn_flusher(cfg.clone(), bus.clone(), http.clone(), state.metrics.clone());

    // Startup reconciliation of the persisted table, after the flusher so the
    // events reach the control plane and before the registrar so the first
    // heartbeat already lists what came back.
    //
    // A record with nothing behind it any more: the sweep has taken its files,
    // so say why it is gone rather than leaving the control plane to infer it
    // from the next heartbeat's silence.
    for rec in &gone {
        if kube.as_ref().is_some_and(|k| k.holds(&rec.id)) {
            continue;
        }
        state.forget(&rec.id);
        state.emit(
            &rec.id,
            &events::Corr::default(),
            proto::EventType::SandboxDestroyed,
            serde_json::json!({"reason": "daemon_restart"}),
        );
    }
    let (mut stopped, mut archived) = (0, 0);
    for rec in &adopt {
        if !state.adopt(rec, pooled.clone()).await {
            state.forget(&rec.id);
            continue;
        }
        match rec.state {
            proto::SandboxState::Archived => archived += 1,
            _ => stopped += 1,
        }
    }
    if stopped + archived > 0 {
        tracing::info!(stopped, archived, "re-adopted {stopped} stopped and {archived} archived sandboxes");
    }

    // v4d: the ones the previous shutdown stopped only because it was going down
    // come back running, before the registrar so the first heartbeat already
    // says `ready`. Concurrent, and bounded by the backend's own restore waits.
    // (An id whose adoption failed above is simply not live, which `resume_parked` skips.)
    let parked: Vec<String> = adopt.iter().filter(|r| r.resume_on_start).map(|r| r.id.clone()).collect();
    if !parked.is_empty() {
        let st = state.clone();
        let resume = tokio::spawn(async move {
            let n = api::resume_parked(&st, &parked).await;
            tracing::info!(resumed = n, "resumed {n} parked sandboxes");
        });
        // A pod can wait minutes, so later resumes run behind the API.
        let wait = if kube.is_some() { std::time::Duration::from_secs(30) } else { std::time::Duration::MAX };
        let _ = tokio::time::timeout(wait, resume).await;
    }

    events::spawn_registrar(cfg.clone(), http, state.clone());

    // The Firecracker backend has no proxy container to run for it.
    #[cfg(target_os = "linux")]
    if caps.remote && !caps.vm {
        spawn_proxy(&state, tls.as_ref(), intercept, Vec::new(), None);
    }

    tracing::info!(
        listen = %cfg.listen, host_id = %cfg.host_id, url = %cfg.public_base(),
        tls = cfg.tls, "qafas listening",
    );
    let app = api::router(state.clone());
    let tunnel = tunnel::spawn(&cfg, app.clone(), state.metrics.tunnel.clone(), terminate())?;
    match tls {
        Some(t) => {
            let rustls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem(t.cert_pem, t.key_pem).await?;
            let handle = axum_server::Handle::new();
            tokio::spawn({
                let (handle, state, kube) = (handle.clone(), state.clone(), kube.clone());
                async move {
                    terminate().await;
                    let since = std::time::Instant::now();
                    tracing::info!("shutting down; parking or destroying sandboxes");
                    api::shutdown(&state).await;
                    if let Some(k) = &kube {
                        k.release_lease().await;
                    }
                    // The flusher posts once a second: give the park/destroy
                    // events one tick to reach the control plane before exit.
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    handle.graceful_shutdown(Some(connection_grace(since.elapsed())));
                }
            });
            // With connect info: `/metrics` is open to a loopback peer only (§3 v4).
            // TCP_NODELAY on both listeners, as on the guest agent's: replies stream
            // through here in several writes.
            let tls = axum_server::tls_rustls::RustlsAcceptor::new(rustls_cfg).acceptor(Tuned);
            axum_server::bind(cfg.listen)
                .acceptor(tls)
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
        None => {
            use axum::serve::ListenerExt;
            let listener = tokio::net::TcpListener::bind(cfg.listen).await?.tap_io(|tcp| {
                tune(tcp);
            });
            let (grace_tx, grace_rx) = tokio::sync::oneshot::channel();
            let serve = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move {
                    terminate().await;
                    let since = std::time::Instant::now();
                    tracing::info!("shutting down; parking or destroying sandboxes");
                    api::shutdown(&state).await;
                    if let Some(k) = &kube {
                        k.release_lease().await;
                    }
                    // The flusher posts once a second: give the park/destroy
                    // events one tick to reach the control plane before exit.
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    let _ = grace_tx.send(connection_grace(since.elapsed()));
                });
            until_drained(std::future::IntoFuture::into_future(serve), grace_rx).await?;
        }
    }
    if let Some(t) = tunnel {
        let _ = tokio::time::timeout(connection_grace(SHUTDOWN_CAP), t).await;
    }
    Ok(())
}

/// Keepalive ends dead client connections, which else keep a sandbox awake.
fn tune(tcp: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    const IDLE: libc::c_int = libc::TCP_KEEPALIVE;
    #[cfg(not(target_os = "macos"))]
    const IDLE: libc::c_int = libc::TCP_KEEPIDLE;
    let _ = tcp.set_nodelay(true);
    for (level, name, value) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, IDLE, 30),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3),
    ] {
        let value: libc::c_int = value;
        let len = std::mem::size_of_val(&value) as libc::socklen_t;
        unsafe { libc::setsockopt(tcp.as_raw_fd(), level, name, std::ptr::from_ref(&value).cast(), len) };
    }
}

#[derive(Clone)]
struct Tuned;

impl<S> axum_server::accept::Accept<tokio::net::TcpStream, S> for Tuned {
    type Stream = tokio::net::TcpStream;
    type Service = S;
    type Future = std::future::Ready<std::io::Result<(Self::Stream, S)>>;

    fn accept(&self, tcp: Self::Stream, service: S) -> Self::Future {
        tune(&tcp);
        std::future::ready(Ok((tcp, service)))
    }
}

fn spawn_proxy(
    state: &api::AppState,
    tls: Option<&tls::Tls>,
    intercept: Option<Arc<intercept::Intercept>>,
    deny: Vec<std::net::IpAddr>,
    pods: Option<Arc<proxy::Pods>>,
) {
    let cfg = &state.cfg;
    let (policy, token, host_id) = (cfg.policy.clone(), cfg.token.clone(), cfg.host_id.clone());
    let sink = format!("{}://127.0.0.1:{}/internal/events", cfg.scheme(), cfg.listen.port());
    let sink_ca = tls.map(|t| t.cert_pem.clone());
    let peer = Some(state.peer_lookup());
    tokio::spawn(async move {
        let listen = SocketAddr::from(([0, 0, 0, 0], proto::EGRESS_PROXY_PORT));
        if let Err(e) =
            proxy::run(listen, &policy, Some(sink), sink_ca, token, host_id, peer, intercept, deny, pods).await
        {
            tracing::error!(error = %e, "in-process egress proxy died");
        }
    });
}

/// The longest the daemon takes to exit after SIGTERM, whatever is still
/// connected: an event stream or a long exec never ends by itself, and
/// systemd's `TimeoutStopSec` is 60. Sandbox parking has its own budget
/// (`api::PARK_BUDGET_SECS`, protocol §3a) and is not cut by this; what this
/// bounds is the wait for connections once the sandboxes are dealt with.
///
/// ponytail: one fixed number. Upgrade: derive it from `TimeoutStopSec` in
/// the unit, or make it a setting if an operator runs a slower stop.
const SHUTDOWN_CAP: std::time::Duration = std::time::Duration::from_secs(30);

/// What open connections get after the sandboxes are parked or destroyed: what
/// is left of `SHUTDOWN_CAP`, and never less than 2 s (so a long park does not
/// cut a request that is a moment from done).
fn connection_grace(since_sigterm: std::time::Duration) -> std::time::Duration {
    SHUTDOWN_CAP.saturating_sub(since_sigterm).max(std::time::Duration::from_secs(2))
}

/// Runs `serve` (which finishes by itself once its connections have drained
/// after the shutdown signal) but gives up on it `grace` after `grace_rx`
/// delivers it: the hold the daemon used to have on one connection that never
/// closes.
async fn until_drained<F>(
    serve: F,
    grace_rx: tokio::sync::oneshot::Receiver<std::time::Duration>,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    tokio::select! {
        r = serve => r,
        _ = async {
            match grace_rx.await {
                Ok(grace) => tokio::time::sleep(grace).await,
                Err(_) => std::future::pending::<()>().await,
            }
        } => {
            tracing::warn!("connections still open at the shutdown bound; exiting anyway");
            Ok(())
        }
    }
}

/// SIGTERM matters as much as SIGINT: it is how launchd and systemd stop us, and
/// an unhandled one orphans every container and process group we own.
async fn terminate() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    /// Exit is bounded: what is left of 30 s after SIGTERM, but a late start of
    /// the drain still gets 2 s.
    #[test]
    fn connections_get_what_is_left_of_the_shutdown_cap_and_at_least_two_seconds() {
        assert_eq!(super::connection_grace(Duration::from_secs(3)), Duration::from_secs(27));
        assert_eq!(super::connection_grace(Duration::from_secs(29)), Duration::from_secs(2));
        assert_eq!(super::connection_grace(Duration::from_secs(45)), Duration::from_secs(2), "a long park");
    }

    /// An open connection that never closes (an event stream, a long exec) held
    /// the non-TLS daemon until systemd killed it. The wait ends at the grace.
    #[tokio::test]
    async fn a_connection_that_never_closes_does_not_hold_the_exit() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Duration::from_millis(100)).unwrap();
        let t = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), super::until_drained(std::future::pending(), rx))
            .await
            .expect("held by a connection that never closes")
            .unwrap();
        assert!(t.elapsed() >= Duration::from_millis(100) && t.elapsed() < Duration::from_secs(2));

        // Connections that do drain end it at once, with their own result.
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let t = Instant::now();
        super::until_drained(async { Ok(()) }, rx).await.unwrap();
        assert!(t.elapsed() < Duration::from_millis(500));

        // Before the signal there is no bound at all: the grace clock starts with it.
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = tx.send(Duration::from_secs(60));
        });
        let r =
            tokio::time::timeout(Duration::from_millis(200), super::until_drained(std::future::pending(), rx)).await;
        assert!(r.is_err(), "no grace delivered yet, so no deadline");
    }
}
