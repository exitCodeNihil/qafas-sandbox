//! The outbound tunnel: parked streams on which the control plane opens connections to this API.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use bytes::Bytes;
use http_body_util::Full;
use hyper::upgrade::Upgraded;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::events::HttpClient;

const PROTOCOL: &str = "qafas-tunnel/1";
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

struct Timing {
    park_min: Duration,
    park_spread: Duration,
    retry_min: Duration,
    retry_max: Duration,
    refused: Duration,
}

const TIMING: Timing = Timing {
    park_min: Duration::from_secs(25),
    park_spread: Duration::from_secs(10),
    retry_min: Duration::from_secs(1),
    retry_max: Duration::from_secs(10),
    refused: crate::join::REFUSED_RETRY,
};

struct Tunnel {
    cfg: Arc<Config>,
    http: HttpClient,
    app: Router,
    timing: Timing,
}

enum Parked {
    Go(TokioIo<Upgraded>),
    Rotate,
    Refused(u16),
}

/// Runs until `stop` resolves and open requests end; `None` when not configured.
pub fn spawn(
    cfg: &Arc<Config>,
    app: Router,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<Option<JoinHandle<()>>> {
    if !cfg.tunnel {
        return Ok(None);
    }
    if cfg.cp_url.is_none() {
        tracing::error!("SBX_TUNNEL is on but SBX_CP_URL is not set; this host is reachable on loopback only");
        return Ok(None);
    }
    Ok(Some(tokio::spawn(run(Tunnel { http: client(&cfg.ca_file)?, cfg: cfg.clone(), app, timing: TIMING }, stop))))
}

fn client(ca_file: &str) -> anyhow::Result<HttpClient> {
    let mut tcp = HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_connect_timeout(Some(DIAL_TIMEOUT));
    // Keepalive ends a used stream whose control plane vanished without a FIN.
    tcp.set_keepalive(Some(Duration::from_secs(30)));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(crate::tls::client_config(ca_file)?)
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp);
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

async fn run(t: Tunnel, stop: impl Future<Output = ()>) {
    let t = Arc::new(t);
    let (tx, rx) = watch::channel(false);
    for _ in 0..t.cfg.tunnel_idle.max(1) {
        tokio::spawn(slot(t.clone(), rx.clone()));
    }
    drop(rx);
    stop.await;
    tx.send_replace(true);
    // Every slot and every served connection holds a receiver.
    tx.closed().await;
}

/// Replaces its parked stream when it is used, old or broken.
async fn slot(t: Arc<Tunnel>, mut stop: watch::Receiver<bool>) {
    let mut fails = 0u32;
    loop {
        let parked = tokio::select! {
            p = t.park() => p,
            _ = stopped(&mut stop) => return,
        };
        let wait = match parked {
            Ok(Parked::Go(io)) => {
                fails = 0;
                tokio::spawn(serve(io, t.app.clone(), stop.clone()));
                continue;
            }
            Ok(Parked::Rotate) => {
                fails = 0;
                continue;
            }
            Ok(Parked::Refused(status)) => {
                if !crate::join::removed(&t.cfg, status) {
                    tracing::warn!(status, "tunnel refused by the control plane");
                }
                t.timing.refused
            }
            Err(e) => {
                let wait = (t.timing.retry_min * (1 << fails.min(4))).min(t.timing.retry_max);
                if fails == 0 {
                    tracing::warn!(error = format!("{e:#}"), "tunnel stream lost; retrying");
                }
                fails += 1;
                wait
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stopped(&mut stop) => return,
        }
    }
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

impl Tunnel {
    async fn park(&self) -> anyhow::Result<Parked> {
        let cp = self.cfg.cp_url.as_deref().unwrap_or_default();
        let req = hyper::Request::get(format!("{cp}/api/hosts/{}/tunnel", self.cfg.host_id))
            .header("authorization", format!("Bearer {}", self.cfg.host_token))
            .header("connection", "Upgrade")
            .header("upgrade", PROTOCOL)
            .body(Full::new(Bytes::new()))?;
        let resp = tokio::time::timeout(DIAL_TIMEOUT, self.http.request(req)).await??;
        match resp.status().as_u16() {
            101 => {}
            s @ (401 | 403) => return Ok(Parked::Refused(s)),
            s => anyhow::bail!("the control plane answered {s} to the tunnel request"),
        }
        let mut io = TokioIo::new(hyper::upgrade::on(resp).await?);

        let mut go = [0u8; 3];
        match tokio::time::timeout(self.park_time(), io.read_exact(&mut go)).await {
            Err(_) => return Ok(Parked::Rotate),
            Ok(r) => r?,
        };
        anyhow::ensure!(&go == b"GO\n", "unexpected bytes on a parked tunnel stream");
        io.write_all(b"OK\n").await?;
        io.flush().await?;
        Ok(Parked::Go(io))
    }

    fn park_time(&self) -> Duration {
        let mut b = [0u8; 2];
        agent_core::os_random(&mut b);
        self.timing.park_min + self.timing.park_spread * u32::from(u16::from_le_bytes(b)) / u32::from(u16::MAX)
    }
}

async fn serve(io: TokioIo<Upgraded>, app: Router, mut stop: watch::Receiver<bool>) {
    let conn = hyper::server::conn::http1::Builder::new()
        .serve_connection(io.into_inner(), TowerToHyperService::new(app))
        .with_upgrades();
    let mut conn = std::pin::pin!(conn);
    let r = tokio::select! {
        r = conn.as_mut() => r,
        _ = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(e) = r {
        tracing::debug!(error = %e, "tunnel connection ended");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::AppState;
    use crate::config::FileConfig;
    use http_body_util::{BodyExt, Empty};
    use std::time::Instant;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
    impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
    type Stream = Box<dyn Io>;

    struct Cp {
        listener: TcpListener,
        tls: Option<tokio_rustls::TlsAcceptor>,
        state: AppState,
        stop: Option<oneshot::Sender<()>>,
        done: JoinHandle<()>,
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn quick() -> Timing {
        Timing {
            park_min: Duration::from_secs(60),
            park_spread: ms(0),
            retry_min: ms(100),
            retry_max: ms(400),
            refused: ms(300),
        }
    }

    async fn start(tag: &str, idle: u32, timing: Timing, tls: bool) -> Cp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut c = Config::resolve(FileConfig::default());
        let dir = std::env::temp_dir().join(format!("sbx-tunnel-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        c.state_dir = dir.display().to_string();
        c.host_id = "east".into();
        c.host_token = "qht_1".into();
        c.token = "adm".into();
        (c.tunnel, c.tunnel_idle) = (true, idle);
        let tls = tls.then(|| {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let ca = dir.join("ca.pem");
            std::fs::write(&ca, ck.cert.pem()).unwrap();
            c.ca_file = ca.display().to_string();
            let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
            let sc = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![ck.cert.der().clone()], key)
                .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(sc))
        });
        c.cp_url = Some(format!("{}://localhost:{port}", if tls.is_some() { "https" } else { "http" }));
        let cfg = Arc::new(c);
        let bus = crate::events::bus();
        let policy = crate::pool::Policy { base: 0, recent_secs: 0, recent_max: 0 };
        let pool = crate::pool::Pool::new(
            Arc::new(crate::backend::Unavailable),
            policy,
            bus.clone(),
            "east".into(),
            cfg.default_limits(),
        );
        let state = AppState::new(cfg.clone(), pool, bus, Default::default());
        let (stop, rx) = oneshot::channel::<()>();
        let t = Tunnel { http: client(&cfg.ca_file).unwrap(), cfg, app: crate::api::router(state.clone()), timing };
        let done = tokio::spawn(run(t, async move {
            let _ = rx.await;
        }));
        Cp { listener, tls, state, stop: Some(stop), done }
    }

    impl Cp {
        async fn accept(&self) -> (Stream, String) {
            let (tcp, _) =
                tokio::time::timeout(Duration::from_secs(5), self.listener.accept()).await.expect("no dial").unwrap();
            let mut s: Stream = match &self.tls {
                Some(a) => Box::new(a.accept(tcp).await.unwrap()),
                None => Box::new(tcp),
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            (s, String::from_utf8(head).unwrap().to_ascii_lowercase())
        }

        async fn parked(&self) -> Stream {
            let (mut s, head) = self.accept().await;
            assert!(head.starts_with("get /api/hosts/east/tunnel http/1.1\r\n"), "{head}");
            for h in ["authorization: bearer qht_1", "connection: upgrade", "upgrade: qafas-tunnel/1"] {
                assert!(head.contains(h), "{h} missing in {head}");
            }
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: qafas-tunnel/1\r\n\r\n")
                .await
                .unwrap();
            s.flush().await.unwrap();
            s
        }

        async fn used(&self) -> Stream {
            let mut s = self.parked().await;
            s.write_all(b"GO\n").await.unwrap();
            s.flush().await.unwrap();
            let mut ok = [0u8; 3];
            tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut ok)).await.expect("no OK").unwrap();
            assert_eq!(&ok, b"OK\n");
            s
        }

        async fn refusals(&self, status: &str, window: Duration) -> usize {
            let (end, mut n) = (Instant::now() + window, 0);
            while let Ok((mut s, _)) = tokio::time::timeout_at(end.into(), self.accept()).await {
                let reply = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                s.write_all(reply.as_bytes()).await.unwrap();
                n += 1;
            }
            n
        }
    }

    async fn closes(s: &mut Stream) {
        let r = tokio::time::timeout(Duration::from_secs(5), s.read_u8()).await.expect("still open");
        assert!(r.is_err(), "bytes on a stream that should have closed");
    }

    async fn serves_the_api(cp: &Cp) {
        let io = TokioIo::new(cp.used().await);
        let (mut send, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        for (path, bearer, want) in
            [("/healthz", "", 200), ("/pool", "", 401), ("/pool", "adm", 200), ("/metrics", "", 401)]
        {
            send.ready().await.unwrap();
            let req = hyper::Request::get(path)
                .header("host", "east")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = send.send_request(req).await.unwrap();
            assert_eq!(resp.status(), want, "{path} with {bearer:?}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(path != "/healthz" || String::from_utf8_lossy(&body).contains("host_id"));
        }

        let url = "ws://east/events/ws?token=adm";
        let (mut ws, resp) = tokio_tungstenite::client_async(url, cp.used().await).await.unwrap();
        assert_eq!(resp.status(), 101);
        let corr = crate::events::Corr::default();
        let got = async {
            loop {
                cp.state.emit("sbx_1", &corr, proto::EventType::Error, serde_json::json!({"msg": "hello"}));
                if let Ok(m) = tokio::time::timeout(ms(100), futures_util::StreamExt::next(&mut ws)).await {
                    return m.unwrap().unwrap().into_text().unwrap().to_string();
                }
            }
        };
        assert!(tokio::time::timeout(Duration::from_secs(5), got).await.unwrap().contains("hello"));
    }

    #[tokio::test]
    async fn a_used_stream_serves_the_api_and_is_replaced() {
        let cp = start("api", 1, quick(), false).await;
        // With one idle stream, each later accept is a replacement after `GO`.
        serves_the_api(&cp).await;
        cp.parked().await;
    }

    #[tokio::test]
    async fn the_tunnel_works_over_https() {
        let cp = start("tls", 2, quick(), true).await;
        serves_the_api(&cp).await;
    }

    #[tokio::test]
    async fn it_parks_as_many_as_asked_and_no_more() {
        let cp = start("idle", 3, quick(), false).await;
        let _held = (cp.parked().await, cp.parked().await, cp.parked().await);
        assert!(tokio::time::timeout(ms(400), cp.listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn an_idle_stream_is_rotated() {
        let cp = start("rotate", 1, Timing { park_min: ms(200), park_spread: ms(100), ..quick() }, false).await;
        let mut s = cp.parked().await;
        let t = Instant::now();
        closes(&mut s).await;
        assert!(t.elapsed() >= ms(150), "closed after {:?}", t.elapsed());
        cp.parked().await;
    }

    #[test]
    fn a_stream_is_parked_for_25_to_35_seconds() {
        let cfg = Arc::new(Config::resolve(FileConfig::default()));
        let t = Tunnel { http: crate::events::http_client(), cfg, app: Router::new(), timing: TIMING };
        let times: Vec<_> = (0..200).map(|_| t.park_time().as_secs_f64()).collect();
        assert!(times.iter().all(|s| (25.0..=35.0).contains(s)), "{times:?}");
        assert!(times.iter().any(|s| *s < 28.0) && times.iter().any(|s| *s > 32.0), "spread out");
    }

    #[tokio::test]
    async fn a_refusal_and_a_failure_back_off() {
        // Retries at 0, 300, 600 and 900 ms.
        let n = start("401", 1, quick(), false).await.refusals("401 Unauthorized", ms(1000)).await;
        assert!((2..=4).contains(&n), "{n} dials");
        // Retries at 0, 100, 300 and 700 ms, then every 400 ms.
        let n = start("500", 1, quick(), false).await.refusals("500 Internal Server Error", ms(1000)).await;
        assert!((2..=4).contains(&n), "{n} dials");
    }

    #[tokio::test]
    async fn shutdown_closes_every_stream_and_ends() {
        let mut cp = start("stop", 1, quick(), false).await;
        let mut used = cp.used().await;
        let mut parked = cp.parked().await;
        cp.stop.take().unwrap().send(()).unwrap();
        closes(&mut parked).await;
        closes(&mut used).await;
        tokio::time::timeout(Duration::from_secs(5), &mut cp.done).await.expect("still running").unwrap();
    }
}
