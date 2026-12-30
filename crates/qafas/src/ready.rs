use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use http_body_util::Full;

/// ponytail: plain HTTP, so it fails under `SBX_TLS`; upgrade: pin the daemon certificate.
pub async fn check(port: u16) -> anyhow::Result<()> {
    let url = format!("http://127.0.0.1:{port}/healthz");
    let req = hyper::Request::get(&url).body(Full::new(Bytes::new()))?;
    let resp = tokio::time::timeout(Duration::from_secs(2), crate::events::http_client().request(req))
        .await
        .with_context(|| format!("{url} did not answer within 2 s"))?
        .with_context(|| url.clone())?;
    anyhow::ensure!(resp.status() == hyper::StatusCode::OK, "{url} answered {}", resp.status());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn only_a_200_from_healthz_is_ready() {
        let serve = |code: StatusCode| async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let app = axum::Router::new().route("/healthz", axum::routing::get(move || async move { code }));
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            port
        };
        check(serve(StatusCode::OK).await).await.unwrap();
        let e = check(serve(StatusCode::SERVICE_UNAVAILABLE).await).await.unwrap_err().to_string();
        assert!(e.contains("503"), "{e}");

        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let t = std::time::Instant::now();
        assert!(check(port).await.unwrap_err().to_string().contains("within 2 s"));
        assert!(t.elapsed() < Duration::from_secs(4));
        drop(silent);
        assert!(check(port).await.is_err(), "nothing listens");
    }
}
