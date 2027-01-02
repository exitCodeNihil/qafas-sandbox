# qafas-sandbox (Rust)

Async Rust client for [Qafas Sandbox](https://github.com/exitCodeNihil/qafas-sandbox). tokio, hyper and rustls (no OpenSSL, no reqwest); streaming exec, session logs and live events are built in. The wire types are the daemon's own `proto` crate, re-exported.

## Install

Needs Rust 1.89.

```toml
[dependencies]
qafas-sandbox = "0.3.2"  # x-release-please-version
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

It pulls in `qafas-proto`, the wire types it shares with the daemon. Offline, from a source checkout: `qafas-sandbox = { path = "path/to/sdk/rust" }`.

Import as `qafas_sandbox`.

## Quick start

```rust
use qafas_sandbox::{AcquireOptions, ExecOptions, Sandbox};

#[tokio::main]
async fn main() -> qafas_sandbox::Result<()> {
    // No cwd: the sandbox gets its own /home/agent and nothing is uploaded implicitly.
    let sb = Sandbox::create(
        Some("http://127.0.0.1:7800"),
        None,
        Some("my-session"),
        AcquireOptions::new().runtime("docker"),
    )
    .await?;
    let outcome = async {
        sb.upload("./fixtures", &format!("{}/fixtures", sb.workspace_path), false).await?;
        let result = sb.exec_buffered("pytest -q", &ExecOptions::default()).await?;
        println!("{} {}", result.stdout, result.exit);
        sb.download(&format!("{}/fixtures/report.json", sb.workspace_path), "./report.json", false).await
    }
    .await;
    sb.destroy().await?; // there is no destroy-on-drop: call it, also on the error path
    outcome
}
```

- `runtime` is `"process" | "docker" | "firecracker"` (the wire's `native | vm | remote`, which `.isolation()` also takes). Omit it and the control plane picks, Firecracker first.
- Pass a `cwd` as the second argument to start from a local directory: it is mounted at the same path, or tarred and uploaded when the create reply says `workspace_mode: "upload"` (`remote`, Kubernetes; an older worker without the field: `remote` only), unless `.upload_workspace(false)`.
- `.host_id(..)` picks the host (cluster) to run on, through the control plane.
- Downloading a directory checks the archive first. Under `.git` it writes only history (objects, refs, logs, HEAD, index); `sb.allow_git_config = true` trusts the sandbox's `.git` and writes all of it. It keeps a local file that differs when the upload would leave that path out (the default ignore rules and the destination's `.sbxignore`); `sb.overwrite_ignored = true` replaces it. Links that point outside are skipped. What is skipped is logged.

## Connecting

Point the client at the control plane (`:7800`), which places the sandbox and hands back the worker to use, or directly at one worker (`:7700`).

| variable | |
|---|---|
| `SANDBOX_URL` | the default URL |
| `SBX_API_KEY` | an API key from the dashboard, for the control plane (preferred) |
| `SBX_ADMIN_TOKEN` | the control plane's admin token, when there is no key |
| `SBX_TOKEN` | a worker's own token, when talking to a worker directly |
| `SBX_CA_FILE` | a CA (PEM) for an `https://` control plane or worker on an internal CA: it is trusted for https and wss on top of the system roots |

## Common operations

| task | call |
|---|---|
| run a command, wait for the result (one request) | `sb.exec_buffered(cmd, &opts)` |
| stream output over WebSocket | `sb.exec(cmd, &opts)`, or `sb.exec_with(cmd, &opts, \|chunk, stream\| ...)` |
| files | `read_file`, `write_file`, `listdir`, `stat`, `mkdir`, `upload`, `download` |
| shell sessions | `sb.create_session(...)`, then `exec`, `exec_async`, `logs`, `input`, `delete` on the session |
| lifecycle and sleep/wake | `stop`, `start`, `pause`, `resume`, `archive`, `info`, `destroy` |
| live events | `sb.events()` |
| preview URL | `sb.preview(port, None)` |
| browser (CDP) | `sb.cdp_url()` |
| snapshots | `snapshots(url, token)`, with the `Image` Dockerfile builder |

`events()` returns a `Stream` of `Result<Event>` for the sandbox; dropping it closes the connection.

## Errors

Errors are one `Error` enum: `Http { status, body }` (displayed as `HTTP <status>: <server text>`), `NotFound` for a missing file, and a few more.

## Tests and examples

```bash
cargo test -p qafas-sandbox              # unit tests always run; tests/live.rs needs a worker (below) and skips without one
SANDBOX_URL=http://127.0.0.1:7700 SBX_TOKEN=dev cargo test -p qafas-sandbox --test live -- --nocapture
cargo run -p qafas-sandbox --example run_command
cargo run -p qafas-sandbox --example agent_loop   # SBX_CWD= (empty) sends no workspace; the default is the current directory
```

## Links

- [Qafas Sandbox](https://github.com/exitCodeNihil/qafas-sandbox#readme): what it is and how to run it.
- [Wire protocol](https://github.com/exitCodeNihil/qafas-sandbox/blob/main/docs/protocol.md) (`docs/protocol.md`): the types mirror it.
