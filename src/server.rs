use crate::{snapshot, Action, Target};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::{
    fs,
    io::{Read, Write},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    sync::{Notify, Semaphore},
};
static PIPE: Mutex<()> = Mutex::new(());
fn admin(source: &str) -> Result<Value> {
    let _guard = PIPE
        .lock()
        .map_err(|_| anyhow::anyhow!("Collector unavailable"))?;
    writeln!(std::io::stdout(), "{source}")?;
    std::io::stdout().flush()?;
    let mut line = String::new();
    ensure!(
        std::io::stdin().read_line(&mut line)? > 0,
        "Collector disconnected. Restart UNI."
    );
    let mut response: Value = serde_json::from_str(&line)?;
    if let Some(err) = response["error"].as_str() {
        anyhow::bail!("{err}")
    }
    Ok(response["data"].take())
}

struct Session {
    authority: String,
    authorization: String,
    started: Instant,
    workers: Arc<Semaphore>,
    shutdown: Arc<Notify>,
    elevated: bool,
}

fn traffic(started: Instant) -> Result<Value> {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in fs::read_to_string("/proc/net/dev")?.lines().skip(2) {
        let (name, rest) = line.rsplit_once(':').context("invalid device row")?;
        if name.trim() == "lo" {
            continue;
        }
        let mut values = rest.split_whitespace();
        rx = rx.saturating_add(values.next().context("missing RX")?.parse()?);
        tx = tx.saturating_add(values.nth(7).context("missing TX")?.parse()?);
    }
    Ok(json!([started.elapsed().as_secs_f64(), rx, tx]))
}

fn asset(mime: &str, text: &'static str) -> Response {
    ([(header::CONTENT_TYPE, mime.to_owned())], Body::from(text)).into_response()
}

async fn dispatch(session: Arc<Session>, req: Request) -> Response {
    if req.headers().get(header::HOST).map(|v| v.as_bytes()) != Some(session.authority.as_bytes()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.method() != axum::http::Method::GET && req.uri().path() != "/api/stop" {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = req.uri().path();
    match path {
        "/" => return asset("text/html; charset=utf-8", include_str!("../index.html")),
        "/style.css" => return asset("text/css; charset=utf-8", include_str!("../style.css")),
        "/firewall.js" => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("../firewall.js"),
            )
        }
        "/app.js" => return asset("text/javascript; charset=utf-8", include_str!("../app.js")),
        _ if !path.starts_with("/api/") => return StatusCode::NOT_FOUND.into_response(),
        _ => {}
    }
    let supplied = req
        .headers()
        .get(header::AUTHORIZATION)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if !bool::from(supplied.ct_eq(session.authorization.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if path == "/api/stop" {
        if req.method() != axum::http::Method::POST {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        session.shutdown.notify_one();
        return Json(json!({"stopping":true})).into_response();
    }
    let source = path[5..].to_string();
    let action = match &path[5..] {
        "traffic" => None,
        "inet" => Some(Action::Inet),
        "workloads" => Some(Action::Workloads),
        "unix" => Some(Action::Sockets),
        "dns" => Some(Action::Dns {
            lookup: None,
            record: None,
        }),
        "interfaces" => Some(Action::Interfaces),
        "routes" => Some(Action::Routes),
        "security" => Some(Action::Security),
        "diagnose" => Some(Action::Diagnose {
            target: Target::Host,
        }),
        "dockercheck" => Some(Action::Diagnose {
            target: Target::Docker,
        }),
        "firewall" => Some(Action::Firewall),
        "containers" => Some(Action::Containers),
        "namespaces" => Some(Action::Namespaces),
        "topology" => Some(Action::Topology),
        "vpn" => Some(Action::Vpn),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let Ok(permit) = session.workers.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result=tokio::task::spawn_blocking(move || {
        let _slot=permit;
        let data=match action{
            None=>traffic(session.started),
            Some(_) if session.elevated && matches!(source.as_str(),"inet"|"workloads"|"unix"|"firewall"|"namespaces"|"security"|"topology"|"dockercheck")=>admin(&source),
            Some(a)=>snapshot(&a).map(Value::Array),
        };
        match data{
            Ok(rows)=>Json(json!({"data":rows,"at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),
                "host":crate::hostname(),"elevated":session.elevated})).into_response(),
            Err(e)=>Json(json!({"error":e.to_string()})).into_response(),
        }
    }).await;
    result.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle(State(session): State<Arc<Session>>, req: Request) -> Response {
    let mut response = dispatch(session, req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            .parse()
            .unwrap(),
    );
    response
}

pub fn serve(
    port: u16,
    strict_port: bool,
    ssh_target: &str,
    background: bool,
    elevated: bool,
) -> Result<()> {
    ensure!(
        !ssh_target.is_empty()
            && !ssh_target.starts_with('-')
            && ssh_target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@:".contains(&b)),
        "use an SSH alias or user@hostname"
    );
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(2));
    ensure!(
        matches!(uid,Some(v) if v!="0"),
        "Run the dashboard as a regular user without sudo."
    );
    let _lock = crate::desktop::lock("running.lock")?;
    let socket = crate::desktop::runtime()?.join("control");
    if socket.exists() {
        fs::remove_file(&socket)?
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        // Bind directly so another process cannot take the port between check and use.
        let listener = match TcpListener::bind(("127.0.0.1", port)).await {
            Err(err) if port != 0 && !strict_port && err.kind() == std::io::ErrorKind::AddrInUse => {
                let free = TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .context("Cannot allocate a free loopback port")?;
                eprintln!("127.0.0.1:{port} is busy. Using {} instead.", free.local_addr()?);
                free
            }
            result => result.with_context(|| format!("Cannot listen on 127.0.0.1:{port}"))?,
        };
        let port = listener.local_addr()?.port();
        let mut random = [0u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let key = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let authority = format!("127.0.0.1:{port}");
        let shutdown = Arc::new(Notify::new());
        let session = Arc::new(Session {
            shutdown: shutdown.clone(),
            elevated,
            authority: authority.clone(),
            authorization: format!("Bearer {key}"),
            started: Instant::now(),
            workers: Arc::new(Semaphore::new(8)),
        });
        let app = Router::new().fallback(handle).with_state(session);
        if !background {
            println!("Private dashboard: http://{authority}/#{key}");
            println!(
                "UNI on {}  |  Read only  |  Ctrl+C to stop",
                crate::hostname()
            );
            println!("Remote access: run this on your computer, then open the URL above.");
            println!("ssh -N -o ExitOnForwardFailure=yes -L {authority}:{authority} {ssh_target}");
            if ssh_target == "user@server" {
                println!("Replace user@server with your SSH login or alias.")
            }
            println!("Keep the link private. Restarting UNI invalidates it.");
            std::io::stdout().flush()?;
        }
        let control = UnixListener::bind(&socket)?;
        let stop = shutdown.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = control.accept().await {
                let mut buf = [0; 6];
                let Ok(Ok(len)) =
                    tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buf))
                        .await
                else {
                    continue;
                };
                let reply = match &buf[..len] {
                    b"status" => format!(
                        "UNI running on {authority} ({})",
                        if elevated {
                            "administrator collectors"
                        } else {
                            "limited visibility"
                        }
                    ),
                    b"url" => format!("http://{authority}/#{key}"),
                    b"stop" => {
                        let _ = client.write_all(b"Stopping").await;
                        drop(client);
                        stop.notify_one();
                        break;
                    }
                    _ => continue,
                };
                let _ = client.write_all(reply.as_bytes()).await;
            }
        });
        let server = axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.notified().await });
        server.await?;
        let _ = fs::remove_file(socket);
        Ok(())
    })
}
