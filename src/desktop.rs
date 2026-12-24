// One server per login. Control stays on a user-private Unix socket.
use crate::{snapshot, Action};
use anyhow::{bail, ensure, Context, Result};
use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, IsTerminal, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

pub fn uid() -> Result<u32> {
    let s = fs::read_to_string("/proc/self/status")?;
    Ok(s.lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(2))
        .context("Missing UID")?
        .parse()?)
}
pub fn runtime() -> Result<PathBuf> {
    let id = uid()?;
    ensure!(
        id != 0,
        "Start UNI as a regular user. It requests administrator access separately."
    );
    let dir = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_dir())
        .map(|p| p.join("uni"))
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/uni-{id}")));
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == id && meta.mode() & 0o077 == 0,
        "Unsafe runtime directory"
    );
    Ok(dir)
}
pub fn lock(name: &str) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .mode(0o600)
        .write(true)
        .open(runtime()?.join(name))?;
    file.try_lock()
        .context("UNI is already running or starting. Use uni status.")?;
    Ok(file)
}
pub fn control(message: &str) -> Result<Option<String>> {
    let mut stream = match UnixStream::connect(runtime()?.join("control")) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e.into()),
    };
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(message.as_bytes())?;
    let mut text = String::new();
    stream.read_to_string(&mut text)?;
    ensure!(!text.is_empty(), "No response from UNI");
    Ok(Some(text))
}
pub fn manage(message: &str) -> Result<()> {
    match control(message)? {
        None => println!("UNI is stopped."),
        Some(reply) => {
            if message == "stop" {
                for _ in 0..80 {
                    if lock("running.lock").is_ok() {
                        println!("UNI stopped.");
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                bail!("Shutdown requested. Check uni status.")
            }
            println!("{reply}")
        }
    }
    Ok(())
}

// The administrator process has no listening socket and accepts only fixed collector names.
pub fn helper() -> Result<()> {
    ensure!(uid()? == 0, "Administrator authorization required");
    println!("READY");
    io::stdout().flush()?;
    for line in io::stdin().lock().lines() {
        let action = match line?.as_str() {
            "inet" => Action::Inet,
            "workloads" => Action::Workloads,
            "unix" => Action::Sockets,
            "firewall" => Action::Firewall,
            "namespaces" => Action::Namespaces,
            "security" => Action::Security,
            "topology" => Action::Topology,
            "dockercheck" => Action::Diagnose {
                target: crate::Target::Docker,
            },
            _ => bail!("Invalid collector"),
        };
        let response = match snapshot(&action) {
            Ok(data) => serde_json::json!({"data":data}),
            Err(e) => serde_json::json!({"error":e.to_string()}),
        };
        println!("{response}");
        io::stdout().flush()?;
    }
    Ok(())
}

fn attach(cmd: &mut Command) -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    ensure!(
        !status
            .lines()
            .any(|l| l.starts_with("NoNewPrivs:") && l.ends_with('1')),
        "OS blocks privilege elevation"
    );
    let interactive = io::stdin().is_terminal();
    let mut auth = Command::new(if interactive {
        "/usr/bin/sudo"
    } else {
        "/usr/bin/pkexec"
    });
    if interactive {
        auth.args(["-p", "UNI read-only inspection — password for %p: ", "--"]);
    }
    let mut child = auth
        .arg(env::current_exe()?)
        .arg("collector")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdout.take().unwrap();
    let mut ready = [0; 6];
    input
        .read_exact(&mut ready)
        .context("Authorization unavailable")?;
    ensure!(&ready == b"READY\n", "Unexpected collector response");
    cmd.arg("--elevated")
        .stdin(input)
        .stdout(child.stdin.take().unwrap());
    Ok(())
}

pub fn start(limited: bool, headless: bool) -> Result<()> {
    let _launch = lock("launch.lock")?;
    if let Some(state) = control("status")? {
        println!("{state}  Use uni open to reopen the dashboard.");
        return Ok(());
    }
    let mut cmd = Command::new("setsid");
    cmd.arg(env::current_exe()?)
        .arg("background")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !limited {
        if let Err(e) = attach(&mut cmd) {
            eprintln!("Limited visibility ({e}).")
        }
    }
    let mut child = cmd.spawn()?;
    for _ in 0..100 {
        if let Some(state) = control("status")? {
            println!("{state}  Stop with uni stop.");
            if headless {
                manage("url")?
            } else {
                open()?
            }
            return Ok(());
        }
        if child.try_wait()?.is_some() {
            bail!("Dashboard failed to start. Try uni serve --port 0.")
        }
        thread::sleep(Duration::from_millis(40));
    }
    bail!("Dashboard did not become ready. Check uni status.")
}

pub fn open() -> Result<()> {
    let url = control("url")?.context("UNI is stopped. Run uni start.")?;
    ensure!(url.starts_with("http://127.0.0.1:"), "Invalid session URL");
    let opener = env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|dir| dir.join("xdg-open").is_file()));
    if !opener || (env::var_os("DISPLAY").is_none() && env::var_os("WAYLAND_DISPLAY").is_none()) {
        println!("{url}");
        return Ok(());
    }
    Command::new("setsid")
        .arg("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Cannot launch the browser. Run uni url.")?;
    Ok(())
}
