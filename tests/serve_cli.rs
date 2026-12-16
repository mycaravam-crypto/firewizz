//! Process-level serve tests on loopback only, with isolated local files.
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(listen: SocketAddr, upstream: SocketAddr) -> Self {
        let path = std::env::temp_dir().join(format!(
            "firewizz-serve-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("openapi.yaml"),
            include_bytes!("../examples/openapi.yaml"),
        )
        .unwrap();
        fs::write(
            path.join("firewizz.toml"),
            format!("listen = \"{listen}\"\nupstream = \"http://{upstream}\"\npolicy = \"openapi.yaml\"\n"),
        )
        .unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_firewizz"));
        command
            .arg("serve")
            .arg("--config")
            .arg(self.0.join("firewizz.toml"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn health(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_firewizz"))
            .arg("health")
            .arg("--config")
            .arg(self.0.join("firewizz.toml"))
            .output()
            .unwrap()
    }

    fn run(&self) -> Output {
        self.command().output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A port that was free a moment ago; the listener is released for the child.
fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn wait_for_output(mut child: Child, limit: Duration) -> Output {
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > limit {
            child.kill().unwrap();
            panic!("serve did not exit within {limit:?}");
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn invalid_policy_exits_before_binding() {
    let listen = free_port();
    let fixture = Fixture::new(listen, free_port());
    fs::write(fixture.0.join("openapi.yaml"), "openapi: 3.1.0").unwrap();
    let output = fixture.run();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty(), "no events before a valid policy");
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid policy"));
    assert!(TcpStream::connect(listen).is_err());
}

#[test]
fn occupied_listen_address_is_a_runtime_failure() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let fixture = Fixture::new(occupied.local_addr().unwrap(), free_port());
    let output = fixture.run();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot serve"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("\"ready\""));
}

#[cfg(unix)]
#[test]
fn serve_enforces_policy_and_stops_on_sigterm() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = free_port();
    let fixture = Fixture::new(listen, backend.local_addr().unwrap());
    let child = fixture.command().spawn().unwrap();
    let pid = child.id().to_string();

    let started = Instant::now();
    let mut client = loop {
        match TcpStream::connect(listen) {
            Ok(stream) => break stream,
            Err(_) if started.elapsed() < Duration::from_secs(5) => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("serve did not listen: {error}"),
        }
    };
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Undeclared route: denied without any upstream connection.
    client
        .write_all(b"GET /admin HTTP/1.1\r\nHost: public.test\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    assert!(response.starts_with(b"HTTP/1.1 404"));
    backend.set_nonblocking(true).unwrap();
    assert!(backend.accept().is_err(), "no upstream connection");

    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success());
    let output = wait_for_output(child, Duration::from_secs(10));
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let kinds: Vec<_> = events.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["startup", "ready", "request", "shutdown", "dropped_events"]
    );
    assert_eq!(events[2]["reason"], "unknown_route");
    assert_eq!(events[2]["operation"], "unmatched");
    assert!(events.iter().all(|e| e["mode"] == "enforce"));
    let digest = events[0]["policy_digest"].as_str().unwrap();
    assert_eq!(digest.len(), 64);
}

/// Answers every connection with 204 and counts them.
#[cfg(unix)]
fn backend() -> (SocketAddr, std::sync::Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = std::sync::Arc::new(AtomicU64::new(0));
    let count = std::sync::Arc::clone(&accepted);
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        }
    });
    (address, accepted)
}

#[cfg(unix)]
fn status(listen: SocketAddr, request: &[u8]) -> String {
    let mut client = TcpStream::connect(listen).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(request).unwrap();
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    String::from_utf8_lossy(&response[..12.min(response.len())]).into_owned()
}

#[cfg(unix)]
fn signal(child: &Child, name: &str) {
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args([name, &pid])
            .status()
            .unwrap()
            .success()
    );
}

/// Replace a file the way deployment docs recommend: write, then rename.
#[cfg(unix)]
fn replace(path: &std::path::Path, contents: &str) {
    let staged = path.with_extension("staged");
    fs::write(&staged, contents).unwrap();
    fs::rename(staged, path).unwrap();
}

#[cfg(unix)]
#[test]
fn sighup_reloads_a_valid_policy_and_keeps_serving_on_rejection() {
    use std::io::BufRead;
    use std::sync::mpsc;

    let (upstream, accepted) = backend();
    let listen = free_port();
    let fixture = Fixture::new(listen, upstream);
    let mut child = fixture.command().spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (lines, events) = mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let event: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            if lines.send(event).is_err() {
                break;
            }
        }
    });
    let mut seen = Vec::new();
    let mut wait_for = |kind: &str| -> serde_json::Value {
        loop {
            let event = events
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("no {kind} event"));
            seen.push(event.clone());
            if event["kind"] == kind {
                return event;
            }
        }
    };
    let ready = wait_for("ready");
    let initial = ready["policy_digest"].as_str().unwrap().to_owned();

    let delete = b"DELETE /api/items/7 HTTP/1.1\r\nHost: public.test\r\n\r\n";
    let health = b"GET /api/health HTTP/1.1\r\nHost: public.test\r\n\r\n";
    assert_eq!(status(listen, delete), "HTTP/1.1 204");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // A valid policy without the DELETE operation is activated on SIGHUP.
    let spec = include_str!("../examples/openapi.yaml");
    let without_delete = spec.replace(
        "    delete:\n      responses:\n        \"204\":\n          description: Deleted\n",
        "",
    );
    replace(&fixture.0.join("openapi.yaml"), &without_delete);
    signal(&child, "-HUP");
    let reloaded = wait_for("policy_reloaded");
    assert_eq!(reloaded["previous_digest"], initial.as_str());
    assert_eq!(reloaded["operations"], 3);
    let active = reloaded["policy_digest"].as_str().unwrap().to_owned();
    assert_ne!(active, initial);
    assert_eq!(status(listen, delete), "HTTP/1.1 404");
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "no upstream connection");

    // An invalid policy is rejected; the reloaded policy stays in force.
    replace(&fixture.0.join("openapi.yaml"), "openapi: 3.1.0\n");
    signal(&child, "-HUP");
    let rejected = wait_for("policy_reload_rejected");
    assert_eq!(rejected["reason"], "invalid_policy");
    assert_eq!(rejected["policy_digest"], active.as_str());

    // A startup setting change is rejected even with a valid policy.
    replace(&fixture.0.join("openapi.yaml"), spec);
    let config = fs::read_to_string(fixture.0.join("firewizz.toml")).unwrap();
    replace(
        &fixture.0.join("firewizz.toml"),
        &format!("{config}mode = \"observe\"\n"),
    );
    signal(&child, "-HUP");
    let rejected = wait_for("policy_reload_rejected");
    assert_eq!(rejected["reason"], "restart_required");

    assert_eq!(status(listen, delete), "HTTP/1.1 404");
    assert_eq!(status(listen, health), "HTTP/1.1 204");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    signal(&child, "-TERM");
    wait_for("shutdown");
    wait_for("dropped_events");
    let output = wait_for_output(child, Duration::from_secs(10));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("policy reload rejected: invalid policy"));
    assert!(
        stderr.contains("policy reload rejected: listen, upstream, mode or trusted_proxy changed")
    );

    let requests: Vec<_> = seen
        .iter()
        .filter(|e| e["kind"] == "request")
        .map(|e| {
            (
                e["reason"].as_str().unwrap(),
                e["policy_digest"] == initial.as_str(),
            )
        })
        .collect();
    assert_eq!(
        requests,
        [
            ("allowed", true),
            ("method_not_allowed", false),
            ("method_not_allowed", false),
            ("allowed", false),
        ]
    );
    assert!(seen.iter().all(|e| e["mode"] == "enforce"));
}

/// #31: health reports readiness from the listener alone, within its fixed timeout.
#[cfg(unix)]
#[test]
fn health_reflects_a_listening_server() {
    let listen = free_port();
    let fixture = Fixture::new(listen, free_port());
    let before = fixture.health();
    assert_eq!(before.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&before.stderr).contains("not ready"));

    let child = fixture.command().spawn().unwrap();
    let pid = child.id().to_string();
    let started = Instant::now();
    loop {
        let output = fixture.health();
        if output.status.success() {
            assert!(output.stdout.is_empty() && output.stderr.is_empty());
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "never healthy");
        thread::sleep(Duration::from_millis(20));
    }
    // The running server stays healthy while a broken policy edit is pending:
    // health reads only the configuration.
    fs::write(fixture.0.join("openapi.yaml"), "openapi: 3.1.0").unwrap();
    assert!(fixture.health().status.success());

    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success());
    let output = wait_for_output(child, Duration::from_secs(10));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fixture.health().status.code(), Some(1));
}

#[test]
fn health_rejects_invalid_configuration() {
    let fixture = Fixture::new(free_port(), free_port());
    fs::write(
        fixture.0.join("firewizz.toml"),
        "listen = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let output = fixture.health();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid configuration"));
    fs::remove_file(fixture.0.join("firewizz.toml")).unwrap();
    let output = fixture.health();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read configuration"));
}
