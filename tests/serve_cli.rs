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
