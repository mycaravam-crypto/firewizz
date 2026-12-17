//! Raw request bytes through the real listener, transport and policy to a
//! recording loopback backend. Whatever reaches the backend must re-validate
//! as allowed, at most one request is forwarded per connection, and every
//! exchange ends within 3 seconds.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{Recorder, SPEC, assert_forwarded_allowed, recorder};
use firewizz::config::Mode;
use firewizz::enforcement::CompiledPolicy;
use firewizz::event::EventWorker;
use firewizz::policy::Policy;
use firewizz::proxy::{Proxy, Upstream};
use libfuzzer_sys::fuzz_target;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

struct Harness {
    runtime: Runtime,
    address: SocketAddr,
    backend: Recorder,
    policy: Policy,
    // Kept alive for the whole run: the proxy and its event writer (in a
    // Mutex only to make the static Sync).
    _proxy: Arc<Proxy>,
    _events: Mutex<EventWorker>,
}

static HARNESS: LazyLock<Harness> = LazyLock::new(|| {
    let runtime = Runtime::new().unwrap();
    let (address, backend, proxy, events) = runtime.block_on(async {
        let backend = recorder().await;
        let upstream = Upstream::parse(&format!("http://{}", backend.address)).unwrap();
        let compiled = Arc::new(CompiledPolicy::new(Policy::compile(SPEC).unwrap(), [1; 32]));
        let (proxy, events) =
            Proxy::new(upstream, compiled, Mode::Enforce, None, std::io::sink()).unwrap();
        let proxy = Arc::new(proxy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(Arc::clone(&proxy).serve(listener, std::future::pending()));
        (address, backend, proxy, events)
    });
    Harness {
        runtime,
        address,
        backend,
        policy: Policy::compile(SPEC).unwrap(),
        _proxy: proxy,
        _events: Mutex::new(events),
    }
});

fuzz_target!(|input: &[u8]| {
    let harness = &*HARNESS;
    harness.runtime.block_on(async {
        let before = harness.backend.seen.lock().unwrap().len();
        let mut socket = tokio::net::TcpStream::connect(harness.address)
            .await
            .unwrap();
        // A half-close ends truncated input at once instead of after the
        // header or body timeout.
        let _ = socket.write_all(input).await;
        let _ = socket.shutdown().await;
        let mut response = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response)).await;
        assert!(read.is_ok(), "exchange did not end within 3 s");
        let seen = harness.backend.seen.lock().unwrap();
        assert!(seen.len() <= before + 1, "more than one request forwarded");
        for request in &seen[before..] {
            assert_forwarded_allowed(&harness.policy, request);
        }
    });
});
