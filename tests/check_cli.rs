//! Process-level offline check tests, using isolated local files only.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "firewizz-check-{}-{}",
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
            include_bytes!("../examples/firewizz.toml"),
        )
        .unwrap();
        Self(path)
    }

    fn check(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_firewizz"))
            .arg("check")
            .arg("--config")
            .arg(self.0.join("firewizz.toml"))
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn offline_check_uses_relative_policy_and_reproducible_digest() {
    let fixture = Fixture::new();
    let first = fixture.check();
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stderr.is_empty());
    let text = String::from_utf8(first.stdout).unwrap();
    let digest = text
        .strip_prefix("policy valid: 4 operations; digest=")
        .unwrap()
        .trim();
    assert_eq!(digest.len(), 64);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let second = fixture.check();
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(second.stdout, text.as_bytes());
    let mut policy = fs::read(fixture.0.join("openapi.yaml")).unwrap();
    policy.extend_from_slice(b"\n# changed bytes\n");
    fs::write(fixture.0.join("openapi.yaml"), policy).unwrap();
    let changed = fixture.check();
    assert_eq!(changed.status.code(), Some(0));
    assert_ne!(changed.stdout, text.as_bytes());
}

#[test]
fn invalid_config_and_policy_fail_without_success_output() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("openapi.yaml"), "openapi: 3.1.0").unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("/openapi"));
    fs::remove_file(fixture.0.join("openapi.yaml")).unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read policy"));
    fs::write(fixture.0.join("firewizz.toml"), "unknown = true").unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid configuration"));
}

#[test]
fn generated_json_policy_warns_about_narrowed_media_types() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("openapi.yaml"),
        include_bytes!("fixtures/swashbuckle-openapi.json"),
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("policy valid: 2 operations;"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("admit only application/json"));
}
