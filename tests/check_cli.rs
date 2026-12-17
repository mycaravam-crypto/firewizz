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

#[test]
fn check_names_the_cookies_enforce_mode_forwards() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("openapi.yaml"),
        "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1'\ncomponents:\n  securitySchemes:\n    session:\n      type: apiKey\n      in: cookie\n      name: refreshToken\nsecurity:\n  - session: []\npaths:\n  /a:\n    get:\n      responses:\n        '200':\n          description: ok\n",
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("apiKey security schemes (refreshToken); other cookies are stripped"),
        "{stderr}"
    );
    assert!(stderr.contains("credential presence only"), "{stderr}");
}

#[test]
fn check_warns_when_a_secured_policy_declares_no_cookies() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("openapi.yaml"),
        "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1'\ncomponents:\n  securitySchemes:\n    bearer:\n      type: http\n      scheme: bearer\nsecurity:\n  - bearer: []\npaths:\n  /a:\n    get:\n      responses:\n        '200':\n          description: ok\n",
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("enforce mode strips every cookie"),
        "{stderr}"
    );
}

#[test]
fn check_warns_about_int32_only_bounds_within_a_bound() {
    let fixture = Fixture::new();
    let mut properties = String::new();
    for index in 0..22 {
        properties.push_str(&format!(
            "                p{index:02}:\n                  type: integer\n                  format: int32\n"
        ));
    }
    fs::write(
        fixture.0.join("openapi.yaml"),
        format!(
            "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1'\npaths:\n  /a:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              type: object\n              additionalProperties: false\n              properties:\n                bounded:\n                  type: integer\n                  format: int32\n                  minimum: 0\n                  maximum: 5\n{properties}      responses:\n        '200':\n          description: ok\n"
        ),
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 21, "{stderr}");
    assert_eq!(
        lines[0],
        "warning: /paths/~1a/post/requestBody/content/application~1json/schema/properties/p00: format int32 is the only bound; values outside the 32-bit range are rejected"
    );
    assert!(!stderr.contains("properties/bounded"), "{stderr}");
    assert_eq!(lines[20], "warning: 2 more int32-only bounds omitted");
}

#[test]
fn check_reports_operations_on_the_fixed_body_limit() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("openapi.yaml"),
        "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1'\npaths:\n  /bulk:\n    put:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              type: array\n              maxItems: 1024\n              items:\n                type: string\n                maxLength: 4096\n      responses:\n        '200':\n          description: ok\n",
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        stderr,
        "warning: PUT /bulk: the request body schema admits 1 MiB or more; the body limit falls back to the fixed 1 MiB\n"
    );
}

#[test]
fn check_lists_every_policy_error_with_its_pointer() {
    let fixture = Fixture::new();
    let mut paths = String::new();
    for index in 0..102 {
        paths.push_str(&format!(
            "  /r{index:03}:\n    get:\n      responses: {{}}\n"
        ));
    }
    fs::write(
        fixture.0.join("openapi.yaml"),
        format!(
            "openapi: 3.0.3\ninfo:\n  title: t\n  version: '1'\npaths:\n  /a:\n    get:\n      typo: true\n      responses:\n        '200':\n          description: ok\n{paths}"
        ),
    )
    .unwrap();
    let output = fixture.check();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 101, "{stderr}");
    assert_eq!(
        lines[0],
        "error: invalid policy: /paths/~1a/get/typo: unsupported field"
    );
    assert_eq!(
        lines[1],
        "error: invalid policy: /paths/~1r000/get: nonempty responses required"
    );
    assert_eq!(
        lines[99],
        "error: invalid policy: /paths/~1r098/get: nonempty responses required"
    );
    assert_eq!(lines[100], "error: invalid policy: 3 more errors omitted");
}
