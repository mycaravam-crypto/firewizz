use std::process::{Command, Output};

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_firewizz"))
        .args(args)
        .output()
        .expect("run firewizz")
}

#[test]
fn help_lists_commands_and_development_status() {
    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let output = invoke(args);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 help");
        assert!(stdout.contains("Usage: firewizz"));
        assert!(stdout.contains("serve [--config <path>]"));
        assert!(stdout.contains("health [--config <path>]"));
        assert!(stdout.contains("not production ready"));
    }
}

#[test]
fn version_matches_package() {
    for arg in ["--version", "-V"] {
        let output = invoke(&[arg]);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert_eq!(
            String::from_utf8(output.stdout).expect("UTF-8 version"),
            concat!("firewizz ", env!("CARGO_PKG_VERSION"), "\n")
        );
    }
}

#[test]
fn unsupported_arguments_are_usage_errors() {
    for args in [
        &["serve", "--config"][..],
        &["serve", "--unknown"][..],
        &["serve", "--config", "x", "extra"][..],
        &["check", "--config"][..],
        &["check", "--unknown"][..],
        &["check", "--config", "x", "extra"][..],
        &["health", "--config"][..],
        &["health", "--config", "x", "extra"][..],
        &["--unknown"][..],
        &["--help", "--version"][..],
        &["--version", "extra"][..],
    ] {
        let output = invoke(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .expect("UTF-8 error")
                .contains("--help")
        );
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_rejected_without_panicking() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let output = Command::new(env!("CARGO_BIN_EXE_firewizz"))
        .arg(OsString::from_vec(vec![0xff]))
        .output()
        .expect("run firewizz");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

fn health_config(listen: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::fs;
    use std::path::PathBuf;

    let directory = std::env::temp_dir().join(format!(
        "firewizz-health-{}-{}",
        std::process::id(),
        listen.rsplit(':').next().unwrap_or("invalid")
    ));
    fs::create_dir_all(&directory).expect("create temporary directory");
    let config = directory.join("firewizz.toml");
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/openapi.yaml");
    fs::write(
        &config,
        format!(
            "listen = \"{listen}\"\nupstream = \"http://127.0.0.1:9000\"\npolicy = \"{}\"\n",
            policy.display()
        ),
    )
    .expect("write health config");
    (directory, config)
}

#[test]
fn health_succeeds_when_policy_is_valid_and_listener_accepts_loopback() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let (directory, config) = health_config(&format!("0.0.0.0:{port}"));
    let output = invoke(&["health", "--config", config.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn health_fails_when_listener_is_unavailable() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (directory, config) = health_config(&format!("127.0.0.1:{port}"));
    let output = invoke(&["health", "--config", config.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("not ready")
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn health_fails_when_configuration_or_policy_cannot_be_loaded() {
    let output = invoke(&["health", "--config", "/path/that/does/not/exist"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("error:"));
}
