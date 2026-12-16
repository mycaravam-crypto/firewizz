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
        &["health", "--unknown"][..],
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
