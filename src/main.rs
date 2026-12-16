use firewizz::config::{CheckedPolicy, DEFAULT_CONFIG, Mode};
use firewizz::enforcement::CompiledPolicy;
use firewizz::proxy::{Proxy, Upstream};
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const HELP: &str = concat!(
    "Firewizz — OpenAPI request-allowlist reverse proxy (development)\n",
    "Usage: firewizz [--help | --version | check [--config <path>] | serve [--config <path>]]\n",
    "Default configuration: /etc/firewizz/firewizz.toml\n",
    "Development build: not production ready until the M5 and M6 release gates pass."
);

const RUNTIME_FAILURE: u8 = 1;
const USAGE_ERROR: u8 = 2;
const INVALID_POLICY: u8 = 3;
/// Bounded wait for queued events after the listener has drained.
const EVENT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

fn usage_error() -> ExitCode {
    eprintln!("error: invalid arguments; see --help");
    ExitCode::from(USAGE_ERROR)
}

fn load(path: &Path) -> Result<CheckedPolicy, ExitCode> {
    let checked = CheckedPolicy::load(path).map_err(|error| {
        eprintln!("error: {error}");
        ExitCode::from(INVALID_POLICY)
    })?;
    if checked.policy().declares_security() {
        eprintln!("warning: authentication and authorization remain the backend's responsibility");
    }
    if checked.config().mode() == Mode::Observe {
        eprintln!("warning: configuration explicitly selects observe mode");
    }
    Ok(checked)
}

fn check(path: &Path) -> ExitCode {
    let checked = match load(path) {
        Ok(checked) => checked,
        Err(code) => return code,
    };
    println!(
        "policy valid: {} operations; digest={}",
        checked.policy().operations().count(),
        checked.digest_hex()
    );
    ExitCode::SUCCESS
}

fn runtime_failure(message: &str) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(RUNTIME_FAILURE)
}

/// Validate everything before binding; events go to stdout, diagnostics to stderr.
fn serve(path: &Path) -> ExitCode {
    let checked = match load(path) {
        Ok(checked) => checked,
        Err(code) => return code,
    };
    let (config, policy, digest) = checked.into_parts();
    let Ok(upstream) = Upstream::parse(config.upstream()) else {
        eprintln!("error: invalid configuration: upstream");
        return ExitCode::from(INVALID_POLICY);
    };
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return runtime_failure("cannot start runtime");
    };
    let policy = Arc::new(CompiledPolicy::new(policy, digest));
    let Ok((proxy, events)) = Proxy::new(upstream, policy, config.mode(), std::io::stdout()) else {
        return runtime_failure("cannot start event writer");
    };
    let served = runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(config.listen()).await?;
        Arc::new(proxy).serve_until_signal(listener).await
    });
    drop(runtime);
    if let Err(error) = served {
        return runtime_failure(&format!("cannot serve: {}", error.kind()));
    }
    match events.finish(EVENT_FLUSH_TIMEOUT) {
        Ok(stats) if !stats.writer_failed => {
            if stats.dropped > 0 {
                eprintln!("warning: {} events dropped", stats.dropped);
            }
            ExitCode::SUCCESS
        }
        _ => runtime_failure("event output failed or did not flush"),
    }
}

fn config_path(mut args: impl Iterator<Item = OsString>) -> Result<OsString, ExitCode> {
    match args.next() {
        None => Ok(DEFAULT_CONFIG.into()),
        Some(option) if option == "--config" => match (args.next(), args.next()) {
            (Some(path), None) if !path.is_empty() => Ok(path),
            _ => Err(usage_error()),
        },
        _ => Err(usage_error()),
    }
}

fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let mut args = args.into_iter();
    let Some(arg) = args.next() else {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    };
    match arg.to_str() {
        Some("--help" | "-h") if args.next().is_none() => println!("{HELP}"),
        Some("--version" | "-V") if args.next().is_none() => {
            println!("firewizz {}", env!("CARGO_PKG_VERSION"));
        }
        Some(command @ ("check" | "serve")) => {
            return match config_path(args) {
                Ok(path) if command == "check" => check(Path::new(&path)),
                Ok(path) => serve(Path::new(&path)),
                Err(code) => code,
            };
        }
        _ => return usage_error(),
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    run(std::env::args_os().skip(1))
}
