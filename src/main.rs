use firewizz::config::{CheckError, CheckedPolicy, DEFAULT_CONFIG, Mode};
use firewizz::enforcement::CompiledPolicy;
use firewizz::proxy::{Proxy, Upstream};
use firewizz::reload;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const HELP: &str = concat!(
    "Firewizz — OpenAPI request-allowlist reverse proxy (development)\n",
    "Usage: firewizz [--help | --version | check [--config <path>] | health [--config <path>] | serve [--config <path>]]\n",
    "Default configuration: /etc/firewizz/firewizz.toml\n",
    "Development build: not production ready until the M5 and M6 release gates pass."
);

const RUNTIME_FAILURE: u8 = 1;
const USAGE_ERROR: u8 = 2;
const INVALID_POLICY: u8 = 3;
/// Each kind of `check` warning prints at most this many lines (#32).
const MAX_WARNINGS: usize = 20;
const HEALTH_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded wait for queued events after the listener has drained.
const EVENT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded wait for an abandoned reload compile at exit; it holds no event sink.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn usage_error() -> ExitCode {
    eprintln!("error: invalid arguments; see --help");
    ExitCode::from(USAGE_ERROR)
}

/// One line per policy error, so a single check lists all the work.
fn report(error: &CheckError) {
    let CheckError::InvalidPolicy(policy) = error else {
        eprintln!("error: {error}");
        return;
    };
    for error in policy.errors() {
        eprintln!("error: invalid policy: {error}");
    }
    if policy.omitted() > 0 {
        eprintln!(
            "error: invalid policy: {} more errors omitted",
            policy.omitted()
        );
    }
}

fn load(path: &Path) -> Result<CheckedPolicy, ExitCode> {
    let checked = CheckedPolicy::load(path).map_err(|error| {
        report(&error);
        ExitCode::from(INVALID_POLICY)
    })?;
    let implied = checked.policy().implied_bounds();
    for pointer in implied.iter().take(MAX_WARNINGS) {
        eprintln!(
            "warning: {pointer}: format int32 is the only bound; values outside the 32-bit range are rejected"
        );
    }
    if implied.len() > MAX_WARNINGS {
        eprintln!(
            "warning: {} more int32-only bounds omitted",
            implied.len() - MAX_WARNINGS
        );
    }
    let fixed: Vec<_> = checked
        .policy()
        .operations()
        .filter(|operation| operation.body_limit_is_fixed())
        .collect();
    for operation in fixed.iter().take(MAX_WARNINGS) {
        eprintln!(
            "warning: {} {}: the request body schema admits 1 MiB or more; the body limit falls back to the fixed 1 MiB",
            operation.method(),
            operation.template()
        );
    }
    if fixed.len() > MAX_WARNINGS {
        eprintln!(
            "warning: {} more operations fall back to the fixed body limit",
            fixed.len() - MAX_WARNINGS
        );
    }
    let cookies = checked.policy().declared_cookie_names();
    if !cookies.is_empty() {
        eprintln!(
            "warning: enforce mode forwards only cookies the matched operation declares as parameters or apiKey security schemes ({}); other cookies are stripped",
            cookies.join(", ")
        );
    } else if checked.policy().declares_security() {
        eprintln!(
            "warning: no cookies declared; enforce mode strips every cookie, so declare session or refresh-token cookies as in: cookie parameters or apiKey security schemes"
        );
    }
    if checked.policy().declares_security() {
        eprintln!(
            "warning: security is enforced as credential presence only; validity, authentication and authorization remain the backend's responsibility"
        );
    }
    if checked.policy().narrows_media_types() {
        eprintln!(
            "warning: request bodies admit only application/json; declared text/json and application/*+json are not forwarded"
        );
    }
    if checked.config().mode() == Mode::Observe {
        eprintln!(
            "warning: configuration explicitly selects observe mode: policy violations are forwarded, not blocked"
        );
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

fn health(path: &Path) -> ExitCode {
    let config = match firewizz::config::Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(RUNTIME_FAILURE);
        }
    };
    let mut address = config.listen();
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        });
    }
    match TcpStream::connect_timeout(&address, HEALTH_TIMEOUT) {
        Ok(stream) => {
            drop(stream);
            ExitCode::SUCCESS
        }
        Err(error) => runtime_failure(&format!("not ready: {}", error.kind())),
    }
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
    let config = Arc::new(config);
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
    let Ok((proxy, events)) = Proxy::new(
        upstream,
        policy,
        config.mode(),
        config.trusted_proxy(),
        std::io::stdout(),
    ) else {
        return runtime_failure("cannot start event writer");
    };
    let proxy = Arc::new(proxy);
    let served = runtime.block_on(serve_with_reload(
        Arc::clone(&proxy),
        path.to_owned(),
        Arc::clone(&config),
    ));
    // Every task holding an event sink must be gone before the final flush.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    drop(proxy);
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

/// SIGHUP is registered before binding, so it can never terminate a ready
/// process. Reloading stops when serving stops.
#[cfg(unix)]
async fn serve_with_reload(
    proxy: Arc<Proxy>,
    path: PathBuf,
    config: Arc<firewizz::config::Config>,
) -> std::io::Result<()> {
    let trigger = Arc::new(tokio::sync::Notify::new());
    let hangups = reload::forward_hangups(Arc::clone(&trigger))?;
    let listener = tokio::net::TcpListener::bind(config.listen()).await?;
    let load = move || {
        let candidate = reload::candidate(&path, &config);
        if let Err(error) = &candidate {
            eprintln!("error: policy reload rejected: {error}");
        }
        candidate
    };
    tokio::select! {
        served = Arc::clone(&proxy).serve_until_signal(listener) => served,
        // Neither completes; they are dropped once serving has stopped.
        () = reload::run(trigger, proxy, load) => Ok(()),
        () = hangups => Ok(()),
    }
}

#[cfg(not(unix))]
async fn serve_with_reload(
    proxy: Arc<Proxy>,
    _path: PathBuf,
    config: Arc<firewizz::config::Config>,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen()).await?;
    proxy.serve_until_signal(listener).await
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
        Some(command @ ("check" | "health" | "serve")) => {
            return match config_path(args) {
                Ok(path) if command == "check" => check(Path::new(&path)),
                Ok(path) if command == "health" => health(Path::new(&path)),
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
