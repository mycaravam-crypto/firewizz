use firewizz::config::{CheckedPolicy, DEFAULT_CONFIG, Mode};
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = concat!(
    "Firewizz — OpenAPI request-allowlist reverse proxy (development)\n",
    "Usage: firewizz [--help | --version | check [--config <path>]]\n",
    "Default configuration: /etc/firewizz/firewizz.toml\n",
    "No firewall or network listener is implemented yet."
);

const USAGE_ERROR: u8 = 2;
const INVALID_POLICY: u8 = 3;

fn usage_error() -> ExitCode {
    eprintln!("error: invalid arguments; see --help");
    ExitCode::from(USAGE_ERROR)
}

fn check(path: &Path) -> ExitCode {
    let checked = match CheckedPolicy::load(path) {
        Ok(checked) => checked,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(INVALID_POLICY);
        }
    };
    println!(
        "policy valid: {} operations; digest={}",
        checked.policy().operations().count(),
        checked.digest_hex()
    );
    if checked.policy().declares_security() {
        eprintln!("warning: authentication and authorization remain the backend's responsibility");
    }
    if checked.config().mode() == Mode::Observe {
        eprintln!("warning: configuration explicitly selects observe mode");
    }
    ExitCode::SUCCESS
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
        Some("check") => match args.next() {
            None => return check(Path::new(DEFAULT_CONFIG)),
            Some(option) if option == "--config" => {
                let Some(path) = args.next() else {
                    return usage_error();
                };
                if path.is_empty() || args.next().is_some() {
                    return usage_error();
                }
                return check(Path::new(&path));
            }
            _ => return usage_error(),
        },
        _ => return usage_error(),
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    run(std::env::args_os().skip(1))
}
