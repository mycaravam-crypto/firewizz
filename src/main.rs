use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = concat!(
    "Firewizz — OpenAPI request-allowlist reverse proxy (development)\n",
    "Usage: firewizz [--help | --version]\n",
    "No firewall or network listener is implemented yet."
);

/// Exit status for invalid command-line arguments (see README exit-code table).
const USAGE_ERROR: u8 = 2;

fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let mut args = args.into_iter();
    let Some(arg) = args.next() else {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    };
    if args.next().is_some() {
        eprintln!("error: expected at most one argument; see --help");
        return ExitCode::from(USAGE_ERROR);
    }

    // Non-UTF-8 arguments map to `None` and are rejected like any unknown argument.
    match arg.to_str() {
        Some("--help" | "-h") => println!("{HELP}"),
        Some("--version" | "-V") => println!("firewizz {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("error: unknown argument; see --help");
            return ExitCode::from(USAGE_ERROR);
        }
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    run(std::env::args_os().skip(1))
}
