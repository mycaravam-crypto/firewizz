use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = concat!(
    "Firewizz — OpenAPI request-allowlist reverse proxy (development)\n",
    "Usage: firewizz [--help | --version]\n",
    "No firewall or network listener is implemented yet."
);

fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let mut args = args.into_iter();
    let first = args.next();
    if args.next().is_some() {
        eprintln!("error: expected at most one argument; see --help");
        return ExitCode::from(2);
    }

    match first.as_deref().and_then(|arg| arg.to_str()) {
        Some("--help" | "-h") => println!("{HELP}"),
        Some("--version" | "-V") => println!("firewizz {}", env!("CARGO_PKG_VERSION")),
        None if first.is_none() => println!("{HELP}"),
        _ => {
            eprintln!("error: unknown argument; see --help");
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    run(std::env::args_os().skip(1))
}
