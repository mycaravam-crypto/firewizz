//! Read-only local configuration and reproducible policy identity.
use crate::forwarding::ClientIdentity;
use crate::input::MAX_DOCUMENT;
use crate::policy::{Policy, PolicyError};
use http::Uri;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG: &str = "/etc/firewizz/firewizz.toml";
const MAX_CONFIG: usize = 64 * 1024;

pub use crate::gate::Mode;

/// Stable digest input; must not follow serde renames implicitly.
fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Enforce => "enforce",
        Mode::Observe => "observe",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: String,
    upstream: String,
    policy: String,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    trusted_proxy: Option<ClientIdentity>,
}

#[derive(Debug)]
pub struct Config {
    listen: SocketAddr,
    upstream: String,
    policy: String,
    mode: Mode,
    trusted_proxy: Option<ClientIdentity>,
}

#[derive(Debug)]
pub enum CheckError {
    ReadConfig(io::Error),
    ReadPolicy(io::Error),
    InvalidConfig(&'static str),
    InvalidPolicy(PolicyError),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadConfig(error) => write!(f, "cannot read configuration: {}", error.kind()),
            Self::ReadPolicy(error) => write!(f, "cannot read policy: {}", error.kind()),
            Self::InvalidConfig(message) => write!(f, "invalid configuration: {message}"),
            Self::InvalidPolicy(error) => write!(f, "invalid policy: {error}"),
        }
    }
}

impl std::error::Error for CheckError {}

impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Self, CheckError> {
        if bytes.len() > MAX_CONFIG {
            return Err(CheckError::InvalidConfig("file size limit"));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CheckError::InvalidConfig("expected UTF-8 TOML"))?;
        let source: FileConfig = toml::from_str(text).map_err(|_| {
            CheckError::InvalidConfig(
                "expected listen, upstream, policy, optional mode and trusted_proxy; unknown fields forbidden",
            )
        })?;
        let listen: SocketAddr = source
            .listen
            .parse()
            .map_err(|_| CheckError::InvalidConfig("listen must be an IP socket address"))?;
        if listen.port() == 0 {
            return Err(CheckError::InvalidConfig("listen port must be nonzero"));
        }
        let upstream = canonical_upstream(&source.upstream)?;
        if source.policy.is_empty() || source.policy.chars().any(char::is_control) {
            return Err(CheckError::InvalidConfig(
                "policy must be a nonempty local file path",
            ));
        }
        Ok(Self {
            listen,
            upstream,
            policy: source.policy,
            mode: source.mode,
            trusted_proxy: source.trusted_proxy,
        })
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Set when the proxy's forwarding headers are trusted; the client
    /// identifier form for events.
    pub fn trusted_proxy(&self) -> Option<ClientIdentity> {
        self.trusted_proxy
    }

    pub fn policy_path(&self) -> &Path {
        Path::new(&self.policy)
    }

    /// Listener, upstream, mode and the trusted proxy setting take effect only at
    /// startup; a reload may change only the policy.
    pub fn same_startup_settings(&self, other: &Self) -> bool {
        self.listen == other.listen
            && self.upstream == other.upstream
            && self.mode == other.mode
            && self.trusted_proxy == other.trusted_proxy
    }

    fn digest(&self, spec: &[u8]) -> [u8; 32] {
        let listen = self.listen.to_string();
        let trusted = self.trusted_proxy.map_or("", ClientIdentity::name);
        let mut hash = Sha256::new();
        // v2 added trusted_proxy.
        hash.update(b"firewizz-policy-v2\0");
        for field in [
            listen.as_bytes(),
            self.upstream.as_bytes(),
            self.policy.as_bytes(),
            mode_name(self.mode).as_bytes(),
            trusted.as_bytes(),
            spec,
        ] {
            // Length framing makes distinct config/spec concatenations unambiguous.
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        hash.finalize().into()
    }
}

fn canonical_upstream(value: &str) -> Result<String, CheckError> {
    let invalid =
        || CheckError::InvalidConfig("upstream must be http://host:port with no base path");
    let uri: Uri = value.parse().map_err(|_| invalid())?;
    if uri.scheme_str() != Some("http") || uri.path() != "/" || uri.query().is_some() {
        return Err(invalid());
    }
    let authority = uri.authority().ok_or_else(invalid)?;
    let host = authority.host();
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        || authority.as_str().contains('@')
    {
        return Err(invalid());
    }
    let port = authority
        .port_u16()
        .filter(|port| *port != 0)
        .ok_or_else(invalid)?;
    Ok(format!("http://{}:{port}", host.to_ascii_lowercase()))
}

fn bounded_file(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    // Operator-controlled regular files only; no device/pipe reads.
    if !path.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected regular file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > max as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file size or type",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file size limit",
        ));
    }
    Ok(bytes)
}

pub struct CheckedPolicy {
    config: Config,
    policy: Policy,
    digest: [u8; 32],
}

impl Config {
    /// Reads and validates only the configuration file, without the policy.
    pub fn load(path: &Path) -> Result<Self, CheckError> {
        let bytes = bounded_file(path, MAX_CONFIG).map_err(CheckError::ReadConfig)?;
        Self::parse(&bytes)
    }
}

impl CheckedPolicy {
    pub fn load(path: &Path) -> Result<Self, CheckError> {
        let config = Config::load(path)?;
        let policy_path: PathBuf = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(config.policy_path());
        let spec = bounded_file(&policy_path, MAX_DOCUMENT).map_err(CheckError::ReadPolicy)?;
        let policy = Policy::compile(&spec).map_err(CheckError::InvalidPolicy)?;
        let digest = config.digest(&spec);
        Ok(Self {
            config,
            policy,
            digest,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn digest_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut result = String::with_capacity(64);
        for byte in self.digest {
            result.push(char::from(HEX[usize::from(byte >> 4)]));
            result.push(char::from(HEX[usize::from(byte & 15)]));
        }
        result
    }

    pub fn into_parts(self) -> (Config, Policy, [u8; 32]) {
        (self.config, self.policy, self.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
listen = "0.0.0.0:8080"
upstream = "http://API:8080"
policy = "openapi.yaml"
"#;

    #[test]
    fn configuration_is_small_and_strict() {
        let config = Config::parse(VALID.as_bytes()).unwrap();
        assert_eq!(config.listen().to_string(), "0.0.0.0:8080");
        assert_eq!(config.upstream(), "http://api:8080");
        assert_eq!(config.policy_path(), Path::new("openapi.yaml"));
        assert_eq!(config.mode(), Mode::Enforce);
        for config in [
            VALID.replace("0.0.0.0:8080", "0.0.0.0:0"),
            VALID.replace("http://API:8080", "https://api:8080"),
            VALID.replace("http://API:8080", "http://api:8080/path"),
            VALID.replace("http://API:8080", "http://api"),
            VALID.replace("http://API:8080", "http://user@api:8080"),
            VALID.replace("openapi.yaml", ""),
            format!("{VALID}\nunknown = true"),
            format!("{VALID}\nmode = 'other'"),
            format!("{VALID}\npolicy = 'another.yaml'"),
            format!("{VALID}\ntrusted_proxy = 'yes'"),
            format!("{VALID}\ntrusted_proxy = true"),
            format!("{VALID}\ntrusted_proxies = ['10.0.0.0/8']"),
        ] {
            assert!(Config::parse(config.as_bytes()).is_err());
        }
    }

    #[test]
    fn digest_is_stable_and_changes_with_policy_or_effective_config() {
        let config = Config::parse(VALID.as_bytes()).unwrap();
        let equivalent =
            Config::parse(format!("# comment\n{VALID}\nmode='enforce'").as_bytes()).unwrap();
        let observe = Config::parse(format!("{VALID}\nmode='observe'").as_bytes()).unwrap();
        assert_eq!(config.digest(b"a"), equivalent.digest(b"a"));
        assert_ne!(config.digest(b"a"), config.digest(b"b"));
        assert_ne!(config.digest(b"a"), observe.digest(b"a"));
        assert_eq!(observe.mode(), Mode::Observe);
        let full = Config::parse(format!("{VALID}\ntrusted_proxy = 'full'").as_bytes()).unwrap();
        let truncated =
            Config::parse(format!("{VALID}\ntrusted_proxy = 'truncated'").as_bytes()).unwrap();
        assert_eq!(config.trusted_proxy(), None);
        assert_eq!(full.trusted_proxy(), Some(ClientIdentity::Full));
        assert_eq!(truncated.trusted_proxy(), Some(ClientIdentity::Truncated));
        assert_ne!(config.digest(b"a"), full.digest(b"a"));
        assert_ne!(full.digest(b"a"), truncated.digest(b"a"));
    }

    #[test]
    fn only_the_policy_path_may_differ_without_restart() {
        let config = Config::parse(VALID.as_bytes()).unwrap();
        let moved = Config::parse(VALID.replace("openapi.yaml", "v2.yaml").as_bytes()).unwrap();
        assert!(config.same_startup_settings(&moved));
        for changed in [
            VALID.replace("0.0.0.0:8080", "0.0.0.0:8081"),
            VALID.replace("http://API:8080", "http://other:8080"),
            format!("{VALID}\nmode = 'observe'"),
            format!("{VALID}\ntrusted_proxy = 'full'"),
        ] {
            let changed = Config::parse(changed.as_bytes()).unwrap();
            assert!(!config.same_startup_settings(&changed));
        }
    }
}
