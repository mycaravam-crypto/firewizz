//! Validated policy replacement while serving (M7, issue #18).
//!
//! A candidate passes the same bounded load and compile path as startup. Only
//! a valid candidate with unchanged startup settings replaces the active
//! policy; any failure leaves the active policy in force.

use crate::config::{CheckError, CheckedPolicy, Config};
use crate::enforcement::CompiledPolicy;
use crate::proxy::Proxy;
use serde::Serialize;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Notify;

/// Stable reason codes for `policy_reload_rejected` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadRejection {
    ConfigUnreadable,
    PolicyUnreadable,
    InvalidConfig,
    InvalidPolicy,
    /// Listener, upstream, mode or trusted proxies changed; those apply only
    /// at startup.
    RestartRequired,
    /// The reload task itself failed; nothing was compiled or activated.
    ReloadFailure,
}

#[derive(Debug)]
pub enum ReloadError {
    Check(CheckError),
    RestartRequired,
}

impl ReloadError {
    pub fn reason(&self) -> ReloadRejection {
        match self {
            Self::Check(CheckError::ReadConfig(_)) => ReloadRejection::ConfigUnreadable,
            Self::Check(CheckError::ReadPolicy(_)) => ReloadRejection::PolicyUnreadable,
            Self::Check(CheckError::InvalidConfig(_)) => ReloadRejection::InvalidConfig,
            Self::Check(CheckError::InvalidPolicy(_)) => ReloadRejection::InvalidPolicy,
            Self::RestartRequired => ReloadRejection::RestartRequired,
        }
    }
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Check(error) => error.fmt(f),
            Self::RestartRequired => f.write_str(
                "listen, upstream, mode or trusted_proxies changed; restart to apply them",
            ),
        }
    }
}

impl std::error::Error for ReloadError {}

/// Load and compile the configuration at `path` for replacing a policy that
/// is serving with `running` startup settings.
pub fn candidate(path: &Path, running: &Config) -> Result<CompiledPolicy, ReloadError> {
    let checked = CheckedPolicy::load(path).map_err(ReloadError::Check)?;
    if !running.same_startup_settings(checked.config()) {
        return Err(ReloadError::RestartRequired);
    }
    let (_, policy, digest) = checked.into_parts();
    Ok(CompiledPolicy::new(policy, digest))
}

/// Apply one reload per trigger, never concurrently. `Notify` stores at most
/// one permit, so triggers that arrive during a compile coalesce into a
/// single follow-up reload. Compilation runs on the blocking pool, off the
/// request path. Never returns; drop the future to stop reloading.
pub async fn run<F>(trigger: Arc<Notify>, proxy: Arc<Proxy>, load: F)
where
    F: Fn() -> Result<CompiledPolicy, ReloadError> + Clone + Send + 'static,
{
    loop {
        trigger.notified().await;
        let load = load.clone();
        match tokio::task::spawn_blocking(load).await {
            Ok(Ok(policy)) => {
                let operations = policy.operation_count();
                proxy.activate(Arc::new(policy), operations);
            }
            Ok(Err(error)) => proxy.reject_reload(error.reason()),
            Err(_) => proxy.reject_reload(ReloadRejection::ReloadFailure),
        }
    }
}

/// Register for SIGHUP immediately (replacing its default terminate action)
/// and forward each delivery to `trigger`. Call inside the runtime before the
/// listener is bound. The returned future never completes.
#[cfg(unix)]
pub fn forward_hangups(
    trigger: Arc<Notify>,
) -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hangup = signal(SignalKind::hangup())?;
    Ok(async move {
        while hangup.recv().await.is_some() {
            trigger.notify_one();
        }
        // The signal driver lives as long as the runtime. Never complete, so
        // losing reload can never cut serving short of a graceful shutdown.
        std::future::pending::<()>().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SPEC: &str = include_str!("../examples/openapi.yaml");
    const CONFIG: &str =
        "listen = \"127.0.0.1:8080\"\nupstream = \"http://api:8080\"\npolicy = \"openapi.yaml\"\n";
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Files(PathBuf);

    impl Files {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "firewizz-reload-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("openapi.yaml"), SPEC).unwrap();
            fs::write(path.join("firewizz.toml"), CONFIG).unwrap();
            Self(path)
        }

        fn config(&self) -> PathBuf {
            self.0.join("firewizz.toml")
        }

        fn running(&self) -> Config {
            CheckedPolicy::load(&self.config()).unwrap().into_parts().0
        }

        fn reason(&self, running: &Config) -> ReloadRejection {
            candidate(&self.config(), running)
                .err()
                .expect("rejected")
                .reason()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn valid_policy_change_is_a_candidate_with_a_new_digest() {
        let files = Files::new();
        let running = files.running();
        let before = CheckedPolicy::load(&files.config()).unwrap().digest();
        let without_delete = SPEC.replace(
            "    delete:\n      responses:\n        \"204\":\n          description: Deleted\n",
            "",
        );
        assert_ne!(without_delete, SPEC);
        fs::write(files.0.join("openapi.yaml"), without_delete).unwrap();
        let policy = candidate(&files.config(), &running).unwrap();
        assert_eq!(policy.operation_count(), 3);
        let after = CheckedPolicy::load(&files.config()).unwrap().digest();
        assert_ne!(before, after);
    }

    #[test]
    fn policy_path_may_change() {
        let files = Files::new();
        let running = files.running();
        fs::write(files.0.join("v2.yaml"), SPEC).unwrap();
        fs::write(files.config(), CONFIG.replace("openapi.yaml", "v2.yaml")).unwrap();
        assert!(candidate(&files.config(), &running).is_ok());
    }

    #[test]
    fn invalid_or_unreadable_candidates_are_rejected_with_stable_reasons() {
        let files = Files::new();
        let running = files.running();
        fs::write(files.0.join("openapi.yaml"), "openapi: 3.1.0\n").unwrap();
        assert_eq!(files.reason(&running), ReloadRejection::InvalidPolicy);
        // A file being rewritten in place can be seen truncated.
        fs::write(files.0.join("openapi.yaml"), &SPEC[..SPEC.len() / 2]).unwrap();
        assert_eq!(files.reason(&running), ReloadRejection::InvalidPolicy);
        fs::remove_file(files.0.join("openapi.yaml")).unwrap();
        assert_eq!(files.reason(&running), ReloadRejection::PolicyUnreadable);
        fs::write(files.config(), format!("{CONFIG}unknown = true\n")).unwrap();
        assert_eq!(files.reason(&running), ReloadRejection::InvalidConfig);
        fs::remove_file(files.config()).unwrap();
        assert_eq!(files.reason(&running), ReloadRejection::ConfigUnreadable);
    }

    #[test]
    fn startup_setting_changes_require_a_restart() {
        let files = Files::new();
        let running = files.running();
        for changed in [
            CONFIG.replace("127.0.0.1:8080", "127.0.0.1:8081"),
            CONFIG.replace("http://api:8080", "http://other:8080"),
            format!("{CONFIG}mode = \"observe\"\n"),
            format!("{CONFIG}trusted_proxies = [\"10.0.0.2\"]\n"),
        ] {
            fs::write(files.config(), changed).unwrap();
            assert_eq!(files.reason(&running), ReloadRejection::RestartRequired);
        }
    }
}
