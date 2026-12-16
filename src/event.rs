//! Bounded metadata-only JSONL output. Request tasks never wait for the writer.

use crate::gate::{Action, ApiMethod, Mode, Operation, PolicyDigest, Reason};
use crate::reload::ReloadRejection;
use serde::Serialize;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REPORT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Serialize)]
pub(crate) struct RequestRecord {
    pub(crate) request_id: u64,
    pub(crate) operation: String,
    pub(crate) method: Option<ApiMethod>,
    pub(crate) decision: Action,
    pub(crate) reason: Reason,
    pub(crate) status: u16,
    pub(crate) duration_ms: u64,
    pub(crate) upstream_failure: Option<Reason>,
    /// Policy-defined names of browser metadata headers present on a forwarded
    /// request: removed in enforce mode, forwarded and only reported in observe.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) metadata_headers: Vec<&'static str>,
    /// The client address in the `trusted_proxy` form; omitted without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client: Option<IpAddr>,
}

pub(crate) fn operation_name(operation: Option<&Operation>) -> String {
    operation.map_or_else(|| "unmatched".into(), |op| op.template().to_owned())
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Details {
    Request(RequestRecord),
    Startup {
        version: &'static str,
        warning: Option<&'static str>,
    },
    Ready,
    Shutdown,
    Transport {
        reason: Reason,
        request_id: Option<u64>,
    },
    DroppedEvents {
        total: u64,
        writer_failed: bool,
    },
    /// The record's policy_digest is the newly active policy.
    PolicyReloaded {
        previous_digest: String,
        operations: usize,
    },
    /// The record's policy_digest is the policy that remains active.
    PolicyReloadRejected {
        reason: ReloadRejection,
    },
}

#[derive(Serialize)]
struct Event {
    schema_version: u8,
    timestamp: String,
    mode: Mode,
    policy_digest: String,
    #[serde(flatten)]
    details: Details,
}

struct Queued {
    timestamp: SystemTime,
    digest: PolicyDigest,
    details: Details,
}

#[derive(Default)]
struct Counters {
    dropped: AtomicU64,
    failed: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventStats {
    pub dropped: u64,
    pub writer_failed: bool,
}

impl Counters {
    fn stats(&self) -> EventStats {
        EventStats {
            dropped: self.dropped.load(Ordering::Relaxed),
            writer_failed: self.failed.load(Ordering::Acquire),
        }
    }
}

#[derive(Clone)]
pub(crate) struct EventSink {
    sender: SyncSender<Queued>,
    counters: Arc<Counters>,
}

pub struct EventWorker {
    done: Receiver<io::Result<()>>,
    counters: Arc<Counters>,
}

impl EventWorker {
    /// Call after all sinks are dropped. A blocked stdout cannot delay shutdown
    /// beyond this deadline; the caller must report failure and exit.
    pub fn finish(self, timeout: Duration) -> io::Result<EventStats> {
        self.done
            .recv_timeout(timeout)
            .map_err(|_| io::Error::other("event writer did not finish"))??;
        Ok(self.counters.stats())
    }
}

impl EventSink {
    /// `digest` labels writer-generated records until the first queued record.
    pub(crate) fn start<W: Write + Send + 'static>(
        writer: W,
        mode: Mode,
        digest: PolicyDigest,
        capacity: usize,
    ) -> io::Result<(Self, EventWorker)> {
        if !(1..=4096).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "event capacity",
            ));
        }
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let (done_sender, done) = mpsc::sync_channel(1);
        let counters = Arc::new(Counters::default());
        let worker_counters = Arc::clone(&counters);
        std::thread::Builder::new()
            .name("firewizz-events".into())
            .spawn(move || {
                let result = write_events(writer, receiver, mode, digest, &worker_counters);
                let _ = done_sender.send(result);
            })?;
        let worker = EventWorker {
            done,
            counters: Arc::clone(&counters),
        };
        Ok((Self { sender, counters }, worker))
    }

    /// `digest` identifies the policy that decided or applies to the record.
    pub(crate) fn emit(&self, digest: PolicyDigest, details: Details) {
        let queued = Queued {
            timestamp: SystemTime::now(),
            digest,
            details,
        };
        if self.counters.failed.load(Ordering::Acquire) || self.sender.try_send(queued).is_err() {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn stats(&self) -> EventStats {
        self.counters.stats()
    }
}

fn write_event(
    writer: &mut impl Write,
    mode: Mode,
    digest: PolicyDigest,
    timestamp: SystemTime,
    details: Details,
) -> io::Result<()> {
    let event = Event {
        schema_version: 1,
        timestamp: utc_timestamp(timestamp),
        mode,
        policy_digest: digest.hex(),
        details,
    };
    serde_json::to_writer(&mut *writer, &event).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn write_events(
    mut writer: impl Write,
    receiver: Receiver<Queued>,
    mode: Mode,
    mut digest: PolicyDigest,
    counters: &Counters,
) -> io::Result<()> {
    let mut next_report = Instant::now() + REPORT_INTERVAL;
    let mut last_report = 0;
    loop {
        let wait = next_report.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(wait) {
            Ok(queued) => {
                // Writer-generated drop reports use the most recent policy context.
                digest = queued.digest;
                if counters.failed.load(Ordering::Acquire)
                    || write_event(&mut writer, mode, digest, queued.timestamp, queued.details)
                        .is_err()
                {
                    counters.failed.store(true, Ordering::Release);
                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() >= next_report {
            let stats = counters.stats();
            if !stats.writer_failed
                && stats.dropped != last_report
                && write_event(
                    &mut writer,
                    mode,
                    digest,
                    SystemTime::now(),
                    Details::DroppedEvents {
                        total: stats.dropped,
                        writer_failed: false,
                    },
                )
                .is_err()
            {
                counters.failed.store(true, Ordering::Release);
            }
            last_report = stats.dropped;
            next_report = Instant::now() + REPORT_INTERVAL;
        }
    }
    let stats = counters.stats();
    if stats.writer_failed {
        return Err(io::Error::other("event writer failed"));
    }
    write_event(
        &mut writer,
        mode,
        digest,
        SystemTime::now(),
        Details::DroppedEvents {
            total: stats.dropped,
            writer_failed: false,
        },
    )
}

/// Gregorian civil-date conversion, following the existing Wizz event format.
/// No locale, timezone database or additional timestamp dependency.
fn utc_timestamp(now: SystemTime) -> String {
    let duration = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs();
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX - 719_468);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year + i64::from(month <= 2);
    let hour = seconds / 3600 % 24;
    let minute = seconds / 60 % 60;
    let second = seconds % 60;
    let millis = duration.subsec_millis();
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn timestamp_is_utc_and_handles_leap_day() {
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            utc_timestamp(UNIX_EPOCH + Duration::from_millis(1_709_164_800_123)),
            "2024-02-29T00:00:00.123Z"
        );
    }

    #[test]
    fn events_are_versioned_and_contain_only_typed_metadata() {
        let capture = Capture::default();
        let digest = PolicyDigest::new([0xab; 32]);
        let (sink, worker) = EventSink::start(capture.clone(), Mode::Enforce, digest, 8).unwrap();
        let reloaded = PolicyDigest::new([0xcd; 32]);
        let operation = Operation::new(ApiMethod::Post, "/items/{id}").unwrap();
        sink.emit(
            digest,
            Details::Request(RequestRecord {
                request_id: 1,
                operation: operation_name(Some(&operation)),
                method: Some(ApiMethod::Post),
                decision: Action::Block,
                reason: Reason::BodySchemaViolation,
                status: 400,
                duration_ms: 2,
                upstream_failure: None,
                metadata_headers: vec!["user-agent"],
                client: Some("203.0.113.0".parse().unwrap()),
            }),
        );
        sink.emit(
            reloaded,
            Details::PolicyReloaded {
                previous_digest: digest.hex(),
                operations: 3,
            },
        );
        sink.emit(
            reloaded,
            Details::PolicyReloadRejected {
                reason: ReloadRejection::InvalidPolicy,
            },
        );
        sink.emit(reloaded, Details::Shutdown);
        drop(sink);
        assert_eq!(worker.finish(Duration::from_secs(2)).unwrap().dropped, 0);
        let bytes = capture.0.lock().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 5);
        assert_eq!(records[0]["schema_version"], 1);
        assert_eq!(records[0]["operation"], "/items/{id}");
        assert_eq!(records[0]["mode"], "enforce");
        assert_eq!(records[0]["method"], "POST");
        assert_eq!(records[0]["reason"], "body_schema_violation");
        assert_eq!(records[0]["policy_digest"], digest.hex());
        assert_eq!(
            records[0]["metadata_headers"],
            serde_json::json!(["user-agent"])
        );
        assert_eq!(records[0]["client"], "203.0.113.0");
        for key in ["path", "query", "headers", "body", "client_ip"] {
            assert!(records[0].get(key).is_none());
        }
        assert_eq!(records[1]["kind"], "policy_reloaded");
        assert_eq!(records[1]["policy_digest"], reloaded.hex());
        assert_eq!(records[1]["previous_digest"], digest.hex());
        assert_eq!(records[1]["operations"], 3);
        assert_eq!(records[2]["kind"], "policy_reload_rejected");
        assert_eq!(records[2]["reason"], "invalid_policy");
        assert_eq!(records[2]["policy_digest"], reloaded.hex());
        for key in ["path", "error", "message"] {
            assert!(records[2].get(key).is_none());
        }
        assert_eq!(records[4]["kind"], "dropped_events");
        assert_eq!(
            records[4]["policy_digest"],
            reloaded.hex(),
            "latest policy context"
        );
    }

    struct PausedWriter {
        started: SyncSender<()>,
        release: Receiver<()>,
        paused: bool,
    }

    impl Write for PausedWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if !self.paused {
                self.paused = true;
                self.started.send(()).unwrap();
                self.release.recv().unwrap();
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn blocked_writer_drops_events_without_blocking_producers() {
        let (started, ready) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::sync_channel(1);
        let writer = PausedWriter {
            started,
            release: wait,
            paused: false,
        };
        let (sink, worker) =
            EventSink::start(writer, Mode::Observe, PolicyDigest::new([0; 32]), 1).unwrap();
        sink.emit(PolicyDigest::new([0; 32]), Details::Ready);
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        sink.emit(PolicyDigest::new([0; 32]), Details::Ready);
        sink.emit(PolicyDigest::new([0; 32]), Details::Ready);
        assert_eq!(sink.stats().dropped, 1);
        release.send(()).unwrap();
        drop(sink);
        assert_eq!(worker.finish(Duration::from_secs(2)).unwrap().dropped, 1);
    }

    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("unavailable"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn writer_failure_is_reported_at_shutdown() {
        let (sink, worker) =
            EventSink::start(BrokenWriter, Mode::Enforce, PolicyDigest::new([0; 32]), 1).unwrap();
        sink.emit(PolicyDigest::new([0; 32]), Details::Ready);
        drop(sink);
        assert!(worker.finish(Duration::from_secs(2)).is_err());
    }
}
