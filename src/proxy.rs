//! Fixed-upstream HTTP/1.1 enforcement. The application cannot serve without a policy.

use crate::event::{Details, EventSink, EventStats, EventWorker, RequestRecord, operation_name};
use crate::forwarding::ClientIdentity;
use crate::gate::{
    Action, ApiMethod, Assessment, Mode, PolicyDigest, Reason, RequestPolicy, assess,
};
use crate::head::admit;
use crate::parameters::BROWSER_METADATA;
use crate::reload::ReloadRejection;
use crate::response::{AbortOnDrop, ResponseBody, stream};
use crate::transport::{Limits, prepare, strip_hop_headers};
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::Future;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

pub use crate::transport::Upstream;

const EVENT_CAPACITY: usize = 1024;
/// Pause after a failed accept so descriptor exhaustion cannot spin the loop.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct RequestContext {
    id: u64,
    method: Option<ApiMethod>,
    started: Instant,
    digest: PolicyDigest,
    /// Only with `trusted_proxy`; in the configured form.
    client: Option<IpAddr>,
}

pub struct Proxy {
    upstream: Upstream,
    /// Replaced only by a validated reload. Each request clones one snapshot
    /// when it starts and uses it for its whole lifetime.
    policy: RwLock<Arc<dyn RequestPolicy>>,
    mode: Mode,
    /// Set when the reverse proxy's forwarding headers are trusted; the
    /// client identifier form for request events.
    trusted_proxy: Option<ClientIdentity>,
    limits: Limits,
    events: EventSink,
    request_ids: AtomicU64,
}

impl Proxy {
    /// M2 must finish compiling and validating the configuration before this
    /// constructor is called and before the caller binds the listener.
    pub fn new<W: Write + Send + 'static>(
        upstream: Upstream,
        policy: Arc<dyn RequestPolicy>,
        mode: Mode,
        trusted_proxy: Option<ClientIdentity>,
        writer: W,
    ) -> io::Result<(Self, EventWorker)> {
        let (events, worker) = EventSink::start(writer, mode, policy.digest(), EVENT_CAPACITY)?;
        Ok((
            Self {
                upstream,
                policy: RwLock::new(policy),
                mode,
                trusted_proxy,
                limits: Limits::default(),
                events,
                request_ids: AtomicU64::new(1),
            },
            worker,
        ))
    }

    pub fn event_stats(&self) -> EventStats {
        self.events.stats()
    }

    /// The lock is held only to clone or replace the pointer, never across
    /// validation. Neither operation can panic while holding it, so
    /// poisoning is not reachable; recover the value rather than abort.
    fn active_policy(&self) -> Arc<dyn RequestPolicy> {
        Arc::clone(&self.policy.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Replace the active policy for requests that start from now on.
    /// The caller must have completely validated `policy`.
    pub fn activate(&self, policy: Arc<dyn RequestPolicy>, operations: usize) {
        let digest = policy.digest();
        let previous = std::mem::replace(
            &mut *self.policy.write().unwrap_or_else(PoisonError::into_inner),
            policy,
        );
        self.events.emit(
            digest,
            Details::PolicyReloaded {
                previous_digest: previous.digest().hex(),
                operations,
            },
        );
    }

    /// Record a rejected reload; the active policy stays in force.
    pub fn reject_reload(&self, reason: ReloadRejection) {
        self.emit(Details::PolicyReloadRejected { reason });
    }

    /// Records not decided by a request snapshot use the active policy.
    fn emit(&self, details: Details) {
        self.events.emit(self.active_policy().digest(), details);
    }

    /// Stop accepting on shutdown, drain until the deadline, then abort.
    /// No background task may outlive its request except the bounded log writer.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) -> io::Result<()> {
        self.emit(Details::Startup {
            version: env!("CARGO_PKG_VERSION"),
            warning: if self.mode == Mode::Observe {
                Some("OBSERVE MODE: policy violations are forwarded and logged as would_block")
            } else {
                None
            },
        });
        self.emit(Details::Ready);
        let permits = Arc::new(Semaphore::new(self.limits.connections));
        let mut tasks = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        self.emit(Details::Transport {
                            reason: Reason::TransportFailure,
                            request_id: None,
                        });
                    }
                }
                accepted = listener.accept() => {
                    // Accept errors are per-connection (peer reset, ECONNABORTED)
                    // or transient resource exhaustion (EMFILE/ENFILE). Neither may
                    // stop the firewall; report, back off briefly and keep serving.
                    let (socket, _) = match accepted {
                        Ok(accepted) => accepted,
                        Err(_) => {
                            self.emit(Details::Transport {
                                reason: Reason::TransportFailure,
                                request_id: None,
                            });
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        self.emit(Details::Transport {
                            reason: Reason::ConnectionLimit,
                            request_id: None,
                        });
                        continue;
                    };
                    let proxy = Arc::clone(&self);
                    tasks.spawn(async move {
                        let _permit = permit;
                        proxy.connection(socket).await;
                    });
                }
            }
        }
        drop(listener);
        let drained = timeout(self.limits.shutdown_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        self.emit(Details::Shutdown);
        Ok(())
    }

    /// Convenience for the eventual CLI; a signal-registration error stops serving.
    pub async fn serve_until_signal(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate())?;
            self.serve(listener, async {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
            })
            .await
        }
        #[cfg(not(unix))]
        {
            self.serve(listener, async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
        }
    }

    async fn connection(self: Arc<Self>, socket: TcpStream) {
        let socket = match admit(socket, self.limits).await {
            Ok(socket) => socket,
            Err(reason) => {
                self.emit(Details::Transport {
                    reason,
                    request_id: None,
                });
                return;
            }
        };
        let handler = Arc::clone(&self);
        let service = service_fn(move |request| {
            let handler = Arc::clone(&handler);
            async move { Ok::<_, Infallible>(handler.handle(request).await) }
        });
        // One request per connection initially: no idle keep-alive or pool
        // bookkeeping. M5 must justify introducing pooling before release.
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(self.limits.header_timeout)
            .max_header_size(self.limits.header_bytes)
            .max_headers(self.limits.header_count)
            .keep_alive(false);
        let connection = builder.serve_connection(TokioIo::new(socket), service);
        let duration = self.limits.header_timeout + self.limits.request_timeout;
        if !matches!(timeout(duration, connection).await, Ok(Ok(()))) {
            self.emit(Details::Transport {
                reason: Reason::TransportFailure,
                request_id: None,
            });
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<ResponseBody> {
        let started = Instant::now();
        // Snapshot before the request becomes observable through its ID, so
        // a reload that starts after the ID is assigned cannot affect it.
        let policy = self.active_policy();
        let request_id = self.request_ids.fetch_add(1, Ordering::Relaxed);
        let context = RequestContext {
            id: request_id,
            method: ApiMethod::parse(request.method()),
            started,
            digest: policy.digest(),
            client: self
                .trusted_proxy
                .and_then(|form| form.client(request.headers())),
        };
        let deadline = started + self.limits.request_timeout;
        let body_deadline = deadline.min(started + self.limits.body_timeout);
        // Enforce mode refuses a body larger than the operation's schema can
        // produce before reading it (#33). Observe mode reads up to the fixed
        // limit, so the policy can report the same reason as would_block.
        let mut limits = self.limits;
        let limited = match self.mode {
            Mode::Enforce => policy
                .body_limit(request.method(), request.uri().path())
                .filter(|(_, limit)| *limit < limits.body_bytes),
            Mode::Observe => None,
        };
        if let Some((_, limit)) = limited {
            limits.body_bytes = limit;
        }
        let prepared = timeout_at(
            body_deadline,
            prepare(
                request,
                &self.upstream,
                limits,
                self.trusted_proxy.is_some(),
            ),
        )
        .await
        .unwrap_or(Err(Reason::RequestTimeout));
        let request = match prepared {
            Ok(request) => request,
            Err(reason) => {
                let response = rejection(reason);
                let operation = limited
                    .filter(|_| reason == Reason::RequestTooLarge)
                    .map(|(operation, _)| operation);
                self.record(
                    context,
                    Assessment {
                        action: Action::Block,
                        reason,
                        operation,
                    },
                    response.status(),
                    None,
                    Vec::new(),
                );
                return response;
            }
        };

        // This is the only path to forward(): a complete request must receive
        // an explicit policy decision. A policy panic unwinds this connection.
        let mut assessment = assess(self.mode, &request, policy.validate(&request));
        if Instant::now() >= deadline {
            assessment.action = Action::Block;
            assessment.reason = Reason::RequestTimeout;
        }
        if assessment.action == Action::Block {
            let response = rejection(assessment.reason);
            self.record(context, assessment, response.status(), None, Vec::new());
            return response;
        }

        let mut request = request;
        let metadata = browser_metadata(request.headers_mut(), self.mode);
        if self.mode == Mode::Enforce {
            if let Some(operation) = assessment.operation {
                filter_cookies(request.headers_mut(), operation.cookie_names());
            } else {
                request.headers_mut().remove("cookie");
            }
        }
        let (response, failure) = match self.forward(request, deadline, context).await {
            Ok(response) => (response, None),
            Err(reason) => (rejection(reason), Some(reason)),
        };
        self.record(context, assessment, response.status(), failure, metadata);
        response
    }

    fn record(
        &self,
        context: RequestContext,
        assessment: Assessment<'_>,
        status: StatusCode,
        upstream_failure: Option<Reason>,
        metadata_headers: Vec<&'static str>,
    ) {
        self.events.emit(
            context.digest,
            Details::Request(RequestRecord {
                request_id: context.id,
                operation: operation_name(assessment.operation),
                method: context.method,
                decision: assessment.action,
                reason: assessment.reason,
                status: status.as_u16(),
                duration_ms: u64::try_from(context.started.elapsed().as_millis())
                    .unwrap_or(u64::MAX),
                upstream_failure,
                metadata_headers,
                client: context.client,
            }),
        );
    }

    async fn forward(
        &self,
        request: Request<Bytes>,
        deadline: Instant,
        context: RequestContext,
    ) -> Result<Response<ResponseBody>, Reason> {
        let connect_deadline = deadline.min(Instant::now() + self.limits.connect_timeout);
        let socket = timeout_at(
            connect_deadline,
            TcpStream::connect((self.upstream.authority.host(), self.upstream.port)),
        )
        .await
        .map_err(|_| Reason::UpstreamTimeout)?
        .map_err(|_| Reason::UpstreamUnavailable)?;

        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(self.limits.header_bytes);
        let (mut sender, connection) =
            timeout_at(deadline, builder.handshake(TokioIo::new(socket)))
                .await
                .map_err(|_| Reason::UpstreamTimeout)?
                .map_err(|_| Reason::UpstreamUnavailable)?;
        let connection = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = timeout_at(deadline, sender.send_request(request.map(Full::new)))
            .await
            .map_err(|_| Reason::UpstreamTimeout)?
            .map_err(|_| Reason::UpstreamUnavailable)?;
        drop(sender);

        let (mut parts, incoming) = response.into_parts();
        if parts.status == StatusCode::SWITCHING_PROTOCOLS || parts.headers.contains_key(UPGRADE) {
            return Err(Reason::UpstreamUnavailable);
        }
        strip_hop_headers(&mut parts.headers).map_err(|_| Reason::UpstreamUnavailable)?;
        let body = stream(
            incoming,
            deadline,
            self.limits.response_idle,
            self.events.clone(),
            context.digest,
            context.id,
            connection,
        );
        Ok(Response::from_parts(parts, body))
    }
}

/// Names of the browser metadata headers the client sent. Enforce removes them
/// before forwarding; observe forwards the request unchanged and only reports
/// them, so a learning-mode deployment shows what enforce would withhold.
fn browser_metadata(headers: &mut HeaderMap, mode: Mode) -> Vec<&'static str> {
    let present: Vec<_> = BROWSER_METADATA
        .iter()
        .copied()
        .filter(|name| headers.contains_key(*name))
        .collect();
    if mode == Mode::Enforce {
        for name in &present {
            headers.remove(*name);
        }
    }
    present
}

/// Preserve only cookies declared by the matched OpenAPI operation. Cookie
/// syntax and declared values were validated before this point.
fn filter_cookies(headers: &mut HeaderMap, allowed: &[String]) {
    let Some(value) = headers.get("cookie").and_then(|value| value.to_str().ok()) else {
        headers.remove("cookie");
        return;
    };
    let kept: Vec<_> = value
        .split(';')
        .filter_map(|pair| {
            let pair = pair.strip_prefix(' ').unwrap_or(pair);
            let (name, _) = pair.split_once('=')?;
            allowed
                .iter()
                .any(|allowed| allowed == name)
                .then_some(pair)
        })
        .collect();
    if kept.is_empty() {
        headers.remove("cookie");
    } else if let Ok(value) = HeaderValue::from_str(&kept.join("; ")) {
        headers.insert("cookie", value);
    } else {
        headers.remove("cookie");
    }
}

fn rejection(reason: Reason) -> Response<ResponseBody> {
    let status = match reason {
        // Uniform response: no unauthenticated route/method enumeration.
        Reason::UnknownRoute | Reason::MethodNotAllowed => StatusCode::NOT_FOUND,
        Reason::InvalidMediaType | Reason::UnsupportedEncoding => {
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        }
        // The status the backend would give, so client login flows still work.
        Reason::MissingCredentials => StatusCode::UNAUTHORIZED,
        Reason::RequestTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Reason::UriTooLong => StatusCode::URI_TOO_LONG,
        Reason::HeadersTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        Reason::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
        Reason::UnsupportedExpectation => StatusCode::EXPECTATION_FAILED,
        Reason::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
        Reason::UpstreamUnavailable | Reason::ResponseInterrupted => StatusCode::BAD_GATEWAY,
        Reason::PolicyFailure | Reason::Allowed => StatusCode::INTERNAL_SERVER_ERROR,
        Reason::ConnectionLimit => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    let body = Full::new(Bytes::from_static(b"request rejected\n"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;
