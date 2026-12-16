//! Fixed-upstream HTTP/1.1 enforcement. The application cannot serve without a policy.

use crate::event::{Details, EventSink, EventStats, EventWorker, RequestRecord, operation_name};
use crate::gate::{Action, ApiMethod, Assessment, Mode, Reason, RequestPolicy, assess};
use crate::transport::{Limits, prepare, strip_hop_headers};
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Sleep, sleep_until, timeout, timeout_at};

pub use crate::transport::Upstream;

const EVENT_CAPACITY: usize = 1024;

type ResponseBody = UnsyncBoxBody<Bytes, BodyError>;

#[derive(Debug)]
enum BodyError {
    Timeout,
    Upstream,
}

impl fmt::Display for BodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Timeout => "upstream response deadline",
            Self::Upstream => "upstream response interrupted",
        })
    }
}

impl std::error::Error for BodyError {}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A streamed response owns the upstream connection and its absolute/idle deadline.
struct TimedBody {
    incoming: Pin<Box<Incoming>>,
    timer: Pin<Box<Sleep>>,
    idle: Duration,
    deadline: Instant,
    events: EventSink,
    request_id: u64,
    done: bool,
    _connection: AbortOnDrop,
}

impl TimedBody {
    fn interrupted(&mut self) {
        if !self.done {
            self.done = true;
            self.events.emit(Details::Transport {
                reason: Reason::ResponseInterrupted,
                request_id: Some(self.request_id),
            });
        }
    }
}

impl Body for TimedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        if this.timer.as_mut().poll(context).is_ready() {
            this.interrupted();
            return Poll::Ready(Some(Err(BodyError::Timeout)));
        }
        match this.incoming.as_mut().poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                // Hop-by-hop trailers are not forwarded in the initial profile.
                this.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                let next = this.deadline.min(Instant::now() + this.idle);
                this.timer.as_mut().reset(next);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(_))) => {
                this.interrupted();
                Poll::Ready(Some(Err(BodyError::Upstream)))
            }
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.incoming.as_ref().get_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming.as_ref().get_ref().size_hint()
    }
}

impl Drop for TimedBody {
    fn drop(&mut self) {
        if !self.is_end_stream() {
            self.interrupted();
        }
    }
}

pub struct Proxy {
    upstream: Upstream,
    policy: Arc<dyn RequestPolicy>,
    mode: Mode,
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
        writer: W,
    ) -> io::Result<(Self, EventWorker)> {
        let (events, worker) = EventSink::start(writer, mode, policy.digest(), EVENT_CAPACITY)?;
        Ok((
            Self {
                upstream,
                policy,
                mode,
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

    /// Stop accepting on shutdown, drain until the deadline, then abort.
    /// No background task may outlive its request except the bounded log writer.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) -> io::Result<()> {
        self.events.emit(Details::Startup {
            version: env!("CARGO_PKG_VERSION"),
            warning: if self.mode == Mode::Observe {
                Some("OBSERVE MODE: body schema violations are not blocked")
            } else {
                None
            },
        });
        self.events.emit(Details::Ready);
        let permits = Arc::new(Semaphore::new(self.limits.connections));
        let mut tasks = JoinSet::new();
        tokio::pin!(shutdown);
        let outcome = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        self.events.emit(Details::Transport {
                            reason: Reason::TransportFailure,
                            request_id: None,
                        });
                    }
                }
                accepted = listener.accept() => {
                    let (socket, _) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => break Err(error),
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        self.events.emit(Details::Transport {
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
        };
        drop(listener);
        let drained = timeout(self.limits.shutdown_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        self.events.emit(Details::Shutdown);
        outcome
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
            self.events.emit(Details::Transport {
                reason: Reason::TransportFailure,
                request_id: None,
            });
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<ResponseBody> {
        let started = Instant::now();
        let request_id = self.request_ids.fetch_add(1, Ordering::Relaxed);
        let method = ApiMethod::parse(request.method());
        let deadline = started + self.limits.request_timeout;
        let body_deadline = deadline.min(started + self.limits.body_timeout);
        let prepared = timeout_at(
            body_deadline,
            prepare(request, &self.upstream, self.limits),
        )
        .await
        .unwrap_or(Err(Reason::RequestTimeout));
        let request = match prepared {
            Ok(request) => request,
            Err(reason) => {
                let response = rejection(reason);
                self.record(
                    request_id,
                    method,
                    started,
                    Assessment {
                        action: Action::Block,
                        reason,
                        operation: None,
                    },
                    response.status(),
                    None,
                );
                return response;
            }
        };

        // This is the only path to forward(): a complete request must receive
        // an explicit policy decision. A policy panic unwinds this connection.
        let mut assessment = assess(self.mode, &request, self.policy.validate(&request));
        if Instant::now() >= deadline {
            assessment.action = Action::Block;
            assessment.reason = Reason::RequestTimeout;
        }
        if assessment.action == Action::Block {
            let response = rejection(assessment.reason);
            self.record(
                request_id,
                method,
                started,
                assessment,
                response.status(),
                None,
            );
            return response;
        }

        let (response, failure) = match self.forward(request, deadline, request_id).await {
            Ok(response) => (response, None),
            Err(reason) => (rejection(reason), Some(reason)),
        };
        self.record(
            request_id,
            method,
            started,
            assessment,
            response.status(),
            failure,
        );
        response
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        request_id: u64,
        method: Option<ApiMethod>,
        started: Instant,
        assessment: Assessment<'_>,
        status: StatusCode,
        upstream_failure: Option<Reason>,
    ) {
        self.events.emit(Details::Request(RequestRecord {
            request_id,
            operation: operation_name(assessment.operation),
            method,
            decision: assessment.action,
            reason: assessment.reason,
            status: status.as_u16(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            upstream_failure,
        }));
    }

    async fn forward(
        &self,
        request: Request<Bytes>,
        deadline: Instant,
        request_id: u64,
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
        let timer = sleep_until(deadline.min(Instant::now() + self.limits.response_idle));
        let body = TimedBody {
            incoming: Box::pin(incoming),
            timer: Box::pin(timer),
            idle: self.limits.response_idle,
            deadline,
            events: self.events.clone(),
            request_id,
            done: false,
            _connection: connection,
        };
        Ok(Response::from_parts(parts, body.boxed_unsync()))
    }
}

fn rejection(reason: Reason) -> Response<ResponseBody> {
    let status = match reason {
        // Uniform response: no unauthenticated route/method enumeration.
        Reason::UnknownRoute | Reason::MethodNotAllowed => StatusCode::NOT_FOUND,
        Reason::InvalidMediaType | Reason::UnsupportedEncoding => {
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        }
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
