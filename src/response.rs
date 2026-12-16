//! Bounded streaming of unvalidated upstream response bodies.

use crate::event::{Details, EventSink};
use crate::gate::{PolicyDigest, Reason};
use bytes::Bytes;
use http_body_util::{BodyExt, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep, sleep_until};

pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, BodyError>;

#[derive(Debug)]
pub(crate) enum BodyError {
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

pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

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
    digest: PolicyDigest,
    request_id: u64,
    done: bool,
    _connection: AbortOnDrop,
}

impl TimedBody {
    fn interrupted(&mut self) {
        if !self.done {
            self.done = true;
            self.events.emit(
                self.digest,
                Details::Transport {
                    reason: Reason::ResponseInterrupted,
                    request_id: Some(self.request_id),
                },
            );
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

pub(crate) fn stream(
    incoming: Incoming,
    deadline: Instant,
    idle: Duration,
    events: EventSink,
    digest: PolicyDigest,
    request_id: u64,
    connection: AbortOnDrop,
) -> ResponseBody {
    let timer = sleep_until(deadline.min(Instant::now() + idle));
    TimedBody {
        incoming: Box::pin(incoming),
        timer: Box::pin(timer),
        idle,
        deadline,
        events,
        digest,
        request_id,
        done: false,
        _connection: connection,
    }
    .boxed_unsync()
}
