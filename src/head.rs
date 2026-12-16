//! Pre-admission for one-request connections. Hyper normalizes equal duplicate
//! Content-Length and combined Transfer-Encoding/Content-Length before the
//! service runs. Inspect the same httparse header representation first, then
//! replay the original bytes unchanged. No second request can bypass this step.

use crate::gate::Reason;
use crate::transport::Limits;
use bytes::{Buf, Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub(crate) struct PrefixIo {
    prefix: Bytes,
    socket: TcpStream,
}

impl AsyncRead for PrefixIo {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let count = buffer.remaining().min(this.prefix.len());
            buffer.put_slice(&this.prefix[..count]);
            this.prefix.advance(count);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.socket).poll_read(context, buffer)
    }
}

impl AsyncWrite for PrefixIo {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(context, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(context)
    }
}

fn inspect(bytes: &[u8], header_count: usize) -> Result<bool, Reason> {
    let mut headers = vec![httparse::EMPTY_HEADER; header_count];
    let mut request = httparse::Request::new(&mut headers);
    let parsed = request.parse(bytes).map_err(|error| {
        if error == httparse::Error::TooManyHeaders {
            Reason::HeadersTooLarge
        } else {
            Reason::InvalidFraming
        }
    })?;
    let httparse::Status::Complete(end) = parsed else {
        return Ok(false);
    };
    let head = &bytes[..end];
    // httparse accepts LF-only lines; the supported profile requires CRLF.
    if !head.ends_with(b"\r\n\r\n")
        || head.starts_with(b"\r\n")
        || head.split(|byte| *byte == b'\n').skip(1).any(|line| {
            line.first()
                .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
        })
        || head.iter().enumerate().any(|(index, byte)| match *byte {
            b'\n' => index == 0 || head[index - 1] != b'\r',
            b'\r' => head.get(index + 1) != Some(&b'\n'),
            _ => false,
        })
    {
        return Err(Reason::InvalidFraming);
    }

    let mut length = 0;
    let mut transfer = 0;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            length += 1;
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            transfer += 1;
        }
    }
    if length > 1 || transfer > 1 || (length != 0 && transfer != 0) {
        return Err(Reason::InvalidFraming);
    }
    Ok(true)
}

/// `None` when the peer closes before sending any byte: a TCP readiness probe
/// (`firewizz health`) carries no request, so it gets no response or event.
async fn read_head(socket: &mut TcpStream, limits: Limits) -> Result<Option<Bytes>, Reason> {
    let mut prefix = BytesMut::new();
    let mut chunk = [0; 4096];
    loop {
        let remaining = limits.header_bytes.saturating_sub(prefix.len());
        if remaining == 0 {
            return Err(Reason::HeadersTooLarge);
        }
        let capacity = remaining.min(chunk.len());
        let count = socket
            .read(&mut chunk[..capacity])
            .await
            .map_err(|_| Reason::TransportFailure)?;
        if count == 0 {
            return if prefix.is_empty() {
                Ok(None)
            } else {
                Err(Reason::InvalidFraming)
            };
        }
        let scan_from = prefix.len().saturating_sub(3);
        prefix.extend_from_slice(&chunk[..count]);
        // Scan only the new bytes plus delimiter overlap; parse the complete
        // head once rather than repeatedly parsing every slow-client prefix.
        let tail = &prefix[scan_from..];
        if tail.windows(4).any(|part| part == b"\r\n\r\n")
            || tail.windows(2).any(|part| part == b"\n\n")
            || tail.windows(3).any(|part| part == b"\n\r\n")
        {
            return if inspect(&prefix, limits.header_count)? {
                Ok(Some(prefix.freeze()))
            } else {
                Err(Reason::InvalidFraming)
            };
        }
    }
}

/// A rejection may close without a response if the peer is already gone.
/// Constant responses contain no untrusted material or policy information.
pub(crate) async fn admit(
    mut socket: TcpStream,
    limits: Limits,
) -> Result<Option<PrefixIo>, Reason> {
    let result = timeout(limits.header_timeout, read_head(&mut socket, limits))
        .await
        .unwrap_or(Err(Reason::RequestTimeout));
    match result {
        Ok(prefix) => Ok(prefix.map(|prefix| PrefixIo { prefix, socket })),
        Err(reason) => {
            let response: &[u8] = match reason {
                Reason::HeadersTooLarge => {
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                }
                Reason::RequestTimeout => {
                    b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                }
                _ => b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            };
            let _ = timeout(Duration::from_secs(1), socket.write_all(response)).await;
            Err(reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_preserves_body_bytes_and_handles_partial_headers() {
        assert_eq!(inspect(b"GET / HTTP/1.1\r\nHost:", 64), Ok(false));
        assert_eq!(
            inspect(
                b"POST / HTTP/1.1\r\nHost: api\r\nContent-Length: 2\r\n\r\n{}",
                64
            ),
            Ok(true)
        );
        assert_eq!(
            inspect(b"GET / HTTP/1.1\r\nHost: api\r\nX-Test: a\r\n\r\n", 1),
            Err(Reason::HeadersTooLarge)
        );
    }

    #[test]
    fn preflight_rejects_normalized_or_non_crlf_framing() {
        let cases: &[&[u8]] = &[
            b"POST / HTTP/1.1\r\nHost: api\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: api\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\nHost: api\n\n",
            b"GET / HTTP/1.1\r\nHost: api\n\r\n",
        ];
        for input in cases {
            assert_eq!(inspect(input, 64), Err(Reason::InvalidFraming));
        }
    }
}
