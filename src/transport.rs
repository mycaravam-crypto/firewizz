//! HTTP/1.1 admission and canonical forwarding representation.

use crate::gate::{ApiMethod, Reason};
use crate::route::match_route;
use bytes::{Bytes, BytesMut};
use http::header::{
    CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, EXPECT, HOST, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::uri::Authority;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use std::io;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Upstream {
    pub(crate) authority: Authority,
    pub(crate) port: u16,
}

impl Upstream {
    /// A fixed HTTP service name or IPv4 address with an explicit port.
    /// No client-provided authority, userinfo, base path or redirects.
    pub fn parse(value: &str) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid upstream");
        let uri: Uri = value.parse().map_err(|_| invalid())?;
        if uri.scheme_str() != Some("http") || uri.path() != "/" || uri.query().is_some() {
            return Err(invalid());
        }
        let authority = uri.authority().ok_or_else(invalid)?.clone();
        let host = authority.host();
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            || authority.as_str().contains('@')
        {
            return Err(invalid());
        }
        let port = authority
            .port_u16()
            .filter(|port| *port != 0)
            .ok_or_else(invalid)?;
        Ok(Self { authority, port })
    }
}

/// Initial fixed defaults; M5 measurements will establish the release envelope.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) header_bytes: usize,
    pub(crate) header_count: usize,
    pub(crate) body_bytes: usize,
    pub(crate) connections: usize,
    pub(crate) header_timeout: Duration,
    pub(crate) body_timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) connect_timeout: Duration,
    pub(crate) response_idle: Duration,
    pub(crate) shutdown_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header_bytes: 16 * 1024,
            header_count: 64,
            body_bytes: 1024 * 1024,
            connections: 32,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(3),
            response_idle: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(5),
        }
    }
}

fn check_target(request: &Request<Incoming>) -> Result<(), Reason> {
    let uri = request.uri();
    if request.version() != Version::HTTP_11
        || uri.scheme().is_some()
        || uri.authority().is_some()
        || !uri.path().starts_with('/')
    {
        return Err(Reason::InvalidRequest);
    }
    let target = uri.path_and_query().ok_or(Reason::InvalidRequest)?;
    if target.as_str().len() > 4096 || uri.path().len() > 2048 {
        return Err(Reason::UriTooLong);
    }
    if match_route(&[], uri.path()).is_err() {
        return Err(Reason::InvalidRequest);
    }
    if ApiMethod::parse(request.method()).is_none() {
        return Err(Reason::UnsupportedMethod);
    }
    Ok(())
}

fn one_header(headers: &HeaderMap, name: HeaderName) -> Result<Option<&HeaderValue>, Reason> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Reason::InvalidFraming);
    }
    Ok(first)
}

fn check_headers(headers: &HeaderMap, limits: Limits) -> Result<Option<usize>, Reason> {
    let mut bytes = 0usize;
    let mut count = 0usize;
    for (name, value) in headers {
        bytes = bytes.saturating_add(name.as_str().len() + value.as_bytes().len() + 4);
        count += 1;
    }
    if bytes > limits.header_bytes || count > limits.header_count {
        return Err(Reason::HeadersTooLarge);
    }

    let host = one_header(headers, HOST)?
        .ok_or(Reason::InvalidHost)?
        .to_str()
        .map_err(|_| Reason::InvalidHost)?;
    host_authority(host).ok_or(Reason::InvalidHost)?;

    if headers.contains_key(EXPECT) {
        return Err(Reason::UnsupportedExpectation);
    }
    if headers.contains_key(UPGRADE) || headers.contains_key(TRAILER) {
        return Err(Reason::InvalidFraming);
    }

    if let Some(encoding) = one_header(headers, CONTENT_ENCODING)?
        && !encoding.as_bytes().eq_ignore_ascii_case(b"identity")
    {
        return Err(Reason::UnsupportedEncoding);
    }

    let length = one_header(headers, CONTENT_LENGTH)?;
    let transfer = one_header(headers, TRANSFER_ENCODING)?;
    if let Some(encoding) = transfer
        && (length.is_some() || !encoding.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Err(Reason::InvalidFraming);
    }

    length
        .map(|value| {
            let text = value.to_str().map_err(|_| Reason::InvalidFraming)?;
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Reason::InvalidFraming);
            }
            let length = text.parse::<u64>().map_err(|_| Reason::RequestTooLarge)?;
            if length > limits.body_bytes as u64 {
                return Err(Reason::RequestTooLarge);
            }
            usize::try_from(length).map_err(|_| Reason::RequestTooLarge)
        })
        .transpose()
}

fn connection_tokens(headers: &HeaderMap) -> Result<Vec<HeaderName>, Reason> {
    let mut tokens = Vec::new();
    for value in headers.get_all(CONNECTION).iter() {
        let text = value.to_str().map_err(|_| Reason::InvalidFraming)?;
        for token in text.split(',') {
            let name = HeaderName::from_bytes(token.trim().as_bytes())
                .map_err(|_| Reason::InvalidFraming)?;
            // Never let a connection option remove framing or security fields.
            if matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "content-type"
                    | "content-encoding"
                    | "authorization"
                    | "cookie"
                    | "expect"
                    | "upgrade"
            ) {
                return Err(Reason::InvalidFraming);
            }
            tokens.push(name);
        }
    }
    Ok(tokens)
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), Reason> {
    for name in connection_tokens(headers)? {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Ok(())
}

pub(crate) async fn prepare(
    request: Request<Incoming>,
    upstream: &Upstream,
    limits: Limits,
    trusted_proxy: bool,
) -> Result<Request<Bytes>, Reason> {
    check_target(&request)?;
    let length = check_headers(request.headers(), limits)?;
    let (mut parts, mut incoming) = request.into_parts();
    // Reject malformed Connection options before reading the body.
    strip_hop_headers(&mut parts.headers)?;
    crate::forwarding::apply(&mut parts.headers, trusted_proxy)?;

    let mut body = BytesMut::new();
    while let Some(frame) = incoming.frame().await {
        let data = frame
            .map_err(|_| Reason::InvalidFraming)?
            .into_data()
            .map_err(|_| Reason::InvalidFraming)?;
        if data.len() > limits.body_bytes.saturating_sub(body.len()) {
            return Err(Reason::RequestTooLarge);
        }
        body.extend_from_slice(&data);
    }
    if length.is_some_and(|length| length != body.len()) {
        return Err(Reason::InvalidFraming);
    }
    let body = body.freeze();

    // Policy validation sees the exact end-to-end headers and bytes forwarded.
    // The sole authority comes from trusted configuration.
    parts.headers.insert(
        HOST,
        HeaderValue::from_str(upstream.authority.as_str()).map_err(|_| Reason::PolicyFailure)?,
    );
    parts.headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).map_err(|_| Reason::PolicyFailure)?,
    );
    Ok(Request::from_parts(parts, body))
}

/// A Host-style authority: a non-empty host without userinfo and an optional
/// port. `http::Authority` accepts any text after the last colon, so the port
/// must also be checked: absent, or 1 to 5 digits within the u16 range
/// (RFC 9110 section 7.2 with RFC 3986 section 3.2.3).
pub(crate) fn host_authority(value: &str) -> Option<Authority> {
    let authority: Authority = value.parse().ok()?;
    if authority.host().is_empty() || value.contains('@') {
        return None;
    }
    let port_ok = match value.strip_prefix(authority.host())? {
        "" => true,
        rest => rest.strip_prefix(':').is_some_and(|port| {
            (1..=5).contains(&port.len())
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        }),
    };
    port_ok.then_some(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_is_a_fixed_http_authority() {
        let upstream = Upstream::parse("http://api:8080").unwrap();
        assert_eq!(upstream.authority.host(), "api");
        assert_eq!(upstream.port, 8080);
        for value in [
            "https://api:8080",
            "http://api",
            "http://api:0",
            "http://api:8080/path",
            "http://api:8080/?query",
            "http://user@api:8080",
            "api:8080",
        ] {
            assert!(Upstream::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn hop_and_forwarding_headers_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("close, x-transient"));
        headers.insert("x-transient", HeaderValue::from_static("remove"));
        headers.insert("forwarded", HeaderValue::from_static("remove"));
        headers.insert("x-forwarded-host", HeaderValue::from_static("remove"));
        headers.insert("x-real-ip", HeaderValue::from_static("remove"));
        headers.insert("authorization", HeaderValue::from_static("keep"));
        strip_hop_headers(&mut headers).unwrap();
        crate::forwarding::apply(&mut headers, false).unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["authorization"], "keep");
    }

    #[test]
    fn framing_critical_connection_options_are_rejected() {
        for value in ["content-length", "host", "authorization", "upgrade", ""] {
            let mut headers = HeaderMap::new();
            headers.insert(CONNECTION, HeaderValue::from_str(value).unwrap());
            assert_eq!(strip_hop_headers(&mut headers), Err(Reason::InvalidFraming));
        }
    }

    #[test]
    fn declared_lengths_and_encodings_are_checked() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.test"));
        let limits = Limits {
            body_bytes: 8,
            ..Limits::default()
        };
        assert_eq!(check_headers(&headers, limits), Ok(None));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("8"));
        assert_eq!(check_headers(&headers, limits), Ok(Some(8)));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("8"));
        assert_eq!(check_headers(&headers, limits), Err(Reason::InvalidFraming));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("9"));
        assert_eq!(
            check_headers(&headers, limits),
            Err(Reason::RequestTooLarge)
        );
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(check_headers(&headers, limits), Err(Reason::InvalidFraming));
        headers.remove(CONTENT_LENGTH);
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            check_headers(&headers, limits),
            Err(Reason::UnsupportedEncoding)
        );
    }
}
