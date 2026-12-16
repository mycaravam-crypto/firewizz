//! Fixed formats for the infrastructure headers Firewizz forwards (#36).
//!
//! Applications cannot declare these headers, so the spec says nothing about
//! their values. Instead each one must match a strict subset of its RFC 9110 /
//! RFC 6265 grammar within a short length limit. This rejects unknown payloads
//! carried in these headers without any attack signatures or configuration.
//! Browser metadata is not checked here: enforce mode never forwards it.
use http::HeaderMap;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, ORIGIN,
};

const MAX_CREDENTIALS: usize = 4096;
const MAX_LIST: usize = 1024;
const MAX_SHORT: usize = 256;

/// Whether every forwarded infrastructure header present has its fixed
/// format. Duplicates are rejected by the parameter check before this runs.
pub(crate) fn valid(headers: &HeaderMap) -> bool {
    check(headers, AUTHORIZATION, MAX_CREDENTIALS, authorization)
        && check(headers, COOKIE, MAX_CREDENTIALS, cookie)
        && check(headers, CONTENT_TYPE, MAX_SHORT, media_type)
        && check(headers, ACCEPT, MAX_LIST, |value| list(value, media_type))
        && check(headers, ACCEPT_ENCODING, MAX_SHORT, |value| {
            value.is_empty() || list(value, coding)
        })
        && check(headers, ORIGIN, MAX_SHORT, origin)
}

fn check(headers: &HeaderMap, name: HeaderName, max: usize, format: impl Fn(&str) -> bool) -> bool {
    headers
        .get_all(name)
        .iter()
        .all(|value| value.len() <= max && value.to_str().is_ok_and(&format))
}

fn tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(tchar)
}

fn ows(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// `scheme SP token68`, which covers Bearer and Basic. Auth-param lists
/// (Digest) are not admitted.
fn authorization(value: &str) -> bool {
    let Some((scheme, credentials)) = value.split_once(' ') else {
        return false;
    };
    let padding = credentials.len() - credentials.trim_end_matches('=').len();
    let body = &credentials[..credentials.len() - padding];
    token(scheme)
        && !body.is_empty()
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

/// `name=value` pairs separated by `;` (a following space is optional).
fn cookie(value: &str) -> bool {
    value.split(';').all(|pair| {
        let pair = pair.strip_prefix(' ').unwrap_or(pair);
        pair.split_once('=').is_some_and(|(name, value)| {
            let value = value
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'))
                .unwrap_or(value);
            token(name)
                && value.bytes().all(|byte| {
                    matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
                })
        })
    })
}

/// `type/subtype` with `;name=value` parameters. Wildcards are tchars, so
/// Accept's media ranges use the same rule. Quoted values may not contain
/// `"`, `\`, `,` or `;`.
fn media_type(value: &str) -> bool {
    let mut parts = value.split(';');
    parts
        .next()
        .and_then(|essence| ows(essence).split_once('/'))
        .is_some_and(|(kind, subtype)| token(kind) && token(subtype))
        && parts.all(parameter)
}

/// A content coding with optional parameters such as `;q=0.8`.
fn coding(value: &str) -> bool {
    let mut parts = value.split(';');
    parts.next().is_some_and(|name| token(ows(name))) && parts.all(parameter)
}

fn parameter(part: &str) -> bool {
    ows(part).split_once('=').is_some_and(|(name, value)| {
        let quoted = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .is_some_and(|inner| {
                inner
                    .bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            });
        token(name) && (token(value) || quoted)
    })
}

/// A comma-separated list without empty elements.
fn list(value: &str, element: impl Fn(&str) -> bool) -> bool {
    value.split(',').all(|item| element(ows(item)))
}

/// `null` or a serialized origin: `http`/`https`, a host and an optional port.
fn origin(value: &str) -> bool {
    if value == "null" {
        return true;
    }
    let Some(authority) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    let (host_ok, port) = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((v6, rest)) => (
                v6.parse::<std::net::Ipv6Addr>().is_ok(),
                match rest {
                    "" => None,
                    _ => match rest.strip_prefix(':') {
                        Some(port) => Some(port),
                        None => return false,
                    },
                },
            ),
            None => return false,
        },
        None => {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            let host_ok = !host.is_empty()
                && host.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'.')
                });
            (host_ok, port)
        }
    };
    // Five digits at most, so the parse below cannot be fed a huge number.
    host_ok
        && port.is_none_or(|port| {
            !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn with(name: HeaderName, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(value).unwrap());
        headers
    }

    fn accepts(name: HeaderName, values: &[&str]) {
        for value in values {
            assert!(
                valid(&with(name.clone(), value)),
                "{name}: {value:?} rejected"
            );
        }
    }

    fn rejects(name: HeaderName, values: &[&str]) {
        for value in values {
            assert!(
                !valid(&with(name.clone(), value)),
                "{name}: {value:?} admitted"
            );
        }
    }

    #[test]
    fn absent_headers_are_valid() {
        assert!(valid(&HeaderMap::new()));
    }

    #[test]
    fn authorization_is_a_scheme_and_one_token() {
        accepts(
            AUTHORIZATION,
            &[
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln-_",
                "Basic dXNlcjpwYXNz",
                "Basic dXNlcg==",
            ],
        );
        rejects(
            AUTHORIZATION,
            &[
                "Bearer",
                "Bearer ",
                "Bearer  token",
                "Bearer a b",
                "Bearer ${jndi:ldap://x/a}",
                "Bearer tok\"en",
                "Digest username=\"a\", realm=\"b\"",
                "Bearer ==",
            ],
        );
        rejects(
            AUTHORIZATION,
            &[&format!("Bearer {}", "a".repeat(MAX_CREDENTIALS))],
        );
    }

    #[test]
    fn cookie_is_a_list_of_name_value_pairs() {
        accepts(
            COOKIE,
            &[
                "refreshToken=eyJhbGciOiJIUzI1NiJ9.e30.sig",
                "a=1; b=2",
                "a=1;b=2",
                "empty=",
                "quoted=\"v\"",
                // RFC 6265 cookie-octets include `$ { } : /`, so the format
                // alone cannot reject this. Forwarding only declared cookies,
                // validated against their schema, is the follow-up (#36).
                "a=${jndi:ldap://x/a}",
            ],
        );
        rejects(
            COOKIE,
            &[
                "",
                "novalue",
                "a=1; ",
                "a=1;; b=2",
                "a=b c",
                "a=x,y",
                "a=\\x",
                "=v",
                "a=${jndi:ldap://x/a} b",
                "a=\"unterminated",
            ],
        );
    }

    #[test]
    fn content_type_and_accept_are_media_types() {
        accepts(
            CONTENT_TYPE,
            &[
                "application/json",
                "application/json; charset=utf-8",
                "text/plain;charset=\"utf-8\"",
            ],
        );
        rejects(
            CONTENT_TYPE,
            &[
                "",
                "json",
                "application/",
                "application/json; charset",
                "application/json; =utf-8",
                "%{(#_='multipart/form-data').(#cmd='id')}",
                "application/json; a=\"x\\y\"",
            ],
        );
        accepts(
            ACCEPT,
            &[
                "application/json, text/plain, */*",
                "*/*",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ],
        );
        rejects(
            ACCEPT,
            &[
                "",
                "application/json,",
                ", */*",
                "text/html;;q=1",
                "a/b, ${x}",
            ],
        );
    }

    #[test]
    fn accept_encoding_is_a_coding_list() {
        accepts(
            ACCEPT_ENCODING,
            &[
                "gzip",
                "gzip, deflate, br, zstd",
                "gzip;q=1.0, identity; q=0.5, *;q=0",
                "",
            ],
        );
        rejects(
            ACCEPT_ENCODING,
            &["gzip,", "gzip deflate", "gzip;q", "${jndi}"],
        );
    }

    #[test]
    fn origin_is_a_serialized_origin() {
        accepts(
            ORIGIN,
            &[
                "https://app.example",
                "http://127.0.0.1:8091",
                "https://shifty.vi0lins.de",
                "http://[::1]:8080",
                "https://[2001:db8::1]",
                "null",
            ],
        );
        rejects(
            ORIGIN,
            &[
                "",
                "app.example",
                "https://",
                "https://App.Example",
                "https://app.example/",
                "https://app.example/path",
                "https://user@app.example",
                "https://app.example:",
                "https://app.example:99999",
                "ftp://app.example",
                "chrome-extension://abc",
                "https://[::1",
                "https://[not-v6]",
                "https://app.example?x",
            ],
        );
    }

    #[test]
    fn non_ascii_values_are_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert(
            ORIGIN,
            HeaderValue::from_bytes(b"https://\xc3\xa4.example").unwrap(),
        );
        assert!(!valid(&headers));
    }
}
