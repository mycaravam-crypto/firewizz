//! Scalar path, query and header parameter compilation and validation.
use crate::schema::{CompileError, Compiler, Kind, Schema, child, keys, object, string};
use http::{HeaderMap, HeaderName};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_PARAMETERS: usize = 32;
const MAX_QUERY_BYTES: usize = 2048;

// Transport and backend authentication fields are outside the application
// parameter contract. M3 validates framing, removes forwarding metadata
// except the trusted proxy's validated headers, and rewrites Host before invoking the policy. The second group is
// metadata every browser attaches to fetch/XHR requests (#24). Clients may
// send it; in enforce mode the names in BROWSER_METADATA never reach the
// backend.
const INFRASTRUCTURE: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "authorization",
    "cookie",
    "accept",
    "accept-encoding",
    "user-agent",
    "accept-language",
    "origin",
    "referer",
    "cache-control",
    "pragma",
    "priority",
    "dnt",
    "sec-gpc",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

/// Client metadata the backend does not need: admitted so browsers work, but
/// removed before forwarding in enforce mode, so its unvalidated values never
/// reach the application (#26 A1). Origin, Accept and Accept-Encoding stay:
/// CORS and content negotiation depend on them.
pub(crate) const BROWSER_METADATA: &[&str] = &[
    "user-agent",
    "accept-language",
    "referer",
    "cache-control",
    "pragma",
    "priority",
    "dnt",
    "sec-gpc",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

#[derive(PartialEq, Eq)]
enum Location {
    Path(usize),
    Query,
    Header(HeaderName),
    Cookie,
}

struct Parameter {
    name: String,
    location: Location,
    required: bool,
    schema: Schema,
}

/// The declared parameters, and the longest query string they admit (#33).
pub(crate) struct Parameters(Vec<Parameter>, usize);

fn visible_ascii(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// Names an application cannot declare: infrastructure headers, and fields
/// the transport owns or removes before validation.
pub(crate) fn infrastructure_or_reserved(header: &HeaderName) -> bool {
    INFRASTRUCTURE.contains(&header.as_str())
        || matches!(
            header.as_str(),
            "connection"
                | "transfer-encoding"
                | "upgrade"
                | "trailer"
                | "expect"
                | "forwarded"
                | "x-real-ip"
        )
        || header.as_str().starts_with("x-forwarded-")
}

pub(crate) fn unreserved(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn cookie_octets(value: &str) -> bool {
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    value.bytes().all(|byte| {
        matches!(
            byte,
            0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e
        )
    })
}

pub(crate) fn cookie_values(header: Option<&http::HeaderValue>) -> Option<BTreeMap<&str, &str>> {
    let mut values = BTreeMap::new();
    let Some(header) = header else {
        return Some(values);
    };
    let header = header.to_str().ok()?;
    if header.len() > 4096 || header.is_empty() {
        return None;
    }
    for pair in header.split(';') {
        let pair = pair.strip_prefix(' ').unwrap_or(pair);
        let (name, value) = pair.split_once('=')?;
        if !unreserved(name)
            || !cookie_octets(value)
            || values.len() >= MAX_PARAMETERS
            || values.insert(name, value).is_some()
        {
            return None;
        }
    }
    Some(values)
}

/// `name=value` pairs joined by `&`: every declared query parameter at its
/// longest text. Values are unreserved ASCII, one byte per character.
fn max_query(parameters: &[Parameter]) -> usize {
    let mut total = 0u64;
    let mut count = 0u64;
    for parameter in parameters {
        if parameter.location != Location::Query {
            continue;
        }
        let Some(text) = parameter.schema.max_text else {
            return MAX_QUERY_BYTES;
        };
        count += 1;
        total = total
            .saturating_add(parameter.name.len() as u64 + 1)
            .saturating_add(text);
    }
    if count == 0 {
        return MAX_QUERY_BYTES;
    }
    let total = total.saturating_add(count - 1);
    usize::try_from(total).map_or(MAX_QUERY_BYTES, |total| total.min(MAX_QUERY_BYTES))
}

pub(crate) fn query_values(query: Option<&str>) -> Option<BTreeMap<&str, &str>> {
    let mut values = BTreeMap::new();
    if let Some(query) = query {
        if query.len() > MAX_QUERY_BYTES || query.is_empty() {
            return None;
        }
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=')?;
            if !unreserved(name)
                || !unreserved(value)
                || values.len() >= MAX_PARAMETERS
                || values.insert(name, value).is_some()
            {
                return None;
            }
        }
    }
    Some(values)
}

impl Parameters {
    pub(crate) fn compile(
        compiler: &mut Compiler<'_>,
        template: &str,
        sources: [(&str, Option<&Value>); 2],
    ) -> Result<Self, CompileError> {
        let template_parts: Vec<_> = template.split('/').collect();
        let mut parameters: Vec<Parameter> = Vec::new();
        for (pointer, value) in sources {
            let Some(value) = value else { continue };
            let list = value
                .as_array()
                .ok_or_else(|| CompileError::new(pointer, "expected parameter array"))?;
            for (index, value) in list.iter().enumerate() {
                let pointer = child(pointer, &index.to_string());
                if parameters.len() >= MAX_PARAMETERS {
                    return Err(CompileError::new(&pointer, "parameter limit"));
                }
                let source = object(value, &pointer)?;
                keys(
                    source,
                    &[
                        "name",
                        "in",
                        "description",
                        "required",
                        "deprecated",
                        "allowEmptyValue",
                        "allowReserved",
                        "style",
                        "explode",
                        "schema",
                        "example",
                        "examples",
                    ],
                    &pointer,
                )?;
                let name = string(source, "name", &pointer)?;
                if !unreserved(name) {
                    return Err(CompileError::new(&pointer, "unsupported parameter name"));
                }
                let required = source
                    .get("required")
                    .map_or(Some(false), Value::as_bool)
                    .ok_or_else(|| CompileError::new(&pointer, "required must be boolean"))?;
                let (location, style, explode) = match string(source, "in", &pointer)? {
                    "path" => {
                        let marker = format!("{{{name}}}");
                        let index = template_parts
                            .iter()
                            .position(|part| *part == marker.as_str())
                            .filter(|_| required)
                            .ok_or_else(|| {
                                CompileError::new(
                                    &pointer,
                                    "path parameter must match template and be required",
                                )
                            })?;
                        (Location::Path(index), "simple", false)
                    }
                    "query" => (Location::Query, "form", true),
                    "cookie" => (Location::Cookie, "form", true),
                    "header" => {
                        let header = HeaderName::from_bytes(name.as_bytes())
                            .map_err(|_| CompileError::new(&pointer, "invalid header name"))?;
                        if infrastructure_or_reserved(&header) {
                            return Err(CompileError::new(
                                &pointer,
                                "reserved infrastructure header",
                            ));
                        }
                        (Location::Header(header), "simple", false)
                    }
                    _ => {
                        return Err(CompileError::new(
                            &pointer,
                            "unsupported parameter location",
                        ));
                    }
                };
                if source
                    .get("style")
                    .is_some_and(|value| value.as_str() != Some(style))
                    || source
                        .get("explode")
                        .is_some_and(|value| value.as_bool() != Some(explode))
                    || ["allowEmptyValue", "allowReserved"].iter().any(|key| {
                        source
                            .get(*key)
                            .is_some_and(|value| value.as_bool() != Some(false))
                    })
                {
                    return Err(CompileError::new(
                        &pointer,
                        "unsupported parameter serialization",
                    ));
                }
                if parameters.iter().any(|parameter| {
                    parameter.location == location
                        && (matches!(location, Location::Path(_) | Location::Header(_))
                            || parameter.name == name)
                }) {
                    return Err(CompileError::new(
                        &pointer,
                        "duplicate parameter declaration",
                    ));
                }
                let schema_value = source
                    .get("schema")
                    .ok_or_else(|| CompileError::new(&pointer, "parameter schema required"))?;
                let schema = compiler.compile(schema_value, &child(&pointer, "schema"))?;
                if !matches!(schema.kind, Kind::String | Kind::Integer | Kind::Boolean) {
                    return Err(CompileError::new(
                        &pointer,
                        "only scalar parameters supported",
                    ));
                }
                parameters.push(Parameter {
                    name: name.to_owned(),
                    location,
                    required,
                    schema,
                });
            }
        }
        for (index, part) in template_parts.iter().enumerate() {
            if part.starts_with('{')
                && !parameters
                    .iter()
                    .any(|parameter| parameter.location == Location::Path(index))
            {
                return Err(CompileError::new(
                    sources[1].0,
                    "missing path parameter declaration",
                ));
            }
        }
        let max_query = max_query(&parameters);
        Ok(Self(parameters, max_query))
    }

    pub(crate) fn cookie_names(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|parameter| matches!(&parameter.location, Location::Cookie))
            .map(|parameter| parameter.name.clone())
            .collect()
    }

    /// `credentials` are the operation's `apiKey` header names (#39): admitted
    /// like declared headers, with a visible-ASCII value of bounded length.
    pub(crate) fn valid(
        &self,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        credentials: &[HeaderName],
    ) -> bool {
        if query.is_some_and(|query| query.len() > self.1) {
            return false;
        }
        let Some(query) = query_values(query) else {
            return false;
        };
        let path: Vec<_> = path.split('/').collect();
        if query.keys().any(|name| {
            !self.0.iter().any(|parameter| {
                parameter.location == Location::Query && parameter.name.as_str() == *name
            })
        }) {
            return false;
        }
        if headers.len() > 64 {
            return false;
        }
        for name in headers.keys() {
            if headers.get_all(name).iter().count() != 1
                || (!INFRASTRUCTURE.contains(&name.as_str())
                    && !crate::forwarding::TRUSTED_HEADERS.contains(&name.as_str())
                    && !credentials.contains(name)
                    && !self.0.iter().any(|parameter| {
                        matches!(&parameter.location, Location::Header(header) if header == name)
                    }))
            {
                return false;
            }
        }
        for name in credentials {
            if let Some(value) = headers.get(name)
                && !value.to_str().is_ok_and(|value| {
                    value.len() <= crate::security::MAX_CREDENTIAL_HEADER && visible_ascii(value)
                })
            {
                return false;
            }
        }
        for parameter in &self.0 {
            let value = match &parameter.location {
                Location::Path(index) => path.get(*index).copied(),
                Location::Query => query.get(parameter.name.as_str()).copied(),
                Location::Header(name) => match headers.get(name) {
                    Some(value) => match value.to_str() {
                        Ok(value) => Some(value),
                        Err(_) => return false,
                    },
                    None => None,
                },
                Location::Cookie => match cookie_values(headers.get("cookie")) {
                    Some(values) => values.get(parameter.name.as_str()).copied(),
                    None => return false,
                },
            };
            match value {
                Some(value)
                    if (!matches!(&parameter.location, Location::Header(_))
                        && !unreserved(value))
                        || (matches!(&parameter.location, Location::Header(_))
                            && !visible_ascii(value))
                        || !parameter.schema.scalar(value) =>
                {
                    return false;
                }
                None if parameter.required => return false,
                _ => {}
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use serde_json::json;

    #[test]
    fn scalar_parameters_are_required_typed_and_bounded() {
        let doc = json!({});
        let value = json!([
            {"name":"id","in":"path","required":true,"schema":{"type":"integer","minimum":1,"maximum":99}},
            {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":10}},
            {"name":"X-Tenant","in":"header","required":true,"schema":{"type":"string","maxLength":8}}
        ]);
        let params = Parameters::compile(
            &mut Compiler::new(&doc),
            "/items/{id}",
            [("/path", None), ("/op", Some(&value))],
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-tenant", HeaderValue::from_static("alpha"));
        assert!(params.valid("/items/1", Some("limit=10"), &headers, &[]));
        for query in [
            "limit=0",
            "limit=11",
            "limit=01",
            "limit=1&limit=2",
            "limit=%31",
            "limit=1&extra=2",
            "limit=",
            "limit=+1",
            "",
        ] {
            assert!(
                !params.valid("/items/1", Some(query), &headers, &[]),
                "{query}"
            );
        }
        assert!(!params.valid("/items/100", None, &headers, &[]));
        headers.append("x-tenant", HeaderValue::from_static("beta"));
        assert!(!params.valid("/items/1", None, &headers, &[]));
        headers.remove("x-tenant");
        assert!(!params.valid("/items/1", None, &headers, &[]));
    }

    #[test]
    fn stripped_metadata_is_admitted_and_excludes_negotiation_headers() {
        for name in BROWSER_METADATA {
            assert!(INFRASTRUCTURE.contains(name), "{name}");
        }
        for kept in [
            "origin",
            "accept",
            "accept-encoding",
            "authorization",
            "cookie",
        ] {
            assert!(!BROWSER_METADATA.contains(&kept), "{kept}");
        }
    }

    #[test]
    fn browser_metadata_headers_pass_once_and_cannot_be_declared() {
        let doc = json!({});
        let params = Parameters::compile(
            &mut Compiler::new(&doc),
            "/items",
            [("/path", None), ("/op", None)],
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("accept-language", "de-DE,de;q=0.9,en;q=0.8"),
            ("origin", "https://app.example"),
            ("referer", "https://app.example/plan?week=1"),
            ("sec-fetch-site", "same-origin"),
            ("sec-ch-ua", "\"Chromium\";v=\"131\""),
            ("priority", "u=1, i"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        assert!(params.valid("/items", None, &headers, &[]));
        headers.append("origin", HeaderValue::from_static("https://other.example"));
        assert!(!params.valid("/items", None, &headers, &[]));
        let declared =
            json!([{"name":"Origin","in":"header","schema":{"type":"string","maxLength":5}}]);
        assert!(
            Parameters::compile(
                &mut Compiler::new(&doc),
                "/items",
                [("/path", None), ("/op", Some(&declared))]
            )
            .is_err()
        );
    }

    #[test]
    fn cookie_parameters_are_schema_checked_and_required() {
        let doc = json!({});
        let value = json!([
            {"name":"session","in":"cookie","required":true,"schema":{"type":"string","maxLength":16}},
            {"name":"theme","in":"cookie","schema":{"type":"string","maxLength":5,"enum":["dark","light"]}}
        ]);
        let params = Parameters::compile(
            &mut Compiler::new(&doc),
            "/items",
            [("/path", None), ("/op", Some(&value))],
        )
        .unwrap();
        assert_eq!(params.cookie_names(), vec!["session", "theme"]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            "session=abc; theme=dark; tracking=x".parse().unwrap(),
        );
        assert!(params.valid("/items", None, &headers, &[]));
        headers.insert("cookie", "session=abc; theme=blue".parse().unwrap());
        assert!(!params.valid("/items", None, &headers, &[]));
        headers.insert("cookie", "theme=dark".parse().unwrap());
        assert!(!params.valid("/items", None, &headers, &[]));
        headers.insert("cookie", "session=abc; session=def".parse().unwrap());
        assert!(!params.valid("/items", None, &headers, &[]));
    }

    #[test]
    fn unsafe_text_classes_cannot_appear_in_parameter_values() {
        // #37: the ASCII parameter profile already excludes every class the
        // body safe-string default rejects, tab and newline included.
        let doc = json!({});
        let value = json!([
            {"name":"q","in":"query","schema":{"type":"string","maxLength":32}},
            {"name":"X-Note","in":"header","schema":{"type":"string","maxLength":32}},
            {"name":"c","in":"cookie","schema":{"type":"string","maxLength":32}}
        ]);
        let params = Parameters::compile(
            &mut Compiler::new(&doc),
            "/items",
            [("/path", None), ("/op", Some(&value))],
        )
        .unwrap();
        let unsafe_text = [
            "a\tb",
            "a\nb",
            "a\u{0}b",
            "a\u{85}b",
            "a\u{202E}b",
            "a\u{2066}b",
            "a\u{FFFF}b",
            "e\u{0301}",
        ];
        let empty = HeaderMap::new();
        assert!(params.valid("/items", Some("q=ok"), &empty, &[]));
        for text in unsafe_text {
            assert!(
                !params.valid("/items", Some(&format!("q={text}")), &empty, &[]),
                "{text:?}"
            );
            for (name, value) in [("x-note", text.to_owned()), ("cookie", format!("c={text}"))] {
                let Ok(value) = HeaderValue::from_bytes(value.as_bytes()) else {
                    continue; // the http crate refuses it before Firewizz sees it
                };
                let mut headers = HeaderMap::new();
                headers.insert(name, value);
                assert!(
                    !params.valid("/items", None, &headers, &[]),
                    "{name}: {text:?}"
                );
            }
        }
    }

    #[test]
    fn query_length_is_bounded_by_the_declared_parameters() {
        let doc = json!({});
        let compile = |value: Value| {
            Parameters::compile(
                &mut Compiler::new(&doc),
                "/items",
                [("/path", None), ("/op", Some(&value))],
            )
            .unwrap()
        };
        // "q=" + 5, "&", "limit=" + 2, "&", "on=" + 5
        let params = compile(json!([
            {"name":"q","in":"query","schema":{"type":"string","maxLength":5}},
            {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":10}},
            {"name":"on","in":"query","schema":{"type":"boolean"}},
            {"name":"X-Tenant","in":"header","schema":{"type":"string","maxLength":40}}
        ]));
        assert_eq!(params.1, 7 + 1 + 8 + 1 + 8);
        let headers = HeaderMap::new();
        assert!(params.valid("/items", Some("q=abcde&limit=10&on=false"), &headers, &[]));
        assert!(!params.valid("/items", Some("q=abcdef&limit=10&on=false"), &headers, &[]));
        assert_eq!(compile(json!([])).1, MAX_QUERY_BYTES);
        let wide = compile(json!([
            {"name":"q","in":"query","schema":{"type":"string","maxLength":65536}}
        ]));
        assert_eq!(wide.1, MAX_QUERY_BYTES);
    }

    #[test]
    fn unsupported_declarations_fail_at_compile_time() {
        let doc = json!({});
        for value in [
            json!([{"name":"id","in":"path","schema":{"type":"string","maxLength":5}}]),
            json!([{"name":"id","in":"query","style":"deepObject","schema":{"type":"string","maxLength":5}}]),
            json!([{"name":"host","in":"header","schema":{"type":"string","maxLength":5}}]),
        ] {
            assert!(
                Parameters::compile(
                    &mut Compiler::new(&doc),
                    "/items/{id}",
                    [("/path", None), ("/op", Some(&value))]
                )
                .is_err()
            );
        }
        assert!(
            Parameters::compile(
                &mut Compiler::new(&doc),
                "/items/{id}",
                [("/path", None), ("/op", None)]
            )
            .is_err()
        );
    }
}
