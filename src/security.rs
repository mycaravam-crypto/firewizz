//! Credential presence for operations that declare OpenAPI `security` (#39).
//!
//! Presence only: whether a token is valid, unexpired or authorized stays
//! the backend's decision. Requirements are alternatives (OR); the schemes of
//! one requirement must all be present (AND); an empty requirement `{}`
//! makes credentials optional.
use crate::parameters::{cookie_values, infrastructure_or_reserved, query_values, unreserved};
use crate::schema::{CompileError, child};
use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderName};
use serde_json::Value;

/// The longest declared credential header value admitted, as for
/// Authorization in `headers`.
pub(crate) const MAX_CREDENTIAL_HEADER: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Credential {
    /// Authorization with this lowercase auth-scheme, or with any scheme.
    Authorization(Option<String>),
    /// An `apiKey` scheme's own header, admitted and forwarded.
    Header(HeaderName),
    /// An `apiKey` scheme's cookie, forwarded in enforce mode.
    Cookie(String),
    /// An `apiKey` scheme's query key; it must also be a declared parameter.
    Query(String),
}

#[derive(Debug, Default)]
pub(crate) struct Security {
    /// Empty: the operation declares no requirement.
    alternatives: Vec<Vec<Credential>>,
}

impl Security {
    /// `requirements` is the operation's own `security`, or else the root
    /// default; both were already checked to name declared schemes.
    pub(crate) fn compile(
        requirements: Option<&Value>,
        document: &Value,
        pointer: &str,
    ) -> Result<Self, CompileError> {
        let mut alternatives = Vec::new();
        for requirement in requirements.and_then(Value::as_array).into_iter().flatten() {
            let mut all = Vec::new();
            for scheme in requirement.as_object().into_iter().flat_map(|r| r.keys()) {
                let location = child("/components/securitySchemes", scheme);
                let credential = credential(document.pointer(&location), &location)?;
                if !all.contains(&credential) {
                    all.push(credential);
                }
            }
            alternatives.push(all);
        }
        if alternatives.len() > 16 || alternatives.iter().any(|all| all.len() > 8) {
            return Err(CompileError::new(pointer, "security requirement limit"));
        }
        Ok(Self { alternatives })
    }

    /// Headers the operation admits and forwards because a scheme names them.
    pub(crate) fn headers(&self) -> Vec<HeaderName> {
        let mut names = Vec::new();
        for credential in self.alternatives.iter().flatten() {
            if let Credential::Header(name) = credential
                && !names.contains(name)
            {
                names.push(name.clone());
            }
        }
        names
    }

    /// Cookies the operation forwards because a scheme names them.
    pub(crate) fn cookies(&self) -> Vec<String> {
        let mut names = Vec::new();
        for credential in self.alternatives.iter().flatten() {
            if let Credential::Cookie(name) = credential
                && !names.contains(name)
            {
                names.push(name.clone());
            }
        }
        names
    }

    /// Run after parameter and header validation, which bound and check the
    /// query, the Cookie header and every credential value's format.
    pub(crate) fn satisfied(&self, headers: &HeaderMap, query: Option<&str>) -> bool {
        if self.alternatives.is_empty() {
            return true;
        }
        let cookies = cookie_values(headers.get("cookie")).unwrap_or_default();
        let query = query_values(query).unwrap_or_default();
        let present = |credential: &Credential| match credential {
            Credential::Authorization(scheme) => headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split_once(' '))
                .is_some_and(|(found, _)| {
                    scheme
                        .as_ref()
                        .is_none_or(|scheme| found.eq_ignore_ascii_case(scheme))
                }),
            Credential::Header(name) => headers.contains_key(name),
            Credential::Cookie(name) => cookies.contains_key(name.as_str()),
            Credential::Query(name) => query.contains_key(name.as_str()),
        };
        self.alternatives.iter().any(|all| all.iter().all(present))
    }
}

fn credential(scheme: Option<&Value>, pointer: &str) -> Result<Credential, CompileError> {
    let unsupported = || CompileError::new(pointer, "unsupported security scheme");
    let scheme = scheme.and_then(Value::as_object).ok_or_else(unsupported)?;
    let field = |name| scheme.get(name).and_then(Value::as_str);
    match field("type") {
        Some("http") => {
            let name = field("scheme")
                .filter(|name| {
                    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                .ok_or_else(unsupported)?;
            Ok(Credential::Authorization(Some(name.to_ascii_lowercase())))
        }
        // OAuth 2 and OpenID Connect access tokens are sent as Bearer tokens.
        Some("oauth2" | "openIdConnect") => Ok(Credential::Authorization(Some("bearer".into()))),
        Some("apiKey") => {
            let name = field("name").ok_or_else(unsupported)?;
            match field("in") {
                Some("header") => {
                    let header = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| CompileError::new(pointer, "invalid header name"))?;
                    if header == AUTHORIZATION {
                        Ok(Credential::Authorization(None))
                    } else if infrastructure_or_reserved(&header) {
                        Err(CompileError::new(pointer, "reserved infrastructure header"))
                    } else {
                        Ok(Credential::Header(header))
                    }
                }
                Some("cookie") if unreserved(name) => Ok(Credential::Cookie(name.to_owned())),
                Some("query") if unreserved(name) => Ok(Credential::Query(name.to_owned())),
                _ => Err(unsupported()),
            }
        }
        _ => Err(unsupported()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use serde_json::json;

    fn document() -> Value {
        json!({"components":{"securitySchemes":{
            "bearer":{"type":"http","scheme":"bearer"},
            "basic":{"type":"http","scheme":"Basic"},
            "oauth":{"type":"oauth2","flows":{}},
            "key":{"type":"apiKey","in":"header","name":"X-Api-Key"},
            "jwtHeader":{"type":"apiKey","in":"header","name":"Authorization"},
            "session":{"type":"apiKey","in":"cookie","name":"sid"},
            "token":{"type":"apiKey","in":"query","name":"token"}
        }}})
    }

    fn security(requirements: Value) -> Security {
        Security::compile(Some(&requirements), &document(), "/security").unwrap()
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn each_scheme_type_requires_its_credential() {
        type Case = (
            &'static str,
            &'static [(&'static str, &'static str)],
            Option<&'static str>,
        );
        let cases: [Case; 7] = [
            ("bearer", &[("authorization", "Bearer abc")], None),
            ("basic", &[("authorization", "basic dXNlcg==")], None),
            ("oauth", &[("authorization", "Bearer abc")], None),
            ("key", &[("x-api-key", "k1")], None),
            ("jwtHeader", &[("authorization", "Token abc")], None),
            ("session", &[("cookie", "theme=dark; sid=abc")], None),
            ("token", &[], Some("token=abc")),
        ];
        for (scheme, present, query) in cases {
            let security = security(json!([{ scheme: [] }]));
            assert!(security.satisfied(&headers(present), query), "{scheme}");
            assert!(!security.satisfied(&HeaderMap::new(), None), "{scheme}");
        }
        let bearer = security(json!([{"bearer":[]}]));
        assert!(!bearer.satisfied(&headers(&[("authorization", "Basic dXNlcg==")]), None));
        assert!(!bearer.satisfied(&headers(&[("authorization", "Bearerabc")]), None));
        let session = security(json!([{"session":[]}]));
        assert!(!session.satisfied(&headers(&[("cookie", "sidx=abc")]), None));
    }

    #[test]
    fn alternatives_combinations_and_optional_follow_openapi() {
        let either = security(json!([{"bearer":[]},{"key":[]}]));
        assert!(either.satisfied(&headers(&[("authorization", "Bearer a")]), None));
        assert!(either.satisfied(&headers(&[("x-api-key", "k")]), None));
        assert!(!either.satisfied(&HeaderMap::new(), None));

        let both = security(json!([{"bearer":[], "key":[]}]));
        assert!(!both.satisfied(&headers(&[("authorization", "Bearer a")]), None));
        assert!(!both.satisfied(&headers(&[("x-api-key", "k")]), None));
        assert!(both.satisfied(
            &headers(&[("authorization", "Bearer a"), ("x-api-key", "k")]),
            None
        ));

        let optional = security(json!([{"bearer":[]},{}]));
        assert!(optional.satisfied(&HeaderMap::new(), None));

        // No requirement at all, or an explicit `security: []` override.
        assert!(Security::default().satisfied(&HeaderMap::new(), None));
        assert!(security(json!([])).satisfied(&HeaderMap::new(), None));
    }

    #[test]
    fn credential_headers_and_cookies_are_listed_once() {
        let security = security(json!([{"key":[],"session":[]},{"key":[]},{"bearer":[]}]));
        assert_eq!(security.headers(), [HeaderName::from_static("x-api-key")]);
        assert_eq!(security.cookies(), ["sid"]);
    }

    #[test]
    fn unsupported_or_reserved_schemes_fail_at_compile_time() {
        for scheme in [
            json!({"type":"mutualTLS"}),
            json!({"type":"http"}),
            json!({"type":"http","scheme":"a b"}),
            json!({"type":"apiKey","in":"header"}),
            json!({"type":"apiKey","in":"header","name":"Cookie"}),
            json!({"type":"apiKey","in":"header","name":"X-Forwarded-For"}),
            json!({"type":"apiKey","in":"header","name":"User-Agent"}),
            json!({"type":"apiKey","in":"cookie","name":"a=b"}),
            json!({"type":"apiKey","in":"query","name":"a&b"}),
            json!({"type":"apiKey","in":"body","name":"k"}),
        ] {
            let document = json!({"components":{"securitySchemes":{"s":scheme}}});
            assert!(
                Security::compile(Some(&json!([{"s":[]}])), &document, "/security").is_err(),
                "{document}"
            );
        }
        let document = document();
        let wide = json!((0..17).map(|_| json!({"bearer":[]})).collect::<Vec<_>>());
        assert!(Security::compile(Some(&wide), &document, "/security").is_err());
    }
}
