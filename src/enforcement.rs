//! Adapts the compiled OpenAPI policy to the transport's decision contract.
use crate::gate::{PolicyDigest, PolicyRejection, RequestPolicy, Verdict};
use crate::policy::{Decision, Policy, Reason};
use bytes::Bytes;
use http::Request;

/// The immutable compiled policy and the digest of the configuration it was
/// loaded with. This is the only production `RequestPolicy`.
pub struct CompiledPolicy {
    policy: Policy,
    digest: PolicyDigest,
}

impl CompiledPolicy {
    pub fn new(policy: Policy, digest: [u8; 32]) -> Self {
        Self {
            policy,
            digest: PolicyDigest::new(digest),
        }
    }

    pub fn operation_count(&self) -> usize {
        self.policy.operations().count()
    }
}

impl RequestPolicy for CompiledPolicy {
    fn digest(&self) -> PolicyDigest {
        self.digest
    }

    fn body_limit(
        &self,
        method: &http::Method,
        path: &str,
    ) -> Option<(&crate::gate::Operation, usize)> {
        self.policy
            .body_limit(method, path)
            .map(|operation| (operation.gate(), operation.body_limit()))
    }

    fn validate(&self, request: &Request<Bytes>) -> Verdict<'_> {
        let uri = request.uri();
        verdict(self.policy.validate(
            request.method(),
            uri.path(),
            uri.query(),
            request.headers(),
            request.body(),
        ))
    }
}

fn verdict(decision: Decision<'_>) -> Verdict<'_> {
    let (operation, reason) = match decision {
        Decision::Allow(operation) => return Verdict::Allow(operation.gate()),
        Decision::Deny {
            operation: Some(operation),
            reason: Reason::BodySchemaViolation,
        } => return Verdict::BodySchemaViolation(operation.gate()),
        Decision::Deny { operation, reason } => (operation, reason),
    };
    let reason = match reason {
        Reason::UnknownRoute => PolicyRejection::UnknownRoute,
        Reason::MethodNotAllowed => PolicyRejection::MethodNotAllowed,
        Reason::InvalidParameter => PolicyRejection::InvalidParameter,
        Reason::InvalidHeader => PolicyRejection::InvalidHeader,
        Reason::InvalidMediaType => PolicyRejection::InvalidMediaType,
        Reason::InvalidJson => PolicyRejection::InvalidJson,
        Reason::UnsafeString => PolicyRejection::UnsafeString,
        Reason::MissingCredentials => PolicyRejection::MissingCredentials,
        Reason::InvalidPath | Reason::UnexpectedBody | Reason::MissingBody => {
            PolicyRejection::InvalidRequest
        }
        Reason::RequestTooLarge => PolicyRejection::ValidationLimit,
        Reason::BodyLimit => PolicyRejection::RequestTooLarge,
        // A schema violation without its operation is an inconsistent result.
        Reason::BodySchemaViolation => PolicyRejection::Internal,
    };
    Verdict::Deny {
        operation: operation.map(|operation| operation.gate()),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    const SPEC: &[u8] = include_bytes!("../examples/openapi.yaml");

    fn compiled() -> CompiledPolicy {
        CompiledPolicy::new(Policy::compile(SPEC).unwrap(), [7; 32])
    }

    fn request(method: Method, target: &str, json: Option<&str>) -> Request<Bytes> {
        // Only the GET operation declares the application header.
        let tenant = method == Method::GET;
        let mut builder = Request::builder()
            .method(method)
            .uri(target)
            .header("host", "api:8080");
        if tenant {
            builder = builder.header("x-tenant", "alpha");
        }
        if json.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        builder
            .body(Bytes::from(json.unwrap_or_default().to_owned()))
            .unwrap()
    }

    fn rejection(verdict: Verdict<'_>) -> (Option<&str>, PolicyRejection) {
        match verdict {
            Verdict::Deny { operation, reason } => {
                (operation.map(crate::gate::Operation::template), reason)
            }
            other => panic!("expected denial, got {other:?}"),
        }
    }

    #[test]
    fn verdicts_carry_the_policy_operation_and_digest() {
        let policy = compiled();
        assert_eq!(policy.digest(), PolicyDigest::new([7; 32]));
        match policy.validate(&request(Method::GET, "/api/items/7?verbose=true", None)) {
            Verdict::Allow(operation) => assert_eq!(operation.template(), "/api/items/{id}"),
            other => panic!("expected allow, got {other:?}"),
        }
        let body = r#"{"name":"a","quantity":0}"#;
        match policy.validate(&request(Method::POST, "/api/items", Some(body))) {
            Verdict::BodySchemaViolation(operation) => {
                assert_eq!(operation.template(), "/api/items");
            }
            other => panic!("expected schema violation, got {other:?}"),
        }
    }

    #[test]
    fn denials_map_to_stable_transport_rejections() {
        let policy = compiled();
        let cases = [
            (
                request(Method::GET, "/api/unknown", None),
                None,
                PolicyRejection::UnknownRoute,
            ),
            (
                request(Method::PUT, "/api/items/7", None),
                None,
                PolicyRejection::MethodNotAllowed,
            ),
            (
                request(Method::GET, "/api/items/7?verbose=1", None),
                Some("/api/items/{id}"),
                PolicyRejection::InvalidParameter,
            ),
            (
                request(Method::POST, "/api/items", None),
                Some("/api/items"),
                PolicyRejection::InvalidRequest,
            ),
            (
                request(Method::DELETE, "/api/items/7", Some("{}")),
                Some("/api/items/{id}"),
                PolicyRejection::InvalidRequest,
            ),
            (
                request(
                    Method::POST,
                    "/api/items",
                    Some(r#"{"name":"a","name":"b","quantity":1}"#),
                ),
                Some("/api/items"),
                PolicyRejection::InvalidJson,
            ),
        ];
        for (request, template, expected) in cases {
            assert_eq!(
                rejection(policy.validate(&request)),
                (template, expected),
                "{} {}",
                request.method(),
                request.uri()
            );
        }
        let mut text = request(Method::POST, "/api/items", Some("{}"));
        text.headers_mut()
            .insert("content-type", "text/plain".parse().unwrap());
        assert_eq!(
            rejection(policy.validate(&text)).1,
            PolicyRejection::InvalidMediaType
        );
    }

    #[test]
    fn inconsistent_schema_violation_fails_closed() {
        assert!(matches!(
            verdict(Decision::Deny {
                operation: None,
                reason: Reason::BodySchemaViolation,
            }),
            Verdict::Deny {
                operation: None,
                reason: PolicyRejection::Internal,
            }
        ));
    }
}
