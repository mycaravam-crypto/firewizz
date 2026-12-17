//! The transport may forward only an explicit decision from a compiled policy.

use crate::route::{Route, RouteError, match_route};
use bytes::Bytes;
use http::{Method, Request};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Enforce,
    Observe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ApiMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl ApiMethod {
    pub fn parse(method: &Method) -> Option<Self> {
        match method.as_str() {
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "OPTIONS" => Some(Self::Options),
            _ => None,
        }
    }
}

/// A policy-defined operation, never constructed from a client request.
#[derive(Debug)]
pub struct Operation {
    method: ApiMethod,
    template: String,
    route: Route,
    cookie_names: Vec<String>,
}

impl Operation {
    pub fn new(method: ApiMethod, template: &str) -> Result<Self, RouteError> {
        Ok(Self {
            method,
            template: template.to_owned(),
            route: Route::compile(template)?,
            cookie_names: Vec::new(),
        })
    }

    pub fn with_cookie_names(mut self, names: Vec<String>) -> Self {
        self.cookie_names = names;
        self
    }

    pub fn cookie_names(&self) -> &[String] {
        &self.cookie_names
    }

    pub fn template(&self) -> &str {
        &self.template
    }

    fn matches(&self, request: &Request<Bytes>) -> bool {
        ApiMethod::parse(request.method()) == Some(self.method)
            && match_route(std::slice::from_ref(&self.route), request.uri().path()) == Ok(Some(0))
    }
}

/// The compiler supplies the SHA-256 digest of the active policy/configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDigest([u8; 32]);

impl PolicyDigest {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut result = String::with_capacity(64);
        for byte in self.0 {
            result.push(char::from(HEX[usize::from(byte >> 4)]));
            result.push(char::from(HEX[usize::from(byte & 15)]));
        }
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyRejection {
    UnknownRoute,
    MethodNotAllowed,
    InvalidParameter,
    InvalidHeader,
    InvalidMediaType,
    InvalidJson,
    UnsafeString,
    MissingCredentials,
    /// Larger than the operation's schema-derived body limit.
    RequestTooLarge,
    /// Missing or unexpected body for the matched operation.
    InvalidRequest,
    ValidationLimit,
    Internal,
}

#[derive(Debug)]
pub enum Verdict<'a> {
    Allow(&'a Operation),
    /// Only after complete, unambiguous JSON parsing and all other checks.
    BodySchemaViolation(&'a Operation),
    Deny {
        operation: Option<&'a Operation>,
        reason: PolicyRejection,
    },
}

/// Implemented by M2's immutable compiled policy. No permissive default exists.
/// Input is the complete, bounded request representation intended for forwarding.
pub trait RequestPolicy: Send + Sync {
    fn digest(&self) -> PolicyDigest;
    fn validate(&self, request: &Request<Bytes>) -> Verdict<'_>;

    /// The operation and body limit for a method and path, before the body
    /// is read (#33). None: no matching operation, so the fixed limit applies.
    fn body_limit(&self, _method: &http::Method, _path: &str) -> Option<(&Operation, usize)> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Block,
    WouldBlock,
}

/// Version 1 event reason codes. Never serialize parser error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Allowed,
    UnknownRoute,
    MethodNotAllowed,
    InvalidParameter,
    /// A forwarded infrastructure header breaks its fixed format.
    InvalidHeader,
    InvalidMediaType,
    InvalidJson,
    /// A body string or key breaks the safe-string default.
    UnsafeString,
    /// None of the credentials the operation's `security` requires.
    MissingCredentials,
    BodySchemaViolation,
    ValidationLimit,
    PolicyFailure,
    InvalidRequest,
    InvalidFraming,
    InvalidHost,
    /// Forwarding metadata from a trusted proxy that breaks the contract.
    InvalidForwarding,
    UnsupportedMethod,
    UnsupportedEncoding,
    UnsupportedExpectation,
    UriTooLong,
    HeadersTooLarge,
    RequestTooLarge,
    RequestTimeout,
    UpstreamUnavailable,
    UpstreamTimeout,
    ResponseInterrupted,
    ConnectionLimit,
    TransportFailure,
}

impl From<PolicyRejection> for Reason {
    fn from(rejection: PolicyRejection) -> Self {
        match rejection {
            PolicyRejection::UnknownRoute => Self::UnknownRoute,
            PolicyRejection::MethodNotAllowed => Self::MethodNotAllowed,
            PolicyRejection::InvalidParameter => Self::InvalidParameter,
            PolicyRejection::InvalidHeader => Self::InvalidHeader,
            PolicyRejection::InvalidMediaType => Self::InvalidMediaType,
            PolicyRejection::InvalidJson => Self::InvalidJson,
            PolicyRejection::UnsafeString => Self::UnsafeString,
            PolicyRejection::MissingCredentials => Self::MissingCredentials,
            PolicyRejection::RequestTooLarge => Self::RequestTooLarge,
            PolicyRejection::InvalidRequest => Self::InvalidRequest,
            PolicyRejection::ValidationLimit => Self::ValidationLimit,
            PolicyRejection::Internal => Self::PolicyFailure,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Assessment<'a> {
    pub(crate) action: Action,
    pub(crate) reason: Reason,
    pub(crate) operation: Option<&'a Operation>,
}

/// Enforce blocks every request without an explicit, consistent allow.
/// Observe forwards every policy violation, including inconsistent policy
/// results, and records it as `would_block`; transport and resource checks
/// run before the policy and block in both modes.
pub(crate) fn assess<'a>(
    mode: Mode,
    request: &Request<Bytes>,
    verdict: Verdict<'a>,
) -> Assessment<'a> {
    let (reason, operation) = match verdict {
        Verdict::Allow(operation) if operation.matches(request) => {
            return Assessment {
                action: Action::Allow,
                reason: Reason::Allowed,
                operation: Some(operation),
            };
        }
        Verdict::BodySchemaViolation(operation) if operation.matches(request) => {
            (Reason::BodySchemaViolation, Some(operation))
        }
        Verdict::Deny { operation, reason } => (
            reason.into(),
            operation.filter(|operation| operation.matches(request)),
        ),
        _ => (Reason::PolicyFailure, None),
    };
    Assessment {
        action: match mode {
            Mode::Enforce => Action::Block,
            Mode::Observe => Action::WouldBlock,
        },
        reason,
        operation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<Bytes> {
        Request::builder()
            .method("POST")
            .uri("/items/42")
            .body(Bytes::new())
            .unwrap()
    }

    fn blocking(mode: Mode) -> Action {
        match mode {
            Mode::Enforce => Action::Block,
            Mode::Observe => Action::WouldBlock,
        }
    }

    #[test]
    fn observe_forwards_every_policy_violation_with_its_reason() {
        let operation = Operation::new(ApiMethod::Post, "/items/{id}").unwrap();
        let request = request();
        assert_eq!(Mode::default(), Mode::Enforce);
        for mode in [Mode::Enforce, Mode::Observe] {
            assert_eq!(
                assess(mode, &request, Verdict::Allow(&operation)).action,
                Action::Allow
            );
            for reason in [
                PolicyRejection::UnknownRoute,
                PolicyRejection::MethodNotAllowed,
                PolicyRejection::InvalidParameter,
                PolicyRejection::InvalidHeader,
                PolicyRejection::InvalidMediaType,
                PolicyRejection::InvalidJson,
                PolicyRejection::UnsafeString,
                PolicyRejection::MissingCredentials,
                PolicyRejection::RequestTooLarge,
                PolicyRejection::InvalidRequest,
                PolicyRejection::ValidationLimit,
                PolicyRejection::Internal,
            ] {
                for denied in [None, Some(&operation)] {
                    let decision = assess(
                        mode,
                        &request,
                        Verdict::Deny {
                            operation: denied,
                            reason,
                        },
                    );
                    assert_eq!(decision.action, blocking(mode));
                    assert_eq!(decision.reason, Reason::from(reason));
                    assert_eq!(
                        decision.operation.map(Operation::template),
                        denied.map(Operation::template)
                    );
                }
            }
            let decision = assess(mode, &request, Verdict::BodySchemaViolation(&operation));
            assert_eq!(decision.action, blocking(mode));
            assert_eq!(decision.reason, Reason::BodySchemaViolation);
            assert_eq!(
                decision.operation.map(Operation::template),
                Some("/items/{id}")
            );
        }
    }

    #[test]
    fn inconsistent_policy_results_are_policy_failures() {
        let request = request();
        for operation in [
            Operation::new(ApiMethod::Get, "/items/{id}").unwrap(),
            Operation::new(ApiMethod::Post, "/other/{id}").unwrap(),
        ] {
            for mode in [Mode::Enforce, Mode::Observe] {
                for verdict in [
                    Verdict::Allow(&operation),
                    Verdict::BodySchemaViolation(&operation),
                    Verdict::Deny {
                        operation: Some(&operation),
                        reason: PolicyRejection::InvalidParameter,
                    },
                ] {
                    let denial = matches!(verdict, Verdict::Deny { .. });
                    let result = assess(mode, &request, verdict);
                    // Never Allow, and never the mismatched operation.
                    assert_eq!(result.action, blocking(mode));
                    assert!(result.operation.is_none());
                    if !denial {
                        assert_eq!(result.reason, Reason::PolicyFailure);
                    }
                }
            }
        }
    }

    #[test]
    fn operation_and_digest_are_bounded_metadata() {
        assert!(Operation::new(ApiMethod::Post, "/items/{").is_err());
        let operation = Operation::new(ApiMethod::Get, "/items/{id}").unwrap();
        assert_eq!(operation.template(), "/items/{id}");
        assert_eq!(PolicyDigest::new([0xab; 32]).hex(), "ab".repeat(32));
        assert_eq!(ApiMethod::parse(&Method::CONNECT), None);
        assert_eq!(ApiMethod::parse(&Method::TRACE), None);
    }
}
