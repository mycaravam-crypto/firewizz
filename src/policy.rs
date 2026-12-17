//! Immutable OpenAPI request policy. No network access or side effects.
use crate::gate::{self, ApiMethod};
use crate::input::{self, InputError};
use crate::parameters::Parameters;
use crate::route::{Route, compile_routes, match_route};
use crate::schema::{Compiler, Schema, child, keys, object, string};
use http::{HeaderMap, Method, header::CONTENT_TYPE};
use serde_json::Value;
use std::fmt;

pub use crate::schema::CompileError;

const MAX_OPERATIONS: usize = 512;
/// Errors kept for the report; any beyond this are only counted.
pub const MAX_REPORTED_ERRORS: usize = 100;
const METHODS: &[&str] = &["get", "head", "post", "put", "patch", "delete", "options"];

pub struct Operation {
    method: Method,
    template: String,
    parameters: Parameters,
    body: Option<RequestBody>,
    /// Transport-side identity, checked again against the forwarded request.
    gate: gate::Operation,
}

impl Operation {
    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn template(&self) -> &str {
        &self.template
    }

    pub(crate) fn gate(&self) -> &gate::Operation {
        &self.gate
    }
}

struct RequestBody {
    required: bool,
    schema: Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    InvalidPath,
    UnknownRoute,
    MethodNotAllowed,
    InvalidParameter,
    /// A forwarded infrastructure header breaks its fixed format (#36).
    InvalidHeader,
    InvalidMediaType,
    InvalidJson,
    UnexpectedBody,
    MissingBody,
    BodySchemaViolation,
    /// A body string or key breaks the safe-string default (#37).
    UnsafeString,
    RequestTooLarge,
}

pub enum Decision<'a> {
    Allow(&'a Operation),
    Deny {
        operation: Option<&'a Operation>,
        reason: Reason,
    },
}

/// Every error found in a rejected policy, ordered by path and then by
/// method, so the report is deterministic. Structural errors stop compilation
/// at once; path items and operations compile independently, so one run lists
/// all of their errors up to a fixed bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    errors: Vec<CompileError>,
    omitted: usize,
}

impl PolicyError {
    fn push(&mut self, error: CompileError) {
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push(error);
        } else {
            self.omitted += 1;
        }
    }

    /// The reported errors: at least one, at most [`MAX_REPORTED_ERRORS`].
    pub fn errors(&self) -> &[CompileError] {
        &self.errors
    }

    /// Errors found beyond [`MAX_REPORTED_ERRORS`] and not reported.
    pub fn omitted(&self) -> usize {
        self.omitted
    }

    fn total(&self) -> usize {
        self.errors.len() + self.omitted
    }
}

impl From<CompileError> for PolicyError {
    fn from(error: CompileError) -> Self {
        Self {
            errors: vec![error],
            omitted: 0,
        }
    }
}

/// One line: the first error, and how many more were found.
impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.errors.first() {
            Some(first) if self.total() > 1 => {
                write!(f, "{first} (and {} more errors)", self.total() - 1)
            }
            Some(first) => write!(f, "{first}"),
            None => f.write_str("invalid policy"),
        }
    }
}

impl std::error::Error for PolicyError {}

pub struct Policy {
    routes: Vec<Route>,
    operations: Vec<Vec<Operation>>,
    declares_security: bool,
    narrows_media_types: bool,
    stripped_credential_cookies: Vec<StrippedCookie>,
    implied_bounds: Vec<String>,
}

/// A cookie that an `apiKey` security scheme places in a cookie, required by
/// operations that do not declare it as a cookie parameter: enforce mode
/// strips it there, so the backend never sees the credential (#36).
#[derive(Debug, PartialEq, Eq)]
pub struct StrippedCookie {
    pub scheme: String,
    pub cookie: String,
    pub operations: usize,
}

impl Policy {
    pub fn compile(bytes: &[u8]) -> Result<Self, PolicyError> {
        let document = input::document(bytes)
            .map_err(|_| CompileError::new("", "invalid or oversized policy document"))?;
        Self::compile_document(&document)
    }

    fn compile_document(document: &Value) -> Result<Self, PolicyError> {
        let mut errors = PolicyError {
            errors: Vec::new(),
            omitted: 0,
        };
        match Self::compile_collecting(document, &mut errors) {
            Ok(policy) if errors.errors.is_empty() => Ok(policy),
            Ok(_) => Err(errors),
            // A structural error ends the report after what was found so far.
            Err(error) => {
                errors.push(error);
                Err(errors)
            }
        }
    }

    /// Returns early only on structural errors; per-path and per-operation
    /// errors go to `errors`, and the result is then discarded by the caller.
    fn compile_collecting(
        document: &Value,
        errors: &mut PolicyError,
    ) -> Result<Self, CompileError> {
        let root = object(document, "")?;
        keys(
            root,
            &[
                "openapi",
                "info",
                "servers",
                "paths",
                "components",
                "security",
                "tags",
                "externalDocs",
            ],
            "",
        )?;
        let version = string(root, "openapi", "")?;
        if !version.strip_prefix("3.0.").is_some_and(|patch| {
            !patch.is_empty() && patch.bytes().all(|byte| byte.is_ascii_digit())
        }) {
            return Err(CompileError::new(
                "/openapi",
                "only OpenAPI 3.0.x supported",
            ));
        }
        let info = root
            .get("info")
            .ok_or_else(|| CompileError::new("/info", "info required"))?;
        let info = object(info, "/info")?;
        string(info, "title", "/info")?;
        string(info, "version", "/info")?;
        if let Some(components) = root.get("components") {
            let components = object(components, "/components")?;
            keys(components, &["schemas", "securitySchemes"], "/components")?;
            for key in ["schemas", "securitySchemes"] {
                if let Some(value) = components.get(key) {
                    object(value, &child("/components", key))?;
                }
            }
        }
        // References in annotations and response contracts are never resolved
        // by the validator either; reject unsupported or missing targets.
        check_references(document, document, "")?;
        let prefix = server_prefix(root.get("servers"))?;
        let paths = root
            .get("paths")
            .ok_or_else(|| CompileError::new("/paths", "paths required"))?;
        let paths = object(paths, "/paths")?;
        if paths.is_empty() {
            return Err(CompileError::new("/paths", "empty policy"));
        }
        let templates: Vec<String> = paths.keys().map(|path| format!("{prefix}{path}")).collect();
        // Validate the unprefixed path as well, so an invalid key cannot
        // become a valid literal after joining with a server prefix.
        for path in paths.keys() {
            Route::compile(path)
                .map_err(|_| CompileError::new(&child("/paths", path), "invalid route"))?;
        }
        let refs: Vec<_> = templates.iter().map(String::as_str).collect();
        let routes = compile_routes(&refs)
            .map_err(|_| CompileError::new("/paths", "invalid, ambiguous or excessive routes"))?;
        let mut compiler = Compiler::new(document);
        let mut operations = Vec::new();
        let mut count = 0;
        let mut narrows_media_types = false;
        let mut stripped = std::collections::BTreeMap::<(String, String), usize>::new();
        let mut declares_security = root.contains_key("security")
            || document.pointer("/components/securitySchemes").is_some();
        if let Some(security) = root.get("security") {
            check_security(security, document, "/security")?;
        }
        for ((path, item), template) in paths.iter().zip(&templates) {
            let pointer = child("/paths", path);
            let item = match path_item(item, &pointer) {
                Ok(item) => item,
                Err(error) => {
                    errors.push(error);
                    // Keep operations aligned with routes.
                    operations.push(Vec::new());
                    continue;
                }
            };
            let mut entries = Vec::new();
            let mut failed = false;
            for method in METHODS {
                let Some(operation) = item.get(*method) else {
                    continue;
                };
                count += 1;
                if count > MAX_OPERATIONS {
                    return Err(CompileError::new("/paths", "operation limit"));
                }
                let compiled = compile_operation(
                    &mut compiler,
                    document,
                    OperationSource {
                        item,
                        pointer: &pointer,
                        method,
                        operation,
                        template,
                    },
                    &mut declares_security,
                    &mut narrows_media_types,
                );
                match compiled {
                    Ok(compiled) => {
                        let cookies = compiled.parameters.cookie_names();
                        let security = operation.get("security").or_else(|| root.get("security"));
                        for (scheme, cookie) in cookie_credentials(security, document) {
                            if !cookies.contains(&cookie) {
                                *stripped.entry((scheme, cookie)).or_default() += 1;
                            }
                        }
                        entries.push(compiled);
                    }
                    // The schema budget is shared by the whole document; once
                    // spent, every later schema would fail the same way.
                    Err(error) if compiler.exhausted() => return Err(error),
                    Err(error) => {
                        failed = true;
                        errors.push(error);
                    }
                }
            }
            if entries.is_empty() && !failed {
                errors.push(CompileError::new(
                    &pointer,
                    "route has no supported operations",
                ));
            }
            operations.push(entries);
        }
        Ok(Self {
            routes,
            operations,
            declares_security,
            narrows_media_types,
            implied_bounds: compiler.into_implied_bounds(),
            stripped_credential_cookies: stripped
                .into_iter()
                .map(|((scheme, cookie), operations)| StrippedCookie {
                    scheme,
                    cookie,
                    operations,
                })
                .collect(),
        })
    }

    pub fn operations(&self) -> impl Iterator<Item = &Operation> {
        self.operations.iter().flatten()
    }

    pub fn declared_cookie_names(&self) -> Vec<String> {
        let names: std::collections::BTreeSet<_> = self
            .operations()
            .flat_map(|operation| operation.parameters.cookie_names())
            .collect();
        names.into_iter().collect()
    }

    /// JSON pointers of integer schemas bounded only by the range their
    /// `format: int32` implies (#32). Enforcement is unchanged; `check` warns,
    /// because a generator that mislabels a wider type blocks valid values.
    pub fn implied_bounds(&self) -> &[String] {
        &self.implied_bounds
    }

    pub fn stripped_credential_cookies(&self) -> &[StrippedCookie] {
        &self.stripped_credential_cookies
    }

    pub fn declares_security(&self) -> bool {
        self.declares_security
    }

    /// True when a request body also declared JSON media type aliases that
    /// Firewizz does not admit; only application/json is forwarded.
    pub fn narrows_media_types(&self) -> bool {
        self.narrows_media_types
    }

    pub fn validate<'a>(
        &'a self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Decision<'a> {
        let deny = |reason| Decision::Deny {
            operation: None,
            reason,
        };
        let index = match match_route(&self.routes, path) {
            Ok(Some(index)) => index,
            Ok(None) => return deny(Reason::UnknownRoute),
            Err(_) => return deny(Reason::InvalidPath),
        };
        let Some(operation) = self.operations[index]
            .iter()
            .find(|operation| operation.method() == method)
        else {
            return deny(Reason::MethodNotAllowed);
        };
        let deny = |reason| Decision::Deny {
            operation: Some(operation),
            reason,
        };
        if body.len() > input::MAX_BODY {
            return deny(Reason::RequestTooLarge);
        }
        if !operation.parameters.valid(path, query, headers) {
            return deny(Reason::InvalidParameter);
        }
        if !crate::headers::valid(headers) {
            return deny(Reason::InvalidHeader);
        }
        let Some(contract) = &operation.body else {
            return if body.is_empty() {
                Decision::Allow(operation)
            } else {
                deny(Reason::UnexpectedBody)
            };
        };
        if body.is_empty() {
            return if contract.required {
                deny(Reason::MissingBody)
            } else if headers.contains_key(CONTENT_TYPE) && !json_media_type(headers) {
                deny(Reason::InvalidMediaType)
            } else {
                Decision::Allow(operation)
            };
        }
        if !json_media_type(headers) {
            return deny(Reason::InvalidMediaType);
        }
        let value = match input::json(body) {
            Ok(value) => value,
            Err(InputError::Size) => return deny(Reason::RequestTooLarge),
            Err(InputError::Syntax) => return deny(Reason::InvalidJson),
        };
        if !crate::text::safe_json(&value) {
            return deny(Reason::UnsafeString);
        }
        if !contract.schema.valid(&value) {
            return deny(Reason::BodySchemaViolation);
        }
        Decision::Allow(operation)
    }
}

fn path_item<'a>(
    item: &'a Value,
    pointer: &str,
) -> Result<&'a serde_json::Map<String, Value>, CompileError> {
    let item = object(item, pointer)?;
    let mut allowed = METHODS.to_vec();
    allowed.extend(["parameters", "summary", "description"]);
    keys(item, &allowed, pointer)?;
    Ok(item)
}

struct OperationSource<'a> {
    item: &'a serde_json::Map<String, Value>,
    /// Pointer to the path item.
    pointer: &'a str,
    method: &'static str,
    operation: &'a Value,
    template: &'a str,
}

fn compile_operation(
    compiler: &mut Compiler<'_>,
    document: &Value,
    source: OperationSource<'_>,
    declares_security: &mut bool,
    narrows_media_types: &mut bool,
) -> Result<Operation, CompileError> {
    let OperationSource {
        item,
        pointer,
        method,
        operation,
        template,
    } = source;
    let location = child(pointer, method);
    let operation = object(operation, &location)?;
    keys(
        operation,
        &[
            "tags",
            "summary",
            "description",
            "externalDocs",
            "operationId",
            "parameters",
            "requestBody",
            "responses",
            "deprecated",
            "security",
        ],
        &location,
    )?;
    if let Some(security) = operation.get("security") {
        *declares_security = true;
        check_security(security, document, &child(&location, "security"))?;
    }
    let responses = operation
        .get("responses")
        .and_then(Value::as_object)
        .filter(|responses| !responses.is_empty())
        .ok_or_else(|| CompileError::new(&location, "nonempty responses required"))?;
    // Response schemas are outside this request-only policy.
    for (status, response) in responses {
        if status != "default"
            && !(status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(CompileError::new(
                &child(&location, "responses"),
                "unsupported response status",
            ));
        }
        object(response, &child(&location, "responses"))?;
    }
    let path_params = child(pointer, "parameters");
    let op_params = child(&location, "parameters");
    let parameters = Parameters::compile(
        compiler,
        template,
        [
            (&path_params, item.get("parameters")),
            (&op_params, operation.get("parameters")),
        ],
    )?;
    let body = if let Some(body) = operation.get("requestBody") {
        if !matches!(method, "post" | "put" | "patch") {
            return Err(CompileError::new(
                &location,
                "request body unsupported for this method",
            ));
        }
        Some(compile_body(
            compiler,
            body,
            &child(&location, "requestBody"),
            narrows_media_types,
        )?)
    } else {
        None
    };
    let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| CompileError::new(&location, "invalid method"))?;
    let cookie_names = parameters.cookie_names();
    let gate = ApiMethod::parse(&method)
        .and_then(|api| gate::Operation::new(api, template).ok())
        .map(|operation| operation.with_cookie_names(cookie_names))
        .ok_or_else(|| CompileError::new(&location, "invalid operation"))?;
    Ok(Operation {
        method,
        template: template.to_owned(),
        parameters,
        body,
        gate,
    })
}

fn server_prefix(value: Option<&Value>) -> Result<String, CompileError> {
    let Some(value) = value else {
        return Ok(String::new());
    };
    let servers = value
        .as_array()
        .filter(|servers| servers.len() == 1)
        .ok_or_else(|| CompileError::new("/servers", "exactly one relative server supported"))?;
    let server = object(&servers[0], "/servers/0")?;
    keys(server, &["url", "description"], "/servers/0")?;
    let url = string(server, "url", "/servers/0")?;
    if url == "/" {
        return Ok(String::new());
    }
    if url.contains(['{', '}']) || Route::compile(url).is_err() {
        return Err(CompileError::new(
            "/servers/0/url",
            "server must be a canonical relative base path",
        ));
    }
    Ok(url.to_owned())
}

fn check_references(value: &Value, document: &Value, pointer: &str) -> Result<(), CompileError> {
    match value {
        Value::Object(object) => {
            for (name, value) in object {
                let location = child(pointer, name);
                if name == "$ref" {
                    let target = value
                        .as_str()
                        .and_then(|value| value.strip_prefix("#/components/schemas/"))
                        .filter(|name| {
                            !name.is_empty()
                                && name.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric()
                                        || matches!(byte, b'.' | b'-' | b'_')
                                })
                        })
                        .ok_or_else(|| {
                            CompileError::new(&location, "only local schema references supported")
                        })?;
                    if document
                        .pointer(&format!("/components/schemas/{target}"))
                        .is_none()
                    {
                        return Err(CompileError::new(&location, "unresolved local reference"));
                    }
                } else {
                    check_references(value, document, &location)?;
                }
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                check_references(value, document, &child(pointer, &index.to_string()))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The (scheme, cookie name) pairs of every `apiKey`-in-cookie scheme named
/// by an effective security requirement. Requirements were checked already.
fn cookie_credentials(security: Option<&Value>, document: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for requirement in security.and_then(Value::as_array).into_iter().flatten() {
        for scheme in requirement.as_object().into_iter().flat_map(|r| r.keys()) {
            let definition = document.pointer(&child("/components/securitySchemes", scheme));
            let field = |name| definition.and_then(|d| d.get(name)).and_then(Value::as_str);
            if field("type") == Some("apiKey")
                && field("in") == Some("cookie")
                && let Some(cookie) = field("name")
            {
                let pair = (scheme.clone(), cookie.to_owned());
                if !found.contains(&pair) {
                    found.push(pair);
                }
            }
        }
    }
    found
}

fn check_security(value: &Value, document: &Value, pointer: &str) -> Result<(), CompileError> {
    let requirements = value
        .as_array()
        .ok_or_else(|| CompileError::new(pointer, "security must be an array"))?;
    for requirement in requirements {
        for (scheme, scopes) in object(requirement, pointer)? {
            if document
                .pointer(&child("/components/securitySchemes", scheme))
                .is_none()
                || !scopes
                    .as_array()
                    .is_some_and(|scopes| scopes.iter().all(Value::is_string))
            {
                return Err(CompileError::new(pointer, "invalid security declaration"));
            }
        }
    }
    Ok(())
}

fn compile_body(
    compiler: &mut Compiler<'_>,
    value: &Value,
    pointer: &str,
    narrowed: &mut bool,
) -> Result<RequestBody, CompileError> {
    let body = object(value, pointer)?;
    keys(body, &["description", "required", "content"], pointer)?;
    let required = body
        .get("required")
        .map_or(Some(false), Value::as_bool)
        .ok_or_else(|| CompileError::new(pointer, "required must be boolean"))?;
    let content = body
        .get("content")
        .ok_or_else(|| CompileError::new(pointer, "content required"))?;
    let content = object(content, &child(pointer, "content"))?;
    // Framework generators (ASP.NET MVC) list JSON aliases next to
    // application/json; they are compiled out, never admitted (#24).
    let aliases_only = content.keys().all(|media| {
        matches!(
            media.as_str(),
            "application/json" | "text/json" | "application/*+json"
        )
    });
    let media = content
        .get("application/json")
        .filter(|_| aliases_only)
        .ok_or_else(|| CompileError::new(pointer, "only application/json supported"))?;
    *narrowed |= content.len() > 1;
    let location = child(&child(pointer, "content"), "application/json");
    let media = object(media, &location)?;
    keys(media, &["schema", "example", "examples"], &location)?;
    let schema = media
        .get("schema")
        .ok_or_else(|| CompileError::new(&location, "schema required"))?;
    Ok(RequestBody {
        required,
        schema: compiler.compile(schema, &child(&location, "schema"))?,
    })
}

fn json_media_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let mut parts = value.split(';');
            parts
                .next()
                .is_some_and(|part| part.trim().eq_ignore_ascii_case("application/json"))
                && parts
                    .next()
                    .is_none_or(|part| part.trim().eq_ignore_ascii_case("charset=utf-8"))
                && parts.next().is_none()
        })
}
