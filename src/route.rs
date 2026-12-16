//! Strict, bounded origin-form path matching, independent of the schema parser.
//!
//! Supported profile (anything else is rejected, never normalised):
//! - Request path segments contain only RFC 3986 unreserved characters
//!   (`A-Z a-z 0-9 - . _ ~`). Percent-encoding, sub-delimiters such as
//!   `@ : + , ; =` and non-ASCII bytes are denied, so parameter values like
//!   e-mail addresses or RFC 3339 timestamps cannot be used in paths.
//! - No empty, `.` or `..` segments and no trailing slash except the root `/`.
//! - Templates use whole-segment parameters `{name}` with `[A-Za-z0-9_]`
//!   names; partial-segment templates such as `/files/{name}.json` fail.
//! - Literal matching is case-sensitive. Any two templates that could match
//!   the same path are rejected, including literal-versus-parameter overlaps
//!   that OpenAPI would resolve by precedence.

const MAX_PATH_BYTES: usize = 2048;
const MAX_ROUTES: usize = 256;
const MAX_SEGMENTS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Parameter(String),
}

#[derive(Debug)]
pub struct Route {
    segments: Vec<Segment>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RouteError {
    InvalidPath,
    InvalidTemplate,
    Ambiguous,
    TooManyRoutes,
}

fn segments(path: &str) -> Result<Vec<&str>, RouteError> {
    if path.len() > MAX_PATH_BYTES || !path.starts_with('/') {
        return Err(RouteError::InvalidPath);
    }
    if path == "/" {
        return Ok(Vec::new());
    }
    let parts: Vec<_> = path[1..].split('/').collect();
    if parts.len() > MAX_SEGMENTS
        || parts.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || !part.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'~' | b'{' | b'}')
                })
        })
    {
        return Err(RouteError::InvalidPath);
    }
    Ok(parts)
}

impl Route {
    pub fn compile(path: &str) -> Result<Self, RouteError> {
        let mut compiled = Vec::new();
        for part in segments(path)? {
            if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
                if name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || compiled
                        .iter()
                        .any(|s| matches!(s, Segment::Parameter(n) if n == name))
                {
                    return Err(RouteError::InvalidTemplate);
                }
                compiled.push(Segment::Parameter(name.to_owned()));
            } else if part.contains(['{', '}']) {
                return Err(RouteError::InvalidTemplate);
            } else {
                compiled.push(Segment::Literal(part.to_owned()));
            }
        }
        Ok(Self { segments: compiled })
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(a, b)| match (a, b) {
                    (Segment::Literal(a), Segment::Literal(b)) => a == b,
                    _ => true,
                })
    }

    fn matches(&self, parts: &[&str]) -> bool {
        self.segments.len() == parts.len()
            && self
                .segments
                .iter()
                .zip(parts)
                .all(|(segment, part)| match segment {
                    Segment::Literal(literal) => literal.as_str() == *part,
                    Segment::Parameter(_) => true,
                })
    }
}

/// Compile a small route table; reject all overlapping templates rather than
/// rely on order or backend-specific precedence. Indices preserve input order.
pub fn compile_routes(paths: &[&str]) -> Result<Vec<Route>, RouteError> {
    if paths.len() > MAX_ROUTES {
        return Err(RouteError::TooManyRoutes);
    }
    let mut routes = Vec::<Route>::new();
    for path in paths {
        let route = Route::compile(path)?;
        if routes.iter().any(|other| other.overlaps(&route)) {
            return Err(RouteError::Ambiguous);
        }
        routes.push(route);
    }
    Ok(routes)
}

/// Match a raw path only; query parsing is a separate concern. No decoding or rewriting.
pub fn match_route(routes: &[Route], path: &str) -> Result<Option<usize>, RouteError> {
    let parts = segments(path)?;
    if parts.iter().any(|part| part.contains(['{', '}'])) {
        return Err(RouteError::InvalidPath);
    }
    Ok(routes.iter().position(|route| route.matches(&parts)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_parameter_routes_match_case_sensitively() {
        let routes = compile_routes(&["/", "/items/{id}", "/health"]).unwrap();
        assert_eq!(match_route(&routes, "/"), Ok(Some(0)));
        assert_eq!(match_route(&routes, "/items/a-1"), Ok(Some(1)));
        assert_eq!(match_route(&routes, "/health"), Ok(Some(2)));
        assert_eq!(match_route(&routes, "/Items/a-1"), Ok(None));
        assert_eq!(match_route(&routes, "/items"), Ok(None));
    }

    #[test]
    fn ambiguous_routes_fail_compilation() {
        for paths in [
            ["/a/{x}", "/a/{y}"],
            ["/a/{x}", "/a/me"],
            ["/{x}/b", "/a/{y}"],
            ["/a", "/a"],
        ] {
            assert_eq!(compile_routes(&paths).unwrap_err(), RouteError::Ambiguous);
        }
    }

    #[test]
    fn ambiguous_or_unsupported_paths_are_rejected() {
        let routes = compile_routes(&["/items/{id}"]).unwrap();
        for path in [
            "/items/%2F",
            "/items/%00",
            "/items/%ZZ",
            "/items/%41",
            "/items/..",
            "/items/.",
            "/items//a",
            "/items/a/",
            "/items/a;b",
            "/items/a?x=1",
            "/items/a#b",
            "/items/ä",
            "/items/{id}",
            "http://example.test/items/a",
            "*",
        ] {
            assert_eq!(
                match_route(&routes, path),
                Err(RouteError::InvalidPath),
                "{path}"
            );
        }
    }

    #[test]
    fn invalid_templates_and_limits_fail() {
        for path in ["/a/{}", "/a/x{id}", "/a/{x-y}", "/{id}/{id}"] {
            assert!(Route::compile(path).is_err(), "{path}");
        }
        assert_eq!(
            compile_routes(&vec!["/a"; MAX_ROUTES + 1]).unwrap_err(),
            RouteError::TooManyRoutes
        );
        assert!(Route::compile(&format!("/{}", "a".repeat(MAX_PATH_BYTES))).is_err());
        assert!(Route::compile(&"/a".repeat(MAX_SEGMENTS + 1)).is_err());
    }
}
