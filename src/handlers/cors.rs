//! Cross-origin requests: lets the pages of other sites use a bucket from the
//! browser, as far as the CORS rules of the bucket allow it.
//!
//! The rules only tell the browser what a page may see. They grant nothing:
//! signature and bucket policy are checked as for any other request.

use crate::{AppState, S3Error, S3ErrorCode};
use axum::{
    extract::{Request, State},
    http::{
        header::{self, HeaderName},
        HeaderMap, HeaderValue, Method, StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct CorsConfiguration {
    #[serde(rename = "CORSRule", default)]
    rules: Vec<CorsRule>,
}

#[derive(Debug, Deserialize)]
struct CorsRule {
    #[serde(rename = "AllowedOrigin", default)]
    origins: Vec<String>,
    #[serde(rename = "AllowedMethod", default)]
    methods: Vec<String>,
    #[serde(rename = "AllowedHeader", default)]
    headers: Vec<String>,
    #[serde(rename = "ExposeHeader", default)]
    expose: Vec<String>,
    #[serde(rename = "MaxAgeSeconds")]
    max_age: Option<u32>,
}

/// Matches a pattern with at most one `*`, which stands for any text.
fn matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        Some((start, end)) => {
            value.len() >= start.len() + end.len()
                && value.starts_with(start)
                && value.ends_with(end)
        }
        None => pattern == value,
    }
}

impl CorsRule {
    fn allows(&self, origin: &str, method: &str) -> bool {
        self.methods.iter().any(|m| m == method) && self.origins.iter().any(|o| matches(o, origin))
    }

    fn allows_header(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .any(|pattern| matches(&pattern.to_ascii_lowercase(), &name))
    }

    /// Adds what the browser needs to know for a request from `origin`.
    fn describe(&self, origin: &str, headers: &mut HeaderMap) {
        if self.origins.iter().any(|o| o == "*") {
            set(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        } else {
            set(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            set(headers, header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
        }
        set(
            headers,
            header::ACCESS_CONTROL_ALLOW_METHODS,
            &self.methods.join(", "),
        );
        if !self.expose.is_empty() {
            set(
                headers,
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                &self.expose.join(", "),
            );
        }
        if let Some(seconds) = self.max_age {
            set(
                headers,
                header::ACCESS_CONTROL_MAX_AGE,
                &seconds.to_string(),
            );
        }
        // A cache must not serve the answer for one origin to another.
        headers.append(
            header::VARY,
            HeaderValue::from_static(
                "Origin, Access-Control-Request-Headers, Access-Control-Request-Method",
            ),
        );
    }
}

fn set(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

fn parse(xml: &str) -> Result<Vec<CorsRule>, S3Error> {
    let error = |code, message: String| S3Error::new(code, message, StatusCode::BAD_REQUEST);
    let config: CorsConfiguration = quick_xml::de::from_str(xml)
        .map_err(|e| error(S3ErrorCode::MalformedXML, format!("Invalid CORS XML: {e}")))?;
    if config.rules.is_empty() || config.rules.len() > 100 {
        return Err(error(
            S3ErrorCode::MalformedXML,
            "A CORS configuration needs between 1 and 100 rules".into(),
        ));
    }
    for rule in &config.rules {
        if rule.origins.is_empty() || rule.methods.is_empty() {
            return Err(error(
                S3ErrorCode::MalformedXML,
                "A CORS rule needs an AllowedOrigin and an AllowedMethod".into(),
            ));
        }
        const METHODS: [&str; 5] = ["GET", "PUT", "POST", "DELETE", "HEAD"];
        if let Some(method) = rule.methods.iter().find(|m| !METHODS.contains(&m.as_str())) {
            return Err(error(
                S3ErrorCode::InvalidRequest,
                format!(
                    "Found unsupported HTTP method in CORS config. Unsupported method is {method}"
                ),
            ));
        }
        if let Some(pattern) = rule
            .origins
            .iter()
            .chain(&rule.headers)
            .find(|p| p.matches('*').count() > 1)
        {
            return Err(error(
                S3ErrorCode::InvalidRequest,
                format!("\"{pattern}\" can not have more than one wildcard."),
            ));
        }
    }
    Ok(config.rules)
}

/// Refuses CORS rules that could not be applied later.
pub(super) fn validate(xml: &str) -> Result<(), S3Error> {
    parse(xml).map(|_| ())
}

async fn rules_of(state: &AppState, path: &str) -> Result<Vec<CorsRule>, S3Error> {
    let bucket = path.trim_start_matches('/').split('/').next().unwrap_or("");
    let bucket = percent_encoding::percent_decode_str(bucket).decode_utf8_lossy();
    let Some(xml) = state.bucket_meta.get_bucket_config(&bucket, "cors").await? else {
        return Ok(Vec::new());
    };
    // Rules stored before they were validated may be anything.
    Ok(parse(&xml).unwrap_or_else(|e| {
        tracing::warn!(bucket = %bucket, error = ?e, "Ignoring invalid CORS rules");
        Vec::new()
    }))
}

fn text(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn requested_headers(headers: &HeaderMap) -> Vec<&str> {
    text(headers, header::ACCESS_CONTROL_REQUEST_HEADERS)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect()
}

fn find_rule<'a>(
    rules: &'a [CorsRule],
    origin: &str,
    method: &str,
    requested: &[&str],
) -> Option<&'a CorsRule> {
    rules.iter().find(|rule| {
        rule.allows(origin, method) && requested.iter().all(|name| rule.allows_header(name))
    })
}

/// Answers the browser's question whether a page may send a request.
fn preflight(rules: &[CorsRule], origin: &str, headers: &HeaderMap) -> Result<Response, S3Error> {
    let refused = |code, message: &str, status| Err(S3Error::new(code, message, status));
    let Some(method) = text(headers, header::ACCESS_CONTROL_REQUEST_METHOD) else {
        return refused(
            S3ErrorCode::InvalidRequest,
            "Insufficient information. Access-Control-Request-Method request header needed.",
            StatusCode::BAD_REQUEST,
        );
    };
    let requested = requested_headers(headers);
    // The same answer for a bucket that does not exist: nobody signed this.
    if rules.is_empty() {
        return refused(
            S3ErrorCode::AccessForbidden,
            "CORSResponse: CORS is not enabled for this bucket.",
            StatusCode::FORBIDDEN,
        );
    }
    let rule = find_rule(rules, origin, method, &requested);
    let Some(rule) = rule else {
        // The words of S3, including the typo: clients compare them.
        return refused(
            S3ErrorCode::AccessForbidden,
            "CORSResponse: This CORS request is not allowed. This is usually because the \
             evalution of Origin, request method / Access-Control-Request-Method or \
             Access-Control-Request-Headers are not whitelisted by the resource's CORS spec.",
            StatusCode::FORBIDDEN,
        );
    };
    let mut response = StatusCode::OK.into_response();
    rule.describe(origin, response.headers_mut());
    if !requested.is_empty() {
        set(
            response.headers_mut(),
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            &requested.join(", ").to_ascii_lowercase(),
        );
    }
    Ok(response)
}

/// Middleware: answers preflight requests, and tells the browser about every
/// other answer whether the page may see it.
pub async fn apply(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let is_preflight = request.method() == Method::OPTIONS;
    let origin = request.headers().get(header::ORIGIN);
    let Some(origin) = origin.and_then(|o| o.to_str().ok()).map(str::to_string) else {
        if is_preflight {
            return S3Error::new(
                S3ErrorCode::InvalidRequest,
                "Insufficient information. Origin request header needed.",
                StatusCode::BAD_REQUEST,
            )
            .into_response();
        }
        return next.run(request).await;
    };
    let rules = match rules_of(&state, request.uri().path()).await {
        Ok(rules) => rules,
        Err(e) if is_preflight => return e.into_response(),
        // Not worth failing a request that may well work without a browser.
        Err(e) => {
            tracing::error!(error = ?e, "CORS rules could not be read");
            Vec::new()
        }
    };
    if is_preflight {
        return preflight(&rules, &origin, request.headers()).unwrap_or_else(|e| e.into_response());
    }
    // Like S3, a request that names a method and headers as in a preflight is
    // judged by those.
    let method = text(request.headers(), header::ACCESS_CONTROL_REQUEST_METHOD)
        .unwrap_or(request.method().as_str());
    let rule = find_rule(
        &rules,
        &origin,
        method,
        &requested_headers(request.headers()),
    );
    let mut response = next.run(request).await;
    if let Some(rule) = rule {
        rule.describe(&origin, response.headers_mut());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
        <CORSRule><AllowedOrigin>https://*.example.com</AllowedOrigin>
            <AllowedMethod>PUT</AllowedMethod><AllowedMethod>GET</AllowedMethod>
            <AllowedHeader>X-Amz-*</AllowedHeader><AllowedHeader>content-type</AllowedHeader>
            <ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>600</MaxAgeSeconds></CORSRule>
        <CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule>
        </CORSConfiguration>"#;

    fn ask(origin: &str, method: &str, names: &str) -> Option<HeaderMap> {
        let mut headers = HeaderMap::new();
        set(&mut headers, header::ACCESS_CONTROL_REQUEST_METHOD, method);
        set(&mut headers, header::ACCESS_CONTROL_REQUEST_HEADERS, names);
        let answer = preflight(&parse(RULES).unwrap(), origin, &headers).ok()?;
        Some(answer.headers().clone())
    }

    #[test]
    fn a_preflight_needs_one_rule_for_origin_method_and_headers() {
        let allowed = ask("https://app.example.com", "PUT", "X-Amz-Date, Content-Type").unwrap();
        assert_eq!(
            allowed["access-control-allow-origin"],
            "https://app.example.com"
        );
        assert_eq!(
            allowed["access-control-allow-headers"],
            "x-amz-date, content-type"
        );
        assert_eq!(allowed["access-control-allow-methods"], "PUT, GET");
        assert_eq!(allowed["access-control-expose-headers"], "ETag");
        assert_eq!(allowed["access-control-max-age"], "600");
        assert!(allowed.contains_key("vary"));

        assert!(ask("https://app.example.com", "DELETE", "").is_none());
        assert!(ask("https://app.example.com", "PUT", "authorization").is_none());
        assert!(ask("https://example.org", "PUT", "").is_none());
        assert!(ask("https://example.com.evil.org", "PUT", "").is_none());
    }

    #[test]
    fn any_origin_never_comes_with_credentials() {
        let allowed = ask("https://example.org", "GET", "").unwrap();
        assert_eq!(allowed["access-control-allow-origin"], "*");
        assert!(!allowed.contains_key("access-control-allow-credentials"));
    }

    #[test]
    fn rules_that_cannot_be_applied_are_refused() {
        let rule = |origin: &str, method: &str| {
            format!("<CORSConfiguration><CORSRule><AllowedOrigin>{origin}</AllowedOrigin><AllowedMethod>{method}</AllowedMethod></CORSRule></CORSConfiguration>")
        };
        assert!(parse(&rule("*", "GET")).is_ok());
        assert!(parse(&rule("*", "PATCH")).is_err());
        assert!(parse(&rule("https://*.*.org", "GET")).is_err());
        assert!(parse("<CORSConfiguration></CORSConfiguration>").is_err());
        assert!(parse("{}").is_err());
    }
}
