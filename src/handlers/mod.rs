//! Shared utilities and module definitions for S3 request handlers.
//! This file provides common functions for validating authentication and bucket policies.
//! It acts as a central point for coordinating access control before specific handlers are executed.

use crate::auth::identity::IdentityPolicies;
use crate::auth::policy::{PolicyEvaluator, PolicyResult, ANYBODY};
use crate::{AppState, S3Error, S3ErrorCode, S3User, SigV4Params};
use axum::http::StatusCode;
use std::collections::HashMap;

/// Query parameters that turn a request on an object or bucket into one on a
/// sub-resource of it.
const SUB_RESOURCES: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "attributes",
    "cors",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "lifecycle",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "ownershipControls",
    "policy",
    "publicAccessBlock",
    "replication",
    "requestPayment",
    "restore",
    "retention",
    "select",
    "tagging",
    "torrent",
    "uploads",
    "versioning",
    "website",
];

fn not_implemented(sub_resource: &str) -> S3Error {
    S3Error::new(
        S3ErrorCode::NotImplemented,
        format!("The sub-resource {sub_resource:?} is not implemented for this operation."),
        StatusCode::NOT_IMPLEMENTED,
    )
}

/// Refuses a request for a sub-resource the handler has not dealt with.
///
/// Call it once every supported one has been dispatched. Falling through means
/// acting on the object itself: `PUT ?acl` replaced its content with the ACL
/// document and `DELETE ?tagging` deleted it, both reported as a success.
pub fn reject_sub_resource(query: &[(String, String)]) -> Result<(), S3Error> {
    match query
        .iter()
        .find(|(name, _)| SUB_RESOURCES.contains(&name.as_str()))
    {
        Some((name, _)) => Err(not_implemented(name)),
        None => Ok(()),
    }
}

/// The same for requests that overwrite or delete something.
///
/// Here a parameter without a value is refused even if it is not in the list.
/// That is what a sub-resource looks like, S3 keeps adding new ones, and a
/// needless error costs less than lost data. Signature parameters and those
/// that take a value may legitimately arrive empty.
pub fn reject_sub_resource_strictly(query: &[(String, String)]) -> Result<(), S3Error> {
    reject_sub_resource(query)?;
    match query.iter().find(|(name, value)| {
        value.is_empty()
            && !name.is_empty()
            && !name.to_ascii_lowercase().starts_with("x-amz-")
            && !["versionId", "uploadId", "partNumber"].contains(&name.as_str())
    }) {
        Some((name, _)) => Err(not_implemented(name)),
        None => Ok(()),
    }
}

/// Whether an If-Match or If-None-Match value covers this ETag.
fn names_etag(value: &str, etag: &str) -> bool {
    value
        .split(',')
        .map(str::trim)
        .any(|v| v == "*" || v.trim_matches('"') == etag.trim_matches('"'))
}

fn precondition_failed() -> S3Error {
    S3Error::new(
        S3ErrorCode::PreconditionFailed,
        "At least one of the pre-conditions you specified did not hold",
        StatusCode::PRECONDITION_FAILED,
    )
}

/// Reads a date header as whole seconds, which is all an HTTP date has.
/// Compare with `DateTime::timestamp`: against the stored fraction, an object
/// would count as modified after its own Last-Modified.
fn date_header(headers: &axum::http::HeaderMap, name: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc2822(headers.get(name)?.to_str().ok()?)
        .ok()
        .map(|d| d.timestamp())
}

/// What the conditions of a GET or HEAD allow the server to send.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadCondition {
    Serve,
    /// The client's copy is current: 304, without a body.
    NotModified,
}

/// Evaluates the conditions of a GET or HEAD in the order RFC 9110 13.2.2
/// prescribes. An ETag condition overrides the date condition next to it,
/// because a date cannot tell two changes within one second apart.
pub fn check_read_conditions(
    headers: &axum::http::HeaderMap,
    object: &crate::S3ObjectMetadata,
) -> Result<ReadCondition, S3Error> {
    let header = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or(""));
    let modified = object.created_at.timestamp();

    let unchanged = match header("if-match") {
        Some(value) => names_etag(value, &object.checksum),
        None => date_header(headers, "if-unmodified-since").is_none_or(|d| modified <= d),
    };
    if !unchanged {
        return Err(precondition_failed());
    }
    let client_is_current = match header("if-none-match") {
        // Proxies that compress mark the ETag as weak. For this header, and
        // only for this one, a weak match is good enough.
        Some(value) => names_etag(&value.replace("W/\"", "\""), &object.checksum),
        None => date_header(headers, "if-modified-since").is_some_and(|d| modified <= d),
    };
    Ok(if client_is_current {
        ReadCondition::NotModified
    } else {
        ReadCondition::Serve
    })
}

/// Whether If-Range permits answering with a part of the object. If not, the
/// object has changed since the client got its first part, and it needs all of
/// it: another range would be joined to data it does not belong to.
pub fn if_range_holds(headers: &axum::http::HeaderMap, object: &crate::S3ObjectMetadata) -> bool {
    let Some(value) = headers.get("if-range") else {
        return true;
    };
    match date_header(headers, "if-range") {
        Some(date) => date == object.created_at.timestamp(),
        None => value
            .to_str()
            .is_ok_and(|v| v.trim().trim_matches('"') == object.checksum.trim_matches('"')),
    }
}

/// Evaluates If-Match and If-None-Match of a write against the ETag of the
/// object it would replace, if there is one.
fn check_write_conditions(
    headers: &axum::http::HeaderMap,
    current: Option<&str>,
) -> Result<(), S3Error> {
    let header = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or(""));

    if let Some(value) = header("if-match") {
        match current {
            // S3 answers 404 here, not 412.
            None => {
                return Err(S3Error::new(
                    S3ErrorCode::NoSuchKey,
                    "The specified key does not exist.",
                    StatusCode::NOT_FOUND,
                ))
            }
            Some(etag) if !names_etag(value, etag) => return Err(precondition_failed()),
            Some(_) => {}
        }
    }
    if let (Some(value), Some(etag)) = (header("if-none-match"), current) {
        if names_etag(value, etag) {
            return Err(precondition_failed());
        }
    }
    Ok(())
}

/// Locks an object for writing, provided the request's conditions hold.
///
/// The conditions stay true for as long as the returned guard is kept, so keep
/// it until both the data and the metadata are written.
pub async fn lock_for_write<'a>(
    state: &'a crate::AppState,
    headers: &axum::http::HeaderMap,
    bucket: &str,
    key: &str,
) -> Result<tokio::sync::MutexGuard<'a, ()>, S3Error> {
    let guard = state.key_locks.lock(bucket, key).await;
    if headers.contains_key("if-match") || headers.contains_key("if-none-match") {
        let current = state.bucket_meta.get_object(bucket, key).await?;
        check_write_conditions(headers, current.as_ref().map(|o| o.checksum.as_str()))?;
    }
    Ok(guard)
}

/// Looks up a multipart upload, answering NoSuchUpload for anything that is not
/// one belonging to this bucket and key.
///
/// The bucket and key matter: access was checked against the ones in the URL,
/// so an id from elsewhere would reach an upload nobody checked access to.
pub async fn find_upload(
    state: &AppState,
    upload_id: &str,
    bucket: &str,
    key: &str,
) -> Result<crate::MultipartUpload, S3Error> {
    state
        .multipart_meta
        .get_multipart(upload_id)
        .await?
        .filter(|u| u.bucket == bucket && u.key == key)
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::NoSuchUpload,
                "The specified upload does not exist.",
                StatusCode::NOT_FOUND,
            )
        })
}

/// Rejects a bucket name or object key that the storage engine would refuse.
///
/// The storage engine validates these too and is the authority — this exists so
/// that a malformed name comes back as a 400 with an S3 error code, rather than
/// surfacing as a 500 from deep inside the filesystem layer.
pub fn validate_names(bucket: &str, key: Option<&str>) -> Result<(), S3Error> {
    crate::storage::validate_bucket_name(bucket).map_err(|e| {
        S3Error::new(
            S3ErrorCode::InvalidBucketName,
            e.to_string(),
            StatusCode::BAD_REQUEST,
        )
    })?;
    if let Some(key) = key {
        crate::storage::validate_object_key(key).map_err(|e| {
            S3Error::new(
                S3ErrorCode::InvalidKey,
                e.to_string(),
                StatusCode::BAD_REQUEST,
            )
        })?;
    }
    Ok(())
}

/// Whether a DELETE asks to remove everything below its path as well.
fn is_force_delete(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("x-minio-force-delete")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"))
}

/// Deletes the given objects, provided the caller may delete every one of them.
/// If the bucket policy protects a single one, nothing is deleted at all.
async fn delete_all(
    state: &AppState,
    params: &SigV4Params,
    bucket: &str,
    objects: &[crate::S3ObjectMetadata],
) -> Result<(), S3Error> {
    for object in objects {
        validate_policy(state, params, "DELETE", bucket, Some(&object.key)).await?;
    }
    for object in objects {
        let _guard = state.key_locks.lock(bucket, &object.key).await;
        state.storage.delete(bucket, &object.key).await?;
        state.bucket_meta.delete_object(bucket, &object.key).await?;
    }
    Ok(())
}

/// Escapes text for interpolation into an XML element.
///
/// Most responses go through quick_xml, which escapes on its own. A handful are
/// assembled by hand with format!, and those carry values the client chose:
/// object tags above all, which are arbitrary user strings. Without escaping, a
/// tag value containing `<` produces a response that is not well-formed XML, so
/// the client fails to parse a reply to a request that in fact succeeded — and
/// a value crafted with closing and opening tags can forge elements the server
/// never wrote.
///
/// `&` has to be replaced first, or it would corrupt the entities introduced by
/// the replacements after it.
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub mod access;
pub mod admin;
pub mod bucket;
pub mod cors;
pub mod multipart;
pub mod object;
pub mod post_object;
mod select;
pub mod usage;
pub mod user;

/// The error for a request whose time does not fit its signature.
fn age_error(e: crate::auth::AgeError) -> S3Error {
    use crate::auth::AgeError::*;
    let (code, message, status) = match e {
        NoDate => (
            S3ErrorCode::AccessDenied,
            "The request needs a valid Date or x-amz-date",
            StatusCode::FORBIDDEN,
        ),
        OtherDay => (
            S3ErrorCode::SignatureDoesNotMatch,
            "The date of the credential scope is not the date of the request",
            StatusCode::FORBIDDEN,
        ),
        Skewed => (
            S3ErrorCode::RequestTimeTooSkewed,
            "The difference between the request time and the current time is too large.",
            StatusCode::FORBIDDEN,
        ),
        ExpiresTooLong => (
            S3ErrorCode::AuthorizationQueryParametersError,
            "X-Amz-Expires must not be more than a week (604800 seconds)",
            StatusCode::BAD_REQUEST,
        ),
        Expired => (
            S3ErrorCode::AccessDenied,
            "Request has expired",
            StatusCode::FORBIDDEN,
        ),
    };
    S3Error::new(code, message, status)
}

/// Refuses a request with headers that change its meaning but are not covered
/// by its signature. Otherwise whoever holds a presigned URL decides what it
/// does. `signed` holds the names in lowercase.
fn reject_unsigned_headers(
    headers: &axum::http::HeaderMap,
    signed: &[String],
) -> Result<(), S3Error> {
    // Part of the signature in another way, or without any effect here.
    // S3 itself insists on x-amz-acl. ACLs are ignored here, and clients that
    // work with MinIO add the header to presigned uploads.
    const HARMLESS: &[&str] = &[
        "x-amz-acl",
        "x-amz-content-sha256",
        "x-amz-date",
        "x-amz-security-token",
        "x-amz-user-agent",
    ];
    let unsigned: Vec<&str> = headers
        .keys()
        .map(|name| name.as_str())
        .filter(|name| name.starts_with("x-amz-") || name.starts_with("x-minio-"))
        .filter(|name| !HARMLESS.contains(name) && !signed.iter().any(|s| s == name))
        .collect();
    if unsigned.is_empty() {
        return Ok(());
    }
    Err(S3Error::new(
        S3ErrorCode::AccessDenied,
        format!(
            "There were headers present in the request which were not signed: {}",
            unsigned.join(", ")
        ),
        StatusCode::FORBIDDEN,
    ))
}

/// The text of a header, including one that is not plain ASCII.
///
/// `HeaderValue::to_str` fails on such a value, and treating the failure as an
/// empty or missing header breaks signatures and loses data. Clients send
/// UTF-8, or Latin-1 as HTTP once specified (Node.js still does). Both sign
/// the text itself in UTF-8.
pub(crate) fn header_text(value: &axum::http::HeaderValue) -> String {
    let bytes = value.as_bytes();
    std::str::from_utf8(bytes).map_or_else(
        |_| bytes.iter().map(|b| char::from(*b)).collect(),
        str::to_string,
    )
}

/// The header value that returns stored metadata to a client.
///
/// As S3 documents it, user metadata outside ASCII is encoded after RFC 2047.
/// Other headers go out the way they came in.
pub(crate) fn metadata_header_value(name: &str, value: &str) -> Option<axum::http::HeaderValue> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    if name.starts_with("x-amz-meta-") && !value.is_ascii() {
        return format!("=?UTF-8?B?{}?=", STANDARD.encode(value))
            .parse()
            .ok();
    }
    axum::http::HeaderValue::from_bytes(value.as_bytes()).ok()
}

/// Reads a request body of at most `limit` bytes and checks that it is the one
/// that was signed.
pub(crate) async fn read_signed_body(
    body: axum::body::Body,
    limit: usize,
    signed_hash: &str,
) -> Result<axum::body::Bytes, S3Error> {
    let body = axum::body::to_bytes(body, limit).await.map_err(|_| {
        S3Error::new(
            S3ErrorCode::InvalidRequest,
            "The request body could not be read or is too large.",
            StatusCode::BAD_REQUEST,
        )
    })?;
    check_signed_body(signed_hash, &body)?;
    Ok(body)
}

/// The signature covers the hash the client announced, not the body itself.
/// Without comparing the two, anybody on the way could replace the body.
pub(crate) fn check_signed_body(signed_hash: &str, body: &[u8]) -> Result<(), S3Error> {
    use sha2::Digest;
    if crate::storage::is_real_sha256(signed_hash)
        && !hex::encode(sha2::Sha256::digest(body)).eq_ignore_ascii_case(signed_hash)
    {
        return Err(S3Error::new(
            S3ErrorCode::XAmzContentSHA256Mismatch,
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(())
}

/// Looks up the user of an access key that signs a request, and checks that
/// the key may be used for it.
async fn find_signer(
    state: &AppState,
    access_key: &str,
    method: &str,
    query: &[(String, String)],
) -> Result<S3User, S3Error> {
    let denied =
        |message: &str| S3Error::new(S3ErrorCode::AccessDenied, message, StatusCode::FORBIDDEN);
    let user = state
        .user_meta
        .get_user(access_key)
        .await?
        .ok_or_else(|| denied("Invalid Access Key"))?;
    if let Some(reason) = user.refusal(chrono::Utc::now()) {
        return Err(denied(reason));
    }
    if user.read_only && !only_reads(method, query) {
        return Err(denied("This access key is read-only"));
    }
    Ok(user)
}

/// Whether a request changes nothing. Asked once for all handlers, so that a
/// new one cannot forget to.
fn only_reads(method: &str, query: &[(String, String)]) -> bool {
    matches!(method, "GET" | "HEAD") || (method == "POST" && is_select(query))
}

/// Recognises S3 Select, the one POST request that only reads. With any
/// parameter that does not belong to it, the request may be something else.
pub(crate) fn is_select(query: &[(String, String)]) -> bool {
    let names = || query.iter().map(|(name, _)| name.to_ascii_lowercase());
    names().any(|name| name == "select" || name == "select-type")
        && names().all(|name| {
            name.starts_with("x-amz-")
                || matches!(
                    name.as_str(),
                    "select" | "select-type" | "x-id" | "awsaccesskeyid" | "signature" | "expires"
                )
        })
}

/// Checks the signature of a request, and returns it with the hash of the body
/// it covers.
pub async fn validate_auth(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
    payload_hash: &str,
) -> Result<(SigV4Params, String), S3Error> {
    let valid = check_signature(state, method, uri, query, headers, payload_hash).await?;
    note_use(state, &valid.0.access_key).await;
    Ok(valid)
}

/// Writes down now and then that a key was used. Call it only once the
/// signature is known to be valid.
async fn note_use(state: &AppState, access_key: &str) {
    let now = chrono::Utc::now();
    if state.last_used.note(access_key, now) {
        if let Err(error) = state.user_meta.set_last_used(access_key, now).await {
            // No reason to refuse the request.
            tracing::warn!(?error, "The last use of an access key could not be stored");
        }
    }
}

async fn check_signature(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
    payload_hash: &str,
) -> Result<(SigV4Params, String), S3Error> {
    let query_map: HashMap<String, String> = query.iter().cloned().collect();

    // SigV2 presigned URL: AWSAccessKeyId + Signature + Expires
    if query_map.contains_key("AWSAccessKeyId") {
        // This signature covers no headers at all.
        reject_unsigned_headers(headers, &[])?;
        return validate_auth_sigv2(state, method, uri, query, &query_map).await;
    }

    // SigV2 header auth: Authorization: AWS access_key:signature
    if let Some(auth_header) = headers.get("authorization").and_then(|h| h.to_str().ok()) {
        if auth_header.starts_with("AWS ") && !auth_header.starts_with("AWS4") {
            return validate_auth_sigv2_header(state, method, uri, query, headers, auth_header)
                .await;
        }
    }

    let params =
        if let Some(auth_header) = headers.get("authorization").and_then(|h| h.to_str().ok()) {
            SigV4Params::parse(auth_header).map_err(|e| {
                S3Error::new(
                    S3ErrorCode::AccessDenied,
                    format!("Invalid Authorization header: {}", e),
                    StatusCode::FORBIDDEN,
                )
            })?
        } else if query_map.contains_key("X-Amz-Algorithm") {
            SigV4Params::parse_query(&query_map).map_err(|e| {
                S3Error::new(
                    S3ErrorCode::AccessDenied,
                    format!("Invalid Pre-signed URL: {}", e),
                    StatusCode::FORBIDDEN,
                )
            })?
        } else {
            return Err(S3Error::new(
                S3ErrorCode::AccessDenied,
                "Missing authentication",
                StatusCode::FORBIDDEN,
            ));
        };

    let user = find_signer(state, &params.access_key, method, query).await?;

    let mut header_map = HashMap::new();
    for name in headers.keys() {
        let hn = name.as_str().to_lowercase();
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|v| header_text(v).trim_ascii().to_string())
            .collect();
        header_map.insert(hn, values.join(","));
    }

    let auth_payload_hash = if let Some(h) = headers.get("x-amz-content-sha256") {
        h.to_str().unwrap_or(payload_hash)
    } else if let Some(h) = query_map.get("X-Amz-Content-Sha256") {
        h.as_str()
    } else if params.is_presigned {
        "UNSIGNED-PAYLOAD"
    } else {
        payload_hash
    };

    tracing::debug!(method = %method, uri = %uri, payload_hash = %auth_payload_hash, "Validating Auth");

    let amz_date = params
        .amz_date
        .as_deref()
        .or_else(|| header_map.get("x-amz-date").map(String::as_str));
    crate::auth::check_age(&params, amz_date, chrono::Utc::now()).map_err(age_error)?;
    let signed: Vec<String> = params
        .signed_headers
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    if !signed.iter().any(|name| name == "host") {
        return Err(S3Error::new(
            S3ErrorCode::AccessDenied,
            "The host header must be signed",
            StatusCode::FORBIDDEN,
        ));
    }
    reject_unsigned_headers(headers, &signed)?;

    let is_valid = state
        .auth
        .validate(
            method,
            uri,
            query,
            &header_map,
            &params,
            auth_payload_hash,
            &user.secret_key,
        )
        .map_err(S3Error::internal)?;

    if !is_valid {
        return Err(S3Error::new(
            S3ErrorCode::SignatureDoesNotMatch,
            "Signature mismatch or expired",
            StatusCode::FORBIDDEN,
        ));
    }

    Ok((params, auth_payload_hash.to_string()))
}

async fn validate_auth_sigv2_header(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
    auth_header: &str,
) -> Result<(SigV4Params, String), S3Error> {
    // Format: "AWS access_key:signature"
    let rest = &auth_header[4..]; // strip "AWS "
    let (access_key, signature) = rest.split_once(':').ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::AccessDenied,
            "Invalid SigV2 Authorization header",
            StatusCode::FORBIDDEN,
        )
    })?;

    let user = find_signer(state, access_key, method, query).await?;

    let mut header_map = HashMap::new();
    for name in headers.keys() {
        let hn = name.as_str().to_lowercase();
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|v| header_text(v).trim_ascii().to_string())
            .collect();
        header_map.insert(hn, values.join(","));
    }

    // SigV2 covers every x-amz-* header, but no others.
    let signed: Vec<String> = header_map
        .keys()
        .filter(|name| name.starts_with("x-amz-"))
        .cloned()
        .collect();
    reject_unsigned_headers(headers, &signed)?;
    let date = header_map
        .get("x-amz-date")
        .or_else(|| header_map.get("date"))
        .and_then(|date| {
            chrono::DateTime::parse_from_rfc2822(date)
                .map(|d| d.to_utc())
                .or_else(|_| {
                    chrono::NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ")
                        .map(|d| d.and_utc())
                })
                .ok()
        })
        .ok_or(crate::auth::AgeError::NoDate)
        .map_err(age_error)?;
    crate::auth::check_skew(date, chrono::Utc::now()).map_err(age_error)?;

    // Build canonical resource: path + relevant sub-resources from query
    // These sub-resources must be included in the SigV2 canonical resource
    const SIGV2_SUB_RESOURCES: &[&str] = &[
        "acl",
        "cors",
        "delete",
        "lifecycle",
        "location",
        "logging",
        "notification",
        "partNumber",
        "policy",
        "requestPayment",
        "restore",
        "tagging",
        "torrent",
        "uploadId",
        "uploads",
        "versionId",
        "versioning",
        "versions",
        "website",
    ];
    let mut sub_resources: Vec<String> = query
        .iter()
        .filter(|(k, _)| SIGV2_SUB_RESOURCES.contains(&k.as_str()))
        .map(|(k, v)| {
            if v.is_empty() {
                k.clone()
            } else {
                format!("{}={}", k, v)
            }
        })
        .collect();
    sub_resources.sort();
    let canonical_resource = if sub_resources.is_empty() {
        uri.to_string()
    } else {
        format!("{}?{}", uri, sub_resources.join("&"))
    };

    let is_valid = state
        .auth
        .validate_sigv2_header(
            method,
            &canonical_resource,
            &header_map,
            signature,
            &user.secret_key,
        )
        .map_err(S3Error::internal)?;

    if !is_valid {
        return Err(S3Error::new(
            S3ErrorCode::SignatureDoesNotMatch,
            "SigV2 signature mismatch",
            StatusCode::FORBIDDEN,
        ));
    }

    Ok((
        SigV4Params {
            access_key: access_key.to_string(),
            credential_scope: String::new(),
            signed_headers: vec![],
            signature: signature.to_string(),
            is_presigned: false,
            expires: None,
            amz_date: None,
        },
        "UNSIGNED-PAYLOAD".to_string(),
    ))
}

async fn validate_auth_sigv2(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    query_map: &HashMap<String, String>,
) -> Result<(SigV4Params, String), S3Error> {
    let access_key = query_map.get("AWSAccessKeyId").ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::AccessDenied,
            "Missing AWSAccessKeyId",
            StatusCode::FORBIDDEN,
        )
    })?;
    let signature = query_map.get("Signature").ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::AccessDenied,
            "Missing Signature",
            StatusCode::FORBIDDEN,
        )
    })?;
    let expires = query_map.get("Expires").ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::AccessDenied,
            "Missing Expires",
            StatusCode::FORBIDDEN,
        )
    })?;

    let user = find_signer(state, access_key, method, query).await?;

    // Build canonical resource using the same resource list as minio-go.
    // Values are written as URL-decoded (no re-encoding), matching minio-go's
    // writeCanonicalizedResource which calls url.ParseQuery (decodes) then writes vv[0] directly.
    const SIGV2_RESOURCE_LIST: &[&str] = &[
        "acl",
        "delete",
        "lifecycle",
        "location",
        "logging",
        "notification",
        "partNumber",
        "policy",
        "requestPayment",
        "response-cache-control",
        "response-content-disposition",
        "response-content-encoding",
        "response-content-language",
        "response-content-type",
        "response-expires",
        "torrent",
        "uploadId",
        "uploads",
        "versionId",
        "versioning",
        "versions",
        "website",
    ];
    let mut parts: Vec<String> = Vec::new();
    for resource in SIGV2_RESOURCE_LIST {
        if let Some(v) = query_map.get(*resource) {
            if v.is_empty() {
                parts.push(resource.to_string());
            } else {
                parts.push(format!("{}={}", resource, v));
            }
        }
    }
    let canonical_resource = if parts.is_empty() {
        uri.to_string()
    } else {
        format!("{}?{}", uri, parts.join("&"))
    };

    let is_valid = state
        .auth
        .validate_sigv2_presigned(
            method,
            &canonical_resource,
            expires,
            signature,
            &user.secret_key,
        )
        .map_err(S3Error::internal)?;

    if !is_valid {
        return Err(S3Error::new(
            S3ErrorCode::SignatureDoesNotMatch,
            "SigV2 signature mismatch or expired",
            StatusCode::FORBIDDEN,
        ));
    }

    Ok((
        SigV4Params {
            access_key: access_key.clone(),
            credential_scope: String::new(),
            signed_headers: vec![],
            signature: signature.clone(),
            is_presigned: true,
            expires: expires.parse::<u64>().ok(),
            amz_date: None,
        },
        "UNSIGNED-PAYLOAD".to_string(),
    ))
}

pub async fn validate_policy(
    state: &AppState,
    params: &SigV4Params,
    method: &str,
    bucket: &str,
    key: Option<&str>,
) -> Result<(), S3Error> {
    let action = match (method, key) {
        ("GET", None) | ("HEAD", None) => "s3:ListBucket",
        ("GET", Some(_)) | ("HEAD", Some(_)) => "s3:GetObject",
        ("PUT", None) => "s3:CreateBucket",
        ("PUT", Some(_)) => "s3:PutObject",
        ("DELETE", None) => "s3:DeleteBucket",
        ("DELETE", Some(_)) => "s3:DeleteObject",
        ("POST", Some(_)) => "s3:PutObject",
        _ => "s3:Unknown",
    };
    let access = check_access(state, params, bucket, key, action).await?;
    let message = match access.of_user.and(access.of_bucket) {
        // An explicit Deny always wins, for the owner as much as anyone.
        PolicyResult::Deny if access.of_user == PolicyResult::Deny => {
            "Access denied by a policy of this user"
        }
        PolicyResult::Deny => "Access denied by bucket policy",
        PolicyResult::Allow => return Ok(()),
        // Nobody said anything, or there is no policy. The owner keeps access,
        // so that a policy cannot lock them out by not mentioning them.
        PolicyResult::Default if access.is_owner => return Ok(()),
        PolicyResult::Default => "Access denied: the bucket belongs to somebody else",
    };
    Err(S3Error::new(
        S3ErrorCode::AccessDenied,
        message,
        StatusCode::FORBIDDEN,
    ))
}

/// Lets everybody see the location of a bucket unless its policy says no.
///
/// Clients ask for it before anything else, also when they may only use some
/// of the objects. It is the same for all buckets and gives nothing away.
pub async fn validate_location(
    state: &AppState,
    params: &SigV4Params,
    bucket: &str,
) -> Result<(), S3Error> {
    let access = check_access(state, params, bucket, None, "s3:GetBucketLocation").await?;
    if access.of_user.and(access.of_bucket) != PolicyResult::Deny {
        return Ok(());
    }
    Err(S3Error::new(
        S3ErrorCode::AccessDenied,
        "Access denied by a policy",
        StatusCode::FORBIDDEN,
    ))
}

/// What there is to say about an action of a user on a bucket.
struct Access {
    /// By the policies of the user and their groups.
    of_user: PolicyResult,
    /// By the policy of the bucket.
    of_bucket: PolicyResult,
    is_owner: bool,
}

async fn check_access(
    state: &AppState,
    params: &SigV4Params,
    bucket: &str,
    key: Option<&str>,
    action: &str,
) -> Result<Access, S3Error> {
    if !state.bucket_meta.bucket_exists(bucket).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }
    let owner = state.bucket_meta.get_bucket_owner(bucket).await?;
    let caller = Caller::load(state, params).await?;
    let is_owner = caller.owns(owner.as_deref());
    // The user, not the access key: a permission has to survive a change of
    // keys, and so has a refusal.
    let principal = format!("arn:aws:iam:::user/{}", caller.user_id);
    Ok(Access {
        of_user: caller.ask(action, &resource_name(bucket, key))?,
        of_bucket: ask_policy(state, &principal, bucket, key, action).await?,
        is_owner,
    })
}

fn resource_name(bucket: &str, key: Option<&str>) -> String {
    match key {
        Some(key) => format!("arn:aws:s3:::{bucket}/{key}"),
        None => format!("arn:aws:s3:::{bucket}"),
    }
}

/// What the policy of a bucket says about an action.
async fn ask_policy(
    state: &AppState,
    principal: &str,
    bucket: &str,
    key: Option<&str>,
    action: &str,
) -> Result<PolicyResult, S3Error> {
    let Some(policy) = state.bucket_meta.get_bucket_policy(bucket).await? else {
        return Ok(PolicyResult::Default);
    };
    Ok(PolicyEvaluator::evaluate(
        &policy,
        principal,
        action,
        &resource_name(bucket, key),
        &crate::auth::context::RequestContext::current()?,
    ))
}

/// Checks whether a request may read an object, or list a bucket if there is
/// no key.
///
/// This is the only way in without a signature. Every other handler insists on
/// `validate_auth`, so a policy that allows everybody to write, delete or
/// change settings still takes a user to do it.
pub(crate) async fn authorize_read(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
    bucket: &str,
    key: Option<&str>,
) -> Result<(), S3Error> {
    if !is_anonymous(query, headers) {
        const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (params, _) = validate_auth(state, method, uri, query, headers, EMPTY).await?;
        return validate_policy(state, &params, method, bucket, key).await;
    }
    let action = match key {
        Some(_) => "s3:GetObject",
        None => "s3:ListBucket",
    };
    let allowed = ask_policy(state, ANYBODY, bucket, key, action).await? == PolicyResult::Allow
        && !public_access_block(state, bucket).await?.restrict_buckets;
    if allowed {
        return Ok(());
    }
    // The same for a bucket that does not exist, whose name is nobody's business.
    Err(S3Error::new(
        S3ErrorCode::AccessDenied,
        "Missing authentication",
        StatusCode::FORBIDDEN,
    ))
}

/// A request that does not even try to sign. Anything that looks like a
/// signature has to be a valid one.
fn is_anonymous(query: &[(String, String)], headers: &axum::http::HeaderMap) -> bool {
    !headers.contains_key("authorization")
        && !query.iter().any(|(name, _)| {
            let name = name.to_ascii_lowercase();
            name.starts_with("x-amz-") || name == "awsaccesskeyid" || name == "signature"
        })
}

/// The settings of `publicAccessBlock` that have a meaning here.
pub(crate) struct PublicAccessBlock {
    /// Refuses policies that allow something to everybody.
    pub block_policy: bool,
    /// Ignores what a policy allows to everybody without a signature.
    pub restrict_buckets: bool,
}

pub(crate) async fn public_access_block(
    state: &AppState,
    bucket: &str,
) -> Result<PublicAccessBlock, S3Error> {
    let xml = state
        .bucket_meta
        .get_bucket_config(bucket, "publicAccessBlock")
        .await?;
    Ok(parse_public_access_block(xml.as_deref()))
}

fn parse_public_access_block(xml: Option<&str>) -> PublicAccessBlock {
    #[derive(serde::Deserialize)]
    struct Settings {
        #[serde(rename = "BlockPublicPolicy", default)]
        block_policy: bool,
        #[serde(rename = "RestrictPublicBuckets", default)]
        restrict_buckets: bool,
    }
    let settings = match xml {
        None => Ok(Settings {
            block_policy: false,
            restrict_buckets: false,
        }),
        Some(xml) => quick_xml::de::from_str::<Settings>(xml),
    };
    match settings {
        Ok(s) => PublicAccessBlock {
            block_policy: s.block_policy,
            restrict_buckets: s.restrict_buckets,
        },
        // Somebody wanted to block something.
        Err(_) => PublicAccessBlock {
            block_policy: true,
            restrict_buckets: true,
        },
    }
}

/// Who sent a request, as far as bucket policies and ownership are concerned.
pub(crate) struct Caller {
    pub user_id: String,
    /// The ids of all users, for an administrator only.
    known_users: Option<std::collections::HashSet<String>>,
    policies: IdentityPolicies,
}

/// The policies of a user and their groups. Administrators have none.
pub(crate) async fn policies_of(
    state: &AppState,
    user_id: &str,
) -> Result<IdentityPolicies, S3Error> {
    if user_id == "admin" {
        return Ok(IdentityPolicies::default());
    }
    let texts = state.access_meta.policies_of(user_id).await?;
    IdentityPolicies::parse(&texts).map_err(|why| S3Error::internal(anyhow::anyhow!(why)))
}

impl Caller {
    pub async fn load(state: &AppState, params: &SigV4Params) -> Result<Self, S3Error> {
        let user = state
            .user_meta
            .get_user(&params.access_key)
            .await?
            .ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::AccessDenied,
                    "Invalid Access Key",
                    StatusCode::FORBIDDEN,
                )
            })?;
        let known_users = if user.user_id == "admin" {
            let users = state.user_meta.list_users().await?;
            Some(users.into_iter().map(|u| u.user_id).collect())
        } else {
            None
        };
        Ok(Self {
            policies: policies_of(state, &user.user_id).await?,
            user_id: user.user_id,
            known_users,
        })
    }

    /// What the policies of the caller say about an action.
    fn ask(&self, action: &str, resource: &str) -> Result<PolicyResult, S3Error> {
        let request = crate::auth::context::RequestContext::current()?;
        let result = self
            .policies
            .evaluate(&self.user_id, action, resource, &request);
        Ok(result)
    }

    /// For what everybody may do, unless a policy of theirs says no.
    pub fn check_not_denied(&self, action: &str, resource: &str) -> Result<(), S3Error> {
        if self.ask(action, resource)? != PolicyResult::Deny {
            return Ok(());
        }
        Err(S3Error::new(
            S3ErrorCode::AccessDenied,
            "Access denied by a policy of this user",
            StatusCode::FORBIDDEN,
        ))
    }

    /// Whether the caller is the owner, given the owner on record. Buckets
    /// without one, or whose owner was deleted, fall to the administrators:
    /// nobody else could ever clean them up.
    pub fn owns(&self, owner: Option<&str>) -> bool {
        match (owner, &self.known_users) {
            (Some(owner), _) if owner == self.user_id => true,
            (Some(owner), Some(known)) => !known.contains(owner),
            (None, known) => known.is_some(),
            (Some(_), None) => false,
        }
    }
}

/// The action that reads or changes a setting of a bucket. S3 has no separate
/// action for removing most of them.
fn settings_action(method: &str, setting: &str) -> String {
    let name = match setting {
        "policy" => "BucketPolicy",
        "tagging" => "BucketTagging",
        "acl" => "BucketAcl",
        "cors" => "BucketCORS",
        "website" => "BucketWebsite",
        "logging" => "BucketLogging",
        "notification" => "BucketNotification",
        "requestPayment" => "BucketRequestPayment",
        "versioning" => "BucketVersioning",
        "ownershipControls" => "BucketOwnershipControls",
        "publicAccessBlock" => "BucketPublicAccessBlock",
        "object-lock" => "BucketObjectLockConfiguration",
        "lifecycle" => "LifecycleConfiguration",
        "replication" => "ReplicationConfiguration",
        "accelerate" => "AccelerateConfiguration",
        "encryption" => "EncryptionConfiguration",
        "intelligent-tiering" => "IntelligentTieringConfiguration",
        "inventory" => "InventoryConfiguration",
        "metrics" => "MetricsConfiguration",
        _ => "Unknown",
    };
    let verb = match method {
        "GET" | "HEAD" => "Get",
        "DELETE" if matches!(setting, "policy" | "website") => "Delete",
        _ => "Put",
    };
    format!("s3:{verb}{name}")
}

/// All actions a policy of a user is asked about.
fn checked_actions() -> Vec<String> {
    const OTHERS: &[&str] = &[
        "s3:ListAllMyBuckets",
        "s3:CreateBucket",
        "s3:DeleteBucket",
        "s3:ListBucket",
        "s3:GetBucketLocation",
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
    ];
    const SETTINGS: &[&str] = &[
        "policy",
        "tagging",
        "acl",
        "cors",
        "website",
        "logging",
        "notification",
        "requestPayment",
        "versioning",
        "ownershipControls",
        "publicAccessBlock",
        "object-lock",
        "lifecycle",
        "replication",
        "accelerate",
        "encryption",
        "intelligent-tiering",
        "inventory",
        "metrics",
    ];
    let settings = SETTINGS.iter().flat_map(|setting| {
        ["GET", "PUT", "DELETE"].map(|method| settings_action(method, setting))
    });
    let others = OTHERS.iter().map(|action| action.to_string());
    others.chain(settings).collect()
}

/// Whether somebody may access a setting, given what the policy says about it.
fn may_access_settings(setting: &str, policy: PolicyResult, is_owner: bool) -> bool {
    use crate::auth::policy::PolicyResult::*;
    // As in S3, the owner can always get at the policy itself. A mistake in it
    // would otherwise lock everybody out for good.
    if is_owner && setting == "policy" {
        return true;
    }
    match policy {
        Deny => false,
        Allow => true,
        Default => is_owner,
    }
}

/// Checks access to a setting of a bucket, such as its CORS rules or the
/// policy. Unlike objects, these are for the owner alone unless the policy
/// expressly allows somebody else.
pub async fn validate_settings(
    state: &AppState,
    params: &SigV4Params,
    method: &str,
    bucket: &str,
    setting: &str,
) -> Result<(), S3Error> {
    let action = settings_action(method, setting);
    let access = check_access(state, params, bucket, None, &action).await?;
    let result = access.of_user.and(access.of_bucket);
    // The owner can undo a mistake in the bucket policy, but not get around
    // what an administrator denied to them.
    let denied = access.of_user == PolicyResult::Deny;
    if !denied && may_access_settings(setting, result, access.is_owner) {
        return Ok(());
    }
    Err(S3Error::new(
        S3ErrorCode::AccessDenied,
        "Access denied: only the owner may access the settings of this bucket, \
         or whoever its policy allows to",
        StatusCode::FORBIDDEN,
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_read_only_key_can_read_and_nothing_else() {
        let reads = |method: &str, names: &[&str]| {
            let query: Vec<_> = names
                .iter()
                .map(|n| (n.to_string(), String::new()))
                .collect();
            only_reads(method, &query)
        };
        assert!(reads("GET", &["acl"]) && reads("HEAD", &[]));
        assert!(reads(
            "POST",
            &["select", "select-type", "x-id", "X-Amz-Date"]
        ));
        for method in ["PUT", "DELETE", "PATCH", "get"] {
            assert!(!reads(method, &["select"]), "{method}");
        }
        assert!(!reads("POST", &[]));
        for other in ["delete", "uploads", "uploadId", "restore"] {
            assert!(!reads("POST", &["select", other]), "{other}");
        }
    }

    #[test]
    fn a_request_with_any_part_of_a_signature_is_not_anonymous() {
        let none = axum::http::HeaderMap::new();
        let query = |name: &str| vec![(name.to_string(), String::new())];
        assert!(is_anonymous(&[], &none));
        assert!(is_anonymous(&query("prefix"), &none));
        for name in [
            "X-Amz-Signature",
            "x-amz-credential",
            "AWSAccessKeyId",
            "Signature",
        ] {
            assert!(!is_anonymous(&query(name), &none), "{name}");
        }
        let mut headers = none;
        headers.insert("authorization", "".parse().unwrap());
        assert!(!is_anonymous(&[], &headers));
    }

    #[test]
    fn a_public_access_block_that_cannot_be_read_blocks() {
        let parse = |xml: Option<&str>| {
            let block = parse_public_access_block(xml);
            (block.block_policy, block.restrict_buckets)
        };
        assert_eq!(parse(None), (false, false));
        let xml = |a, b| {
            format!("<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><BlockPublicPolicy>{a}</BlockPublicPolicy><RestrictPublicBuckets>{b}</RestrictPublicBuckets></PublicAccessBlockConfiguration>")
        };
        assert_eq!(parse(Some(&xml("true", "false"))), (true, false));
        assert_eq!(parse(Some(&xml("false", "true"))), (false, true));
        assert_eq!(parse(Some(&xml("maybe", "false"))), (true, true));
    }

    #[test]
    fn a_bucket_belongs_to_its_user_and_orphans_to_the_administrators() {
        let caller = |id: &str, known: Option<&[&str]>| Caller {
            user_id: id.into(),
            known_users: known.map(|k| k.iter().map(|u| u.to_string()).collect()),
            policies: Default::default(),
        };
        let alice = caller("alice", None);
        assert!(alice.owns(Some("alice")));
        assert!(!alice.owns(Some("bob")) && !alice.owns(None));

        let admin = caller("admin", Some(&["admin", "alice"]));
        assert!(admin.owns(Some("admin")) && admin.owns(None));
        assert!(!admin.owns(Some("alice")));
        assert!(admin.owns(Some("deleted")));
    }

    #[test]
    fn a_body_must_be_the_one_that_was_signed() {
        use sha2::Digest;
        let hash = hex::encode(sha2::Sha256::digest(b"signed"));
        assert!(check_signed_body(&hash, b"signed").is_ok());
        let err = check_signed_body(&hash, b"replaced").unwrap_err();
        assert!(format!("{err:?}").contains("XAmzContentSHA256Mismatch"));
        assert!(check_signed_body("UNSIGNED-PAYLOAD", b"anything").is_ok());
    }

    #[test]
    fn settings_belong_to_the_owner_unless_the_policy_says_otherwise() {
        use crate::auth::policy::PolicyResult::*;
        let owner = |setting, result| may_access_settings(setting, result, true);
        let other = |setting, result| may_access_settings(setting, result, false);
        assert!(owner("cors", Default) && owner("cors", Allow) && !owner("cors", Deny));
        assert!(!other("cors", Default) && other("cors", Allow) && !other("cors", Deny));
        // The owner cannot lock themselves out of the policy.
        assert!(owner("policy", Deny));
        assert!(!other("policy", Default) && !other("policy", Deny));
    }

    #[test]
    fn settings_have_the_action_names_of_s3() {
        assert_eq!(settings_action("GET", "cors"), "s3:GetBucketCORS");
        assert_eq!(settings_action("DELETE", "cors"), "s3:PutBucketCORS");
        assert_eq!(settings_action("DELETE", "policy"), "s3:DeleteBucketPolicy");
        assert_eq!(
            settings_action("PUT", "encryption"),
            "s3:PutEncryptionConfiguration"
        );
    }

    use super::*;

    fn query(q: &str) -> Vec<(String, String)> {
        q.split('&')
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn headers_that_matter_must_be_signed() {
        let check = |names: &[&'static str], signed: &[&str]| {
            let pairs: Vec<_> = names.iter().map(|n| (*n, "v")).collect();
            let signed: Vec<String> = signed.iter().map(|s| s.to_string()).collect();
            reject_unsigned_headers(&read_headers(&pairs), &signed).is_ok()
        };
        assert!(check(
            &["host", "range", "x-amz-date", "x-amz-acl"],
            &["host"]
        ));
        assert!(!check(&["x-amz-copy-source"], &["host"]));
        assert!(check(
            &["x-amz-copy-source"],
            &["host", "x-amz-copy-source"]
        ));
        assert!(!check(&["x-minio-force-delete"], &[]));
    }

    #[test]
    fn header_text_survives_outside_ascii() {
        let text = |bytes: &[u8]| header_text(&axum::http::HeaderValue::from_bytes(bytes).unwrap());
        assert_eq!(text(b"a   b"), "a   b");
        assert_eq!(text("商品".as_bytes()), "商品");
        // Latin-1, which is not valid UTF-8.
        assert_eq!(text(b"Ol\xe1"), "Olá");
    }

    #[test]
    fn user_metadata_is_returned_after_rfc_2047() {
        let value = |name, v| metadata_header_value(name, v).unwrap();
        assert_eq!(value("x-amz-meta-a", "a   b"), "a   b");
        assert_eq!(value("x-amz-meta-a", "商品"), "=?UTF-8?B?5ZWG5ZOB?=");
        let disposition = value("content-disposition", "filename=ü");
        assert_eq!(disposition.as_bytes(), "filename=ü".as_bytes());
        assert!(metadata_header_value("x-amz-meta-a", "a\nb").is_none());
    }

    fn read_headers(pairs: &[(&'static str, &str)]) -> axum::http::HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
            .collect()
    }

    fn object_with_etag_abc() -> crate::S3ObjectMetadata {
        crate::S3ObjectMetadata {
            bucket: "b".into(),
            key: "k".into(),
            size: 1,
            content_type: "text/plain".into(),
            checksum: "abc".into(),
            metadata: None,
            storage_class: None,
            // Half a second past what Last-Modified can express.
            created_at: "2026-12-27T10:00:00.5Z".parse().unwrap(),
        }
    }
    const BEFORE: &str = "Sun, 27 Dec 2026 09:59:59 GMT";
    const SAME: &str = "Sun, 27 Dec 2026 10:00:00 GMT";

    #[test]
    fn read_conditions_follow_rfc_9110() {
        let check = |pairs: &[(&'static str, &str)]| match check_read_conditions(
            &read_headers(pairs),
            &object_with_etag_abc(),
        ) {
            Ok(ReadCondition::Serve) => 200,
            Ok(ReadCondition::NotModified) => 304,
            Err(S3Error::S3(_, _, status)) => status.as_u16(),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(check(&[]), 200);
        assert_eq!(check(&[("if-match", "\"abc\"")]), 200);
        assert_eq!(check(&[("if-match", "\"abd\"")]), 412);
        assert_eq!(check(&[("if-match", "W/\"abc\"")]), 412);
        assert_eq!(check(&[("if-none-match", "\"abc\"")]), 304);
        assert_eq!(check(&[("if-none-match", "\"x\", W/\"abc\"")]), 304);
        assert_eq!(check(&[("if-none-match", "\"abd\"")]), 200);
        assert_eq!(check(&[("if-modified-since", SAME)]), 304);
        assert_eq!(check(&[("if-modified-since", BEFORE)]), 200);
        assert_eq!(check(&[("if-modified-since", "nonsense")]), 200);
        assert_eq!(check(&[("if-unmodified-since", SAME)]), 200);
        assert_eq!(check(&[("if-unmodified-since", BEFORE)]), 412);

        // The ETag decides, whatever the date next to it says.
        let both = [("if-match", "\"abc\""), ("if-unmodified-since", BEFORE)];
        assert_eq!(check(&both), 200);
        let both = [("if-none-match", "\"abd\""), ("if-modified-since", SAME)];
        assert_eq!(check(&both), 200);
    }

    #[test]
    fn a_range_is_only_served_from_the_version_the_client_has() {
        let holds = |v| if_range_holds(&read_headers(&[("if-range", v)]), &object_with_etag_abc());
        assert!(if_range_holds(&read_headers(&[]), &object_with_etag_abc()));
        assert!(holds("\"abc\""));
        assert!(!holds("\"abd\""));
        assert!(!holds("W/\"abc\""));
        assert!(holds(SAME));
        assert!(!holds(BEFORE));
    }

    #[test]
    fn write_conditions_follow_s3() {
        let check = |name: &'static str, value: &str, current| {
            let headers = axum::http::HeaderMap::from_iter([(
                axum::http::HeaderName::from_static(name),
                value.parse().unwrap(),
            )]);
            match check_write_conditions(&headers, current) {
                Ok(()) => "ok".to_string(),
                Err(S3Error::S3(code, _, _)) => format!("{code:?}"),
                Err(other) => panic!("{other:?}"),
            }
        };
        assert_eq!(check("if-match", "\"abc\"", Some("abc")), "ok");
        assert_eq!(check("if-match", "abc", Some("abc")), "ok");
        assert_eq!(check("if-match", "*", Some("abc")), "ok");
        let failed = "PreconditionFailed";
        assert_eq!(check("if-match", "\"abd\"", Some("abc")), failed);
        assert_eq!(check("if-match", "\"abc\"", None), "NoSuchKey");
        assert_eq!(check("if-match", "*", None), "NoSuchKey");

        assert_eq!(check("if-none-match", "*", None), "ok");
        assert_eq!(check("if-none-match", "*", Some("abc")), failed);
        assert_eq!(
            check("if-none-match", "\"x\", \"abc\"", Some("abc")),
            failed
        );
        assert_eq!(check("if-none-match", "\"abd\"", Some("abc")), "ok");
    }

    #[test]
    fn unhandled_sub_resources_are_refused() {
        for q in ["acl", "acl=1", "retention&versionId=x", "tagging="] {
            assert!(reject_sub_resource(&query(q)).is_err(), "{q}");
            assert!(reject_sub_resource_strictly(&query(q)).is_err(), "{q}");
        }
        // Not known to the server, but plainly not a request for the object.
        assert!(reject_sub_resource_strictly(&query("metadataTable")).is_err());
    }

    #[test]
    fn ordinary_parameters_are_let_through() {
        for q in [
            "",
            "x-id=PutObject",
            "uploadId=u&partNumber=1",
            "versionId=",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Security-Token=&X-Amz-Expires=60",
            "AWSAccessKeyId=a&Signature=b&Expires=1",
        ] {
            assert!(reject_sub_resource_strictly(&query(q)).is_ok(), "{q}");
        }
    }

    // ── xml_escape ────────────────────────────────────────────────────────────

    #[test]
    fn test_xml_escape_handles_each_metacharacter() {
        assert_eq!(xml_escape("<"), "&lt;");
        assert_eq!(xml_escape(">"), "&gt;");
        assert_eq!(xml_escape("&"), "&amp;");
        assert_eq!(xml_escape("\""), "&quot;");
        assert_eq!(xml_escape("'"), "&apos;");
    }

    #[test]
    fn test_xml_escape_does_not_double_escape_its_own_output() {
        // `&` must be replaced first. Were it replaced last, the ampersands
        // introduced by the earlier replacements would be escaped again and
        // "<" would come out as "&amp;lt;".
        assert_eq!(xml_escape("<a>"), "&lt;a&gt;");
        assert_eq!(xml_escape("&amp;"), "&amp;amp;");
    }

    #[test]
    fn test_xml_escape_leaves_ordinary_text_alone() {
        assert_eq!(xml_escape("plain value"), "plain value");
        assert_eq!(xml_escape("STANDARD"), "STANDARD");
        assert_eq!(xml_escape("ümlaut"), "ümlaut");
        assert_eq!(xml_escape(""), "");
    }

    #[test]
    fn test_xml_escape_neutralises_a_forged_element() {
        // The case that matters: a tag value that tries to close its element
        // and open others must not survive as markup.
        let hostile = "x</Value></Tag><Tag><Key>injected</Key><Value>y";
        let escaped = xml_escape(hostile);
        assert!(!escaped.contains('<'), "escaped output still contains '<'");
        assert!(!escaped.contains('>'), "escaped output still contains '>'");
        assert!(escaped.contains("&lt;/Value&gt;"));
    }
}
