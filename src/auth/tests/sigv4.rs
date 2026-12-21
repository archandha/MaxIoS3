// Tests for SigV4 authorization header and pre-signed URL query-string parsing.

use crate::auth::SigV4Params;
use std::collections::HashMap;

// ── Header parsing ────────────────────────────────────────────────────────────

#[test]
fn test_parse_valid_header() {
    let header = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-date,Signature=abcd1234";
    let params = SigV4Params::parse(header).unwrap();
    assert_eq!(params.access_key, "AKIAIOSFODNN7");
    assert_eq!(
        params.credential_scope,
        "20130524/us-east-1/s3/aws4_request"
    );
    assert_eq!(params.signed_headers, vec!["host", "x-amz-date"]);
    assert_eq!(params.signature, "abcd1234");
    assert!(!params.is_presigned);
}

#[test]
fn test_parse_header_wrong_algorithm() {
    let header = "AWS AKIAIOSFODNN7:signature";
    assert!(SigV4Params::parse(header).is_err());
}

#[test]
fn test_parse_header_missing_credential() {
    let header = "AWS4-HMAC-SHA256 SignedHeaders=host,Signature=abcd";
    assert!(SigV4Params::parse(header).is_err());
}

#[test]
fn test_parse_header_missing_signature() {
    let header = "AWS4-HMAC-SHA256 Credential=KEY/scope,SignedHeaders=host";
    assert!(SigV4Params::parse(header).is_err());
}

#[test]
fn test_parse_header_missing_signed_headers() {
    let header = "AWS4-HMAC-SHA256 Credential=KEY/scope,Signature=abcd";
    assert!(SigV4Params::parse(header).is_err());
}

// ── Query-string (pre-signed URL) parsing ────────────────────────────────────

fn base_presign_query() -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into());
    m.insert(
        "X-Amz-Credential".into(),
        "AKIAIOSFODNN7/20130524/us-east-1/s3/aws4_request".into(),
    );
    m.insert("X-Amz-Date".into(), "20130524T000000Z".into());
    m.insert("X-Amz-Expires".into(), "3600".into());
    m.insert("X-Amz-SignedHeaders".into(), "host".into());
    m.insert("X-Amz-Signature".into(), "deadbeef".into());
    m
}

#[test]
fn test_parse_query_valid() {
    let query = base_presign_query();
    let params = SigV4Params::parse_query(&query).unwrap();
    assert_eq!(params.access_key, "AKIAIOSFODNN7");
    assert_eq!(params.expires, Some(3600));
    assert_eq!(params.amz_date.as_deref(), Some("20130524T000000Z"));
    assert!(params.is_presigned);
}

#[test]
fn test_parse_query_missing_expires() {
    let mut query = base_presign_query();
    query.remove("X-Amz-Expires");
    assert!(SigV4Params::parse_query(&query).is_err());
}

#[test]
fn test_parse_query_invalid_expires() {
    let mut query = base_presign_query();
    query.insert("X-Amz-Expires".into(), "not-a-number".into());
    assert!(SigV4Params::parse_query(&query).is_err());
}

#[test]
fn test_parse_query_wrong_algorithm() {
    let mut query = base_presign_query();
    query.insert("X-Amz-Algorithm".into(), "AWS-HMAC-MD5".into());
    assert!(SigV4Params::parse_query(&query).is_err());
}

#[test]
fn test_parse_query_missing_date() {
    let mut query = base_presign_query();
    query.remove("X-Amz-Date");
    assert!(SigV4Params::parse_query(&query).is_err());
}

// ── Malformed Credential must not panic ───────────────────────────────────────
//
// These inputs reached `cred_parts[1]` on a one-element vector and panicked the
// worker task, so the client saw a dropped connection instead of a 403. They are
// reachable without any credentials at all.

#[test]
fn test_parse_credential_without_slash_is_error_not_panic() {
    let header = "AWS4-HMAC-SHA256 Credential=NOSLASH,SignedHeaders=host,Signature=deadbeef";
    assert!(SigV4Params::parse(header).is_err());
}

#[test]
fn test_parse_credential_empty_is_error_not_panic() {
    let header = "AWS4-HMAC-SHA256 Credential=,SignedHeaders=host,Signature=deadbeef";
    assert!(SigV4Params::parse(header).is_err());
}

#[test]
fn test_parse_query_credential_without_slash_is_error_not_panic() {
    let mut query = base_presign_query();
    query.insert("X-Amz-Credential".into(), "NOSLASH".into());
    assert!(SigV4Params::parse_query(&query).is_err());
}

#[test]
fn test_parse_query_credential_empty_is_error_not_panic() {
    let mut query = base_presign_query();
    query
        .insert("X-Amz-Credential".into(), String::new())
        .unwrap();
    assert!(SigV4Params::parse_query(&query).is_err());
}

#[test]
fn test_parse_credential_with_slash_still_splits_correctly() {
    let header = "AWS4-HMAC-SHA256 Credential=AKIA123/20260101/us-east-1/s3/aws4_request,\
                  SignedHeaders=host,Signature=deadbeef";
    let params = SigV4Params::parse(header).expect("well-formed header must parse");
    assert_eq!(params.access_key, "AKIA123");
    assert_eq!(
        params.credential_scope,
        "20260101/us-east-1/s3/aws4_request"
    );
}

#[test]
fn test_parse_rejects_non_sigv4_algorithm_without_slicing() {
    // Shorter than the "AWS4-HMAC-SHA256 " prefix: a byte-index slice would
    // have been out of range here.
    assert!(SigV4Params::parse("AWS4").is_err());
    assert!(SigV4Params::parse("").is_err());
}

// ── Constant-time signature comparison ───────────────────────────────────────

#[test]
fn test_signatures_match_accepts_identical() {
    assert!(super::signatures_match(b"abc123", b"abc123"));
    assert!(super::signatures_match(b"", b""));
}

#[test]
fn test_signatures_match_rejects_different_content() {
    assert!(!super::signatures_match(b"abc123", b"abc124"));
    // Differing in the very first byte must be rejected just as surely as
    // differing in the last; the point of the helper is that it costs the same.
    assert!(!super::signatures_match(b"Xbc123", b"abc123"));
}

#[test]
fn test_signatures_match_rejects_different_lengths() {
    assert!(!super::signatures_match(b"abc", b"abc123"));
    assert!(!super::signatures_match(b"abc123", b"abc"));
    assert!(!super::signatures_match(b"", b"a"));
}

#[test]
fn test_signatures_match_rejects_prefix() {
    // A correct prefix must not be accepted: this is exactly the case a
    // timing attack walks towards.
    assert!(!super::signatures_match(b"abc123def", b"abc123"));
}
