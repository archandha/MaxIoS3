// Tests for SigV4 authorization header and pre-signed URL query-string parsing.

use crate::auth::{check_age, AgeError, SigV4Params};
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

// ── Canonical query string ────────────────────────────────────────────────────

/// Build a canonical request and return only its query-string line (line 3).
fn canonical_query_line(query: &[(&str, &str)]) -> String {
    use crate::auth::{SigV4Params, SignatureValidator};
    let validator = SignatureValidator::new();
    let owned: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let params = SigV4Params {
        access_key: "AKIAIOSFODNN7EXAMPLE".to_string(),
        credential_scope: "20260101/us-east-1/s3/aws4_request".to_string(),
        signed_headers: vec!["host".to_string()],
        signature: String::new(),
        is_presigned: false,
        amz_date: None,
        expires: None,
    };
    let mut headers = HashMap::new();
    headers.insert("host".to_string(), "127.0.0.1:3000".to_string());
    let canonical = validator.create_canonical_request(
        "GET",
        "/bucket",
        &owned,
        &headers,
        &params,
        "UNSIGNED-PAYLOAD",
    );
    canonical.lines().nth(2).unwrap_or("").to_string()
}

#[test]
fn canonical_query_sorts_by_key() {
    assert_eq!(
        canonical_query_line(&[("marker", "m"), ("delimiter", "/"), ("prefix", "p")]),
        "delimiter=%2F&marker=m&prefix=p"
    );
}

/// AWS SigV4 requires repeated parameters to be sorted by name and then by
/// value. minio-java deliberately does not sort the values -- its source says
/// "ordering values is not performed until MinIO server supports it" -- which
/// is why Mint's `listenBucketNotification()` test fails against this server
/// with SignatureDoesNotMatch. Real AWS S3 rejects that signature too.
///
/// This test exists to stop anyone "fixing" that failure by dropping the sort:
/// doing so would break every spec-compliant client.
#[test]
fn canonical_query_sorts_repeated_values_per_spec() {
    // Given in the order minio-java sends them: Created before Accessed.
    let line = canonical_query_line(&[
        ("prefix", "prefix"),
        ("suffix", "suffix"),
        ("events", "s3:ObjectCreated:*"),
        ("events", "s3:ObjectAccessed:*"),
    ]);
    assert_eq!(
        line,
        "events=s3%3AObjectAccessed%3A%2A&events=s3%3AObjectCreated%3A%2A\
         &prefix=prefix&suffix=suffix",
        "repeated values must be sorted, not left in request order"
    );
}

#[test]
fn canonical_query_encodes_reserved_characters() {
    // '*' and ':' are not unreserved, so both must be percent-encoded.
    assert_eq!(canonical_query_line(&[("key", "a:b*c")]), "key=a%3Ab%2Ac");
    // A space becomes %20, never '+'.
    assert_eq!(canonical_query_line(&[("key", "a b")]), "key=a%20b");
}

#[test]
fn canonical_query_drops_the_signature_parameter() {
    // A pre-signed URL carries its own signature, which cannot be part of the
    // string it signs.
    assert_eq!(
        canonical_query_line(&[("X-Amz-Signature", "deadbeef"), ("acl", "")]),
        "acl="
    );
}

// ── Age of a request ─────────────────────────────────────────────────────────

/// Checks a request signed at 2026-12-27 12:00:00 the given seconds later.
fn age(expires: Option<u64>, seconds_later: i64) -> Result<(), AgeError> {
    let params = SigV4Params {
        access_key: "a".into(),
        credential_scope: "20261227/us-east-1/s3/aws4_request".into(),
        signed_headers: vec!["host".into()],
        signature: String::new(),
        is_presigned: expires.is_some(),
        expires,
        amz_date: None,
    };
    let signed: chrono::DateTime<chrono::Utc> = "2026-12-27T12:00:00Z".parse().unwrap();
    let now = signed + chrono::TimeDelta::seconds(seconds_later);
    check_age(&params, Some("20261227T120000Z"), now)
}

#[test]
fn a_signed_request_is_good_for_fifteen_minutes() {
    assert_eq!(age(None, 0), Ok(()));
    assert_eq!(age(None, 900), Ok(()));
    assert_eq!(age(None, -900), Ok(()));
    assert_eq!(age(None, 901), Err(AgeError::Skewed));
    assert_eq!(age(None, -901), Err(AgeError::Skewed));
}

#[test]
fn a_presigned_url_is_good_until_it_expires() {
    assert_eq!(age(Some(60), 60), Ok(()));
    assert_eq!(age(Some(60), 61), Err(AgeError::Expired));
    // The clock of whoever made the URL is a little ahead.
    assert_eq!(age(Some(60), -30), Ok(()));
    assert_eq!(age(Some(60), -901), Err(AgeError::Skewed));
    assert_eq!(age(Some(604_800), 604_800), Ok(()));
    assert_eq!(age(Some(604_801), 0), Err(AgeError::ExpiresTooLong));
    assert_eq!(age(Some(u64::MAX), 0), Err(AgeError::ExpiresTooLong));
}

#[test]
fn the_date_must_be_readable_and_match_the_credential() {
    let mut params = SigV4Params::parse(
        "AWS4-HMAC-SHA256 Credential=a/20261227/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=s",
    )
    .unwrap();
    let now = "2026-12-27T12:00:00Z".parse().unwrap();
    assert_eq!(check_age(&params, None, now), Err(AgeError::NoDate));
    assert_eq!(
        check_age(&params, Some("today"), now),
        Err(AgeError::NoDate)
    );
    params.credential_scope = "20261226/us-east-1/s3/aws4_request".into();
    assert_eq!(
        check_age(&params, Some("20261227T120000Z"), now),
        Err(AgeError::OtherDay)
    );
}
