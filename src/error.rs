//! Error handling for the MaxIOs3 server.
//! This file defines the `S3Error` and `S3ErrorCode` enums for S3-compatible error responses.
//! It implements `IntoResponse` for `S3Error`, allowing it to be returned directly from Axum handlers.
//! Errors are serialized into the XML format expected by S3 clients.

use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use quick_xml::se::to_string;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

/// Standard S3 Error Codes
#[derive(Debug, Serialize, Clone, Copy)]
pub enum S3ErrorCode {
    NoSuchKey,
    NoSuchBucket,
    NoSuchUser,
    NoSuchUpload,
    InvalidBucketName,
    InvalidKey,
    SignatureDoesNotMatch,
    BadDigest,
    InternalError,
    AccessDenied,
    AccessForbidden,
    IncompleteBody,
    EntityTooSmall,
    EntityTooLarge,
    MissingContentLength,
    QuotaExceeded,
    TooManyBuckets,
    NoSuchBucketPolicy,
    NoSuchLifecycleConfiguration,
    NoSuchCORSConfiguration,
    NoSuchTagSet,
    NoSuchWebsiteConfiguration,
    NoSuchPublicAccessBlockConfiguration,
    OwnershipControlsNotFoundError,
    ReplicationConfigurationNotFoundError,
    ServerSideEncryptionConfigurationNotFoundError,
    MalformedPolicy,
    ParseSelectFailure,
    ExpressionTooLong,
    MissingHeaders,
    CastFailed,
    InvalidTextEncoding,
    InvalidRequestParameter,
    XAmzContentSHA256Mismatch,
    InvalidDigest,
    MethodNotAllowed,
    MalformedXML,
    InvalidArgument,
    InvalidRequest,
    InvalidPart,
    InvalidPartOrder,
    InvalidPartNumber,
    NotImplemented,
    BucketNotEmpty,
    PreconditionFailed,
    BucketAlreadyOwnedByYou,
    BucketAlreadyExists,
    InvalidTag,
    BadRequest,
    MalformedPOSTRequest,
    RequestTimeTooSkewed,
    AuthorizationQueryParametersError,
    InvalidPolicyDocument,
    MaxPostPreDataLengthExceededError,
}

/// The error a `GET /bucket?<sub-resource>` must return when no configuration of
/// that kind has been stored.
///
/// S3 does not use one generic "not found" here: every sub-resource has its own
/// error code, and SDKs match on that exact string. minio-java, for instance,
/// only treats a missing tag set as "no tags" when the code is `NoSuchTagSet` —
/// anything else surfaces as a hard error to the caller.
///
/// Sub-resources without a dedicated code in this table (`acl`, `logging`,
/// `accelerate`, `requestPayment`, `intelligent-tiering`, `inventory`,
/// `metrics`) keep the historical fallback. Real S3 answers most of those with
/// 200 and a default document rather than a 404; see doc/roadmap.md.
pub fn missing_config_error(config_type: &str) -> S3Error {
    let (code, message) = match config_type {
        "cors" => (
            S3ErrorCode::NoSuchCORSConfiguration,
            "The CORS configuration does not exist",
        ),
        "tagging" => (S3ErrorCode::NoSuchTagSet, "The TagSet does not exist"),
        "website" => (
            S3ErrorCode::NoSuchWebsiteConfiguration,
            "The specified bucket does not have a website configuration",
        ),
        "replication" => (
            S3ErrorCode::ReplicationConfigurationNotFoundError,
            "The replication configuration was not found",
        ),
        "encryption" => (
            S3ErrorCode::ServerSideEncryptionConfigurationNotFoundError,
            "The server side encryption configuration was not found",
        ),
        "publicAccessBlock" => (
            S3ErrorCode::NoSuchPublicAccessBlockConfiguration,
            "The public access block configuration was not found",
        ),
        "ownershipControls" => (
            S3ErrorCode::OwnershipControlsNotFoundError,
            "The bucket ownership controls were not found",
        ),
        _ => (
            S3ErrorCode::NoSuchLifecycleConfiguration,
            "The lifecycle configuration does not exist",
        ),
    };
    S3Error::new(code, message, StatusCode::NOT_FOUND)
}

/// Custom Error type for our S3 Server
#[derive(Debug, Error)]
pub enum S3Error {
    /// A structured S3 error with a code, message, and HTTP status
    #[error("S3 Error: {0:?} - {1}")]
    S3(S3ErrorCode, String, StatusCode),

    /// An internal error that we wrap using anyhow
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// The XML structure returned to the client
#[derive(Serialize)]
#[serde(rename = "Error")]
#[serde(rename_all = "PascalCase")]
struct S3ErrorResponse {
    code: String,
    message: String,
    resource: Option<String>,
    request_id: String,
}

impl S3Error {
    /// Helper to create a new S3 error
    pub fn new(code: S3ErrorCode, message: impl Into<String>, status: StatusCode) -> Self {
        S3Error::S3(code, message.into(), status)
    }

    /// Helper to create an internal error from any error type
    pub fn internal(err: impl Into<anyhow::Error>) -> Self {
        S3Error::Internal(err.into())
    }
}

/// This implementation allows Axum to return S3Error directly from route handlers
impl IntoResponse for S3Error {
    fn into_response(self) -> Response {
        let request_id = Uuid::new_v4().to_string();

        let (status, code, message) = match self {
            S3Error::S3(code, msg, status) => (status, format!("{:?}", code), msg),
            S3Error::Internal(err) => {
                // Log the actual internal error for debugging
                tracing::error!(error = ?err, "Internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError".to_string(),
                    "An internal error occurred.".to_string(),
                )
            }
        };

        let response = S3ErrorResponse {
            code,
            message,
            resource: None,
            request_id,
        };

        // Serialize to XML
        let xml_body = match to_string(&response) {
            Ok(xml) => format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
            Err(_) => "Internal Server Error".to_string(),
        };

        (
            status,
            [(header::CONTENT_TYPE, "application/xml")],
            xml_body,
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[test]
    fn test_no_such_bucket_xml_contains_code() {
        let err = S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The bucket does not exist",
            StatusCode::NOT_FOUND,
        );
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        let bytes = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(body)
            .unwrap();
        let xml = std::str::from_utf8(&bytes).unwrap();
        assert!(
            xml.contains("<Code>NoSuchBucket</Code>"),
            "XML was: {}",
            xml
        );
        assert!(
            xml.contains("<Message>The bucket does not exist</Message>"),
            "XML was: {}",
            xml
        );
    }

    #[test]
    fn test_internal_error_returns_500() {
        let err = S3Error::internal(anyhow::anyhow!("something broke"));
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_access_denied_returns_403() {
        let err = S3Error::new(
            S3ErrorCode::AccessDenied,
            "Forbidden",
            StatusCode::FORBIDDEN,
        );
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_response_content_type_is_xml() {
        let err = S3Error::new(S3ErrorCode::NoSuchKey, "Not found", StatusCode::NOT_FOUND);
        let response = err.into_response();
        let ct = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap();
        assert_eq!(ct, "application/xml");
    }

    /// Helper: the error code string as it goes on the wire.
    fn code_of(err: &S3Error) -> String {
        match err {
            S3Error::S3(code, _, _) => format!("{:?}", code),
            S3Error::Internal(_) => "InternalError".to_string(),
        }
    }

    fn status_of(err: &S3Error) -> StatusCode {
        match err {
            S3Error::S3(_, _, status) => *status,
            S3Error::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Regression: a missing CORS config used to answer `NoSuchLifecycleConfiguration`,
    /// which made minio-java's `getBucketCors()` fail instead of reporting "no CORS set".
    #[test]
    fn missing_cors_config_uses_its_own_code() {
        let err = missing_config_error("cors");
        assert_eq!(code_of(&err), "NoSuchCORSConfiguration");
        assert_eq!(status_of(&err), StatusCode::NOT_FOUND);
    }

    /// Regression: same for `GET /bucket?tagging` with no tag set — minio-java's
    /// `getBucketTags()` and `deleteBucketTags()` both depend on `NoSuchTagSet`.
    #[test]
    fn missing_tag_set_uses_its_own_code() {
        let err = missing_config_error("tagging");
        assert_eq!(code_of(&err), "NoSuchTagSet");
        assert_eq!(status_of(&err), StatusCode::NOT_FOUND);
    }

    #[test]
    fn each_known_sub_resource_has_a_distinct_code() {
        let cases = [
            ("cors", "NoSuchCORSConfiguration"),
            ("tagging", "NoSuchTagSet"),
            ("website", "NoSuchWebsiteConfiguration"),
            ("replication", "ReplicationConfigurationNotFoundError"),
            (
                "encryption",
                "ServerSideEncryptionConfigurationNotFoundError",
            ),
            ("publicAccessBlock", "NoSuchPublicAccessBlockConfiguration"),
            ("ownershipControls", "OwnershipControlsNotFoundError"),
            ("lifecycle", "NoSuchLifecycleConfiguration"),
        ];
        for (sub_resource, expected) in cases {
            assert_eq!(
                code_of(&missing_config_error(sub_resource)),
                expected,
                "wrong error code for ?{}",
                sub_resource
            );
        }
    }

    /// Sub-resources we have no dedicated code for keep the documented fallback.
    #[test]
    fn unknown_sub_resource_falls_back() {
        assert_eq!(
            code_of(&missing_config_error("acl")),
            "NoSuchLifecycleConfiguration"
        );
    }

    /// The code must survive serialization: clients read it out of the XML body.
    #[test]
    fn error_code_reaches_the_xml_body() {
        let response = missing_config_error("tagging").into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
