//! Request handlers for S3 multipart upload operations.
//! This file contains Axum handlers for initiating, uploading parts, and completing multipart uploads.
//! It also handles single-part PUT object requests by delegating to the appropriate storage logic.
//! All operations are protected by SigV4 authentication and bucket policy checks.

use super::validate_auth;
use crate::{AppState, MultipartPart, MultipartUpload, S3Error, S3ErrorCode, S3ObjectMetadata};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::sync::Arc;

/// Every checksum algorithm this server understands, as (header, algorithm
/// name, the element name used in GetObjectAttributes XML).
///
/// One table rather than a list per call site: the header has to be validated
/// on the way in, stored, echoed on the PUT response, returned on GET and
/// HEAD, and rendered into XML. Those lists drifted apart before -- crc32,
/// crc32c, sha1 and sha256 were handled while md5, sha512 and crc64nvme were
/// silently dropped, so a client that sent one got an empty value back.
///
/// CRC32, CRC32C, SHA1, SHA256 and CRC64NVME are S3's own set. MD5 and SHA512
/// are not, but minio-go sends them and round-tripping what a client gave us
/// costs nothing.
pub(crate) const CHECKSUM_ALGORITHMS: &[(&str, &str, &str)] = &[
    ("x-amz-checksum-crc32", "crc32", "ChecksumCRC32"),
    ("x-amz-checksum-crc32c", "crc32c", "ChecksumCRC32C"),
    ("x-amz-checksum-crc64nvme", "crc64nvme", "ChecksumCRC64NVME"),
    ("x-amz-checksum-sha1", "sha1", "ChecksumSHA1"),
    ("x-amz-checksum-sha256", "sha256", "ChecksumSHA256"),
    ("x-amz-checksum-sha512", "sha512", "ChecksumSHA512"),
    ("x-amz-checksum-md5", "md5", "ChecksumMD5"),
];

/// Validate an x-amz-checksum-* value against the provided data.
/// Returns BadDigest if the checksum doesn't match.
fn validate_amz_checksum(algo: &str, data: &[u8], expected_b64: &str) -> Result<(), S3Error> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let computed_b64 = match algo {
        "crc32" => {
            let crc = crc32fast::hash(data);
            BASE64.encode(crc.to_be_bytes())
        }
        "crc32c" => {
            let crc = crc32c::crc32c(data);
            BASE64.encode(crc.to_be_bytes())
        }
        "crc64nvme" => {
            let mut digest = crc64fast_nvme::Digest::new();
            digest.write(data);
            BASE64.encode(digest.sum64().to_be_bytes())
        }
        "sha1" => {
            use sha1::{Digest, Sha1};
            BASE64.encode(Sha1::digest(data))
        }
        "sha256" => {
            use sha2::{Digest, Sha256};
            BASE64.encode(Sha256::digest(data))
        }
        "sha512" => {
            use sha2::{Digest, Sha512};
            BASE64.encode(Sha512::digest(data))
        }
        "md5" => {
            use md5::{Digest, Md5};
            BASE64.encode(Md5::digest(data))
        }
        _ => return Ok(()),
    };
    if computed_b64 != expected_b64 {
        return Err(S3Error::new(
            S3ErrorCode::BadDigest,
            format!(
                "The {} you specified did not match what we received.",
                algo.to_uppercase()
            ),
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(())
}

/// Resolves one `&...;` reference that quick-xml reports separately.
///
/// Since 0.43 quick-xml no longer folds entity references into the surrounding
/// text: `a&amp;b` arrives as Text("a"), GeneralRef("amp"), Text("b"). A reader
/// loop that handles only Text therefore drops the entity without a word, which
/// is how a tag value of `a&b <x>` came back as `abx`.
///
/// Handles the five predefined entities and numeric character references in
/// both decimal and hexadecimal form. An unknown entity yields None and is
/// skipped, which is what the previous behaviour did to every entity.
fn resolve_xml_ref(raw: &str) -> Option<String> {
    if let Some(number) = raw.strip_prefix('#') {
        let code_point = match number.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => number.parse::<u32>().ok()?,
        };
        return char::from_u32(code_point).map(|c| c.to_string());
    }
    quick_xml::escape::resolve_predefined_entity(raw).map(|s| s.to_string())
}

/// Appends a piece of character data to whichever SelectObjectContent field the
/// reader is currently inside.
///
/// Appending rather than assigning matters because quick-xml delivers text in
/// as many pieces as there are entity references inside it.
#[allow(clippy::too_many_arguments)] // one out-parameter per element of the request
fn append_select_field(
    current_tag: &str,
    in_input: bool,
    in_output: bool,
    text: &str,
    expression: &mut String,
    file_header_info: &mut String,
    in_field_delim: &mut String,
    in_record_delim: &mut String,
    out_field_delim: &mut String,
    out_record_delim: &mut String,
) {
    let target = match current_tag {
        "Expression" => expression,
        "FileHeaderInfo" if in_input => file_header_info,
        "FieldDelimiter" if in_input => in_field_delim,
        "RecordDelimiter" if in_input => in_record_delim,
        "FieldDelimiter" if in_output => out_field_delim,
        "RecordDelimiter" if in_output => out_record_delim,
        _ => return,
    };
    target.push_str(text);
}

/// True when the request body carries AWS chunked framing and has to be decoded
/// before it is stored.
///
/// `x-amz-content-sha256` names the framing. The original signed form is
/// STREAMING-AWS4-HMAC-SHA256-PAYLOAD, but it is no longer the only one: since
/// the AWS SDKs began computing a CRC32 by default they send
/// STREAMING-UNSIGNED-PAYLOAD-TRAILER, and there are signed-trailer and ECDSA
/// spellings besides. Every one of them starts with `STREAMING-`, so that is
/// what we match on rather than a list that the next SDK release invalidates.
///
/// `Content-Encoding: aws-chunked` is checked as well, because it is the header
/// that actually describes the body, and it may appear in a list such as
/// `aws-chunked, gzip`.
///
/// Getting this wrong is silent: an undetected chunked body is written to disk
/// with its chunk headers and trailer intact, so the object is corrupt but
/// every status code says success.
fn is_aws_chunked(payload_hash: &str, headers: &axum::http::HeaderMap) -> bool {
    if payload_hash.starts_with("STREAMING-") {
        return true;
    }
    headers
        .get(axum::http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("aws-chunked"))
        })
}

/// Decode AWS SigV4 streaming chunked body format.
/// Each chunk: `{hex-size};chunk-signature={sig}\r\n{data}\r\n`
/// Final chunk: `0;chunk-signature={sig}\r\n\r\n`
fn decode_aws_chunked(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(decode_aws_chunked_with_trailers(data)?.0)
}

/// An aws-chunked body: the payload, and the trailing headers after it.
type ChunkedBody = (Vec<u8>, Vec<(String, String)>);

/// The same, but also returning the trailing headers that follow the final
/// zero-length chunk.
///
/// A client asking for a trailing checksum announces it with `x-amz-trailer`
/// and sends the value only at the end, after the body -- that is the whole
/// point of a trailer, since the checksum is not known until the data has been
/// read. Stopping at the zero chunk threw it away, so every trailing checksum
/// arrived as nothing and was stored as nothing.
fn decode_aws_chunked_with_trailers(data: &[u8]) -> anyhow::Result<ChunkedBody> {
    let mut result = Vec::new();
    let mut trailers: Vec<(String, String)> = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let header_end = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("Invalid AWS chunked header"))?;
        let header_bytes = &data[pos..pos + header_end];
        let header_str = std::str::from_utf8(header_bytes)?;
        let size_str = header_str.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_str, 16)?;
        pos += header_end + 2;
        if chunk_size == 0 {
            // What follows the final chunk are the trailing headers, one
            // `name: value` per line, ending at a blank line or the body's end.
            while pos < data.len() {
                let line_end = match data[pos..].windows(2).position(|w| w == b"\r\n") {
                    Some(end) => end,
                    None => data.len() - pos,
                };
                let line = std::str::from_utf8(&data[pos..pos + line_end])?.trim();
                pos += line_end + 2;
                if line.is_empty() {
                    continue;
                }
                if let Some((name, value)) = line.split_once(':') {
                    trailers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
                }
            }
            break;
        }

        // The size came out of a client-supplied header, so it may be larger
        // than what follows, or large enough to overflow the addition. Either
        // way the slice below would panic, so both are errors here. checked_add
        // guards the overflow; the bound check guards the truncation.
        let chunk_end = pos
            .checked_add(chunk_size)
            .filter(|end| *end <= data.len())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Truncated AWS chunked body: chunk header at offset {} declares {} bytes, \
                     but only {} bytes remain",
                    pos,
                    chunk_size,
                    data.len().saturating_sub(pos)
                )
            })?;

        result.extend_from_slice(&data[pos..chunk_end]);
        pos = chunk_end + 2; // skip data + trailing \r\n
    }
    Ok((result, trailers))
}

#[derive(serde::Serialize)]
#[serde(rename = "CopyObjectResult")]
#[serde(rename_all = "PascalCase")]
struct CopyObjectResponse {
    last_modified: String,
    #[serde(rename = "ETag")]
    etag: String,
}

#[derive(serde::Serialize)]
#[serde(rename = "CopyPartResult")]
#[serde(rename_all = "PascalCase")]
struct CopyPartResponse {
    last_modified: String,
    #[serde(rename = "ETag")]
    etag: String,
}

/// Handler for PUT /bucket/key?tagging — set object tags
#[allow(clippy::too_many_arguments)] // Axum extractors
async fn put_object_tagging(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    key: String,
    all_query: Vec<(String, String)>,
    state: std::sync::Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;
    super::validate_policy(&state, &params, method.as_str(), &bucket, Some(&key)).await?;

    let body_bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(S3Error::internal)?;
    let body_str = std::str::from_utf8(&body_bytes).map_err(S3Error::internal)?;

    // Parse <Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag>...</TagSet></Tagging>
    let mut tag_pairs: Vec<(String, String)> = Vec::new();
    let mut key_buf = String::new();
    let mut val_buf = String::new();
    let mut in_key = false;
    let mut in_val = false;
    let mut reader = quick_xml::Reader::from_str(body_str);
    // Deliberately not trimming: a tag value may legitimately begin or end with
    // a space, and trimming each text run also ate the spaces on either side of
    // an entity. Text outside Key and Value is never accumulated anyway, so the
    // whitespace between elements needs no trimming to be ignored.
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => match e.name().as_ref() {
                "Key" => {
                    in_key = true;
                    key_buf.clear();
                }
                "Value" => {
                    in_val = true;
                    val_buf.clear();
                }
                _ => {}
            },
            Ok(quick_xml::events::Event::GeneralRef(e)) => {
                if let Some(text) = resolve_xml_ref(&e) {
                    if in_key {
                        key_buf.push_str(&text);
                    }
                    if in_val {
                        val_buf.push_str(&text);
                    }
                }
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                let text = e.xml10_content().to_string();
                if in_key {
                    key_buf.push_str(&text);
                }
                if in_val {
                    val_buf.push_str(&text);
                }
            }
            Ok(quick_xml::events::Event::End(e)) => match e.name().as_ref() {
                "Key" => {
                    in_key = false;
                }
                "Value" => {
                    in_val = false;
                }
                "Tag" => {
                    tag_pairs.push((key_buf.clone(), val_buf.clone()));
                }
                _ => {}
            },
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    // Validate: max 10 tags
    if tag_pairs.len() > 10 {
        return Err(S3Error::new(
            S3ErrorCode::BadRequest,
            "Object tags cannot be greater than 10",
            StatusCode::BAD_REQUEST,
        ));
    }

    // Validate: no duplicate keys, key length <= 128, value length <= 256
    let mut seen_keys = std::collections::HashSet::new();
    for (k, v) in &tag_pairs {
        if k.len() > 128 {
            return Err(S3Error::new(
                S3ErrorCode::InvalidTag,
                "The TagKey you have provided is invalid",
                StatusCode::BAD_REQUEST,
            ));
        }
        if v.len() > 256 {
            return Err(S3Error::new(
                S3ErrorCode::InvalidTag,
                "The TagValue you have provided is invalid",
                StatusCode::BAD_REQUEST,
            ));
        }
        if !seen_keys.insert(k.as_str()) {
            return Err(S3Error::new(
                S3ErrorCode::InvalidTag,
                "Cannot provide multiple Tags with the same key",
                StatusCode::BAD_REQUEST,
            ));
        }
    }

    let tags: HashMap<String, String> = tag_pairs.into_iter().collect();

    // Get existing metadata and update _s3_tags
    let mut meta = state
        .bucket_meta
        .get_object(&bucket, &key)
        .await?
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::NoSuchKey,
                "Object not found",
                StatusCode::NOT_FOUND,
            )
        })?;

    let mut meta_map: HashMap<String, String> = meta
        .metadata
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let tags_json = serde_json::to_string(&tags).map_err(S3Error::internal)?;
    meta_map.insert("_s3_tags".to_string(), tags_json);
    meta.metadata = serde_json::to_string(&meta_map).ok();

    state.bucket_meta.save_object(meta).await?;
    Ok(StatusCode::OK)
}

/// Unified handler for PUT requests (Object and Multipart Part)
pub async fn put_handler(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    super::validate_names(&bucket, Some(&key))?;
    // PUT /bucket/key?tagging — set object tags
    if all_query.iter().any(|(k, _)| k == "tagging") {
        return put_object_tagging(method, uri, bucket, key, all_query, state, headers, body)
            .await
            .map(|r| r.into_response());
    }

    // In streaming mode, we rely on the x-amz-content-sha256 header for the signature check.
    let payload_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|h| h.to_str().ok())
        .or_else(|| {
            all_query
                .iter()
                .find(|(k, _)| k == "X-Amz-Content-Sha256")
                .map(|(_, v)| v.as_str())
        })
        .unwrap_or("UNSIGNED-PAYLOAD");

    // 1. Validate Auth
    let (params, expected_payload_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        payload_hash,
    )
    .await?;

    super::validate_policy(&state, &params, method.as_str(), &bucket, Some(&key)).await?;

    let query_map: HashMap<String, String> = all_query.iter().cloned().collect();

    // 2. Proceed with Logic (Streaming to disk)
    let upload_id = query_map.get("uploadId");
    let part_number = query_map
        .get("partNumber")
        .and_then(|p| p.parse::<u32>().ok());

    if let (Some(upload_id), Some(part_number)) = (upload_id, part_number) {
        // Check for UploadPartCopy: uploadId + partNumber + x-amz-copy-source
        if let Some(copy_source) = headers
            .get("x-amz-copy-source")
            .and_then(|h| h.to_str().ok())
        {
            tracing::info!(upload_id = %upload_id, part = part_number, source = %copy_source, "Upload Part Copy");

            let source_path = copy_source.trim_start_matches('/');
            let (full_key, _) = source_path.split_once('?').unwrap_or((source_path, ""));
            let (src_bucket, src_key_encoded) = full_key.split_once('/').ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    "Invalid copy source",
                    StatusCode::BAD_REQUEST,
                )
            })?;
            let src_key = percent_decode_str(src_key_encoded)
                .decode_utf8_lossy()
                .to_string();

            let src_meta = state
                .bucket_meta
                .get_object(src_bucket, &src_key)
                .await?
                .ok_or_else(|| {
                    S3Error::new(
                        S3ErrorCode::NoSuchKey,
                        "Source object not found",
                        StatusCode::NOT_FOUND,
                    )
                })?;

            let (size, md5) = state
                .storage
                .copy_to_part(src_bucket, &src_key, upload_id, part_number)
                .await
                .map_err(S3Error::internal)?;

            state
                .multipart_meta
                .save_part(
                    upload_id,
                    MultipartPart {
                        part_number,
                        size,
                        checksum: md5.clone(),
                    },
                )
                .await?;

            let now = chrono::Utc::now();
            let response = CopyPartResponse {
                last_modified: now.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
                etag: format!("\"{}\"", md5),
            };
            let xml = quick_xml::se::to_string(&response).map_err(S3Error::internal)?;

            // Also attach the source object's size to metadata for completeness (not strictly needed)
            let _ = src_meta.size;

            return Ok((
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/xml")],
                format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
            )
                .into_response());
        }

        tracing::info!(upload_id = %upload_id, part = part_number, "Upload Part (Streaming)");
        let (size, md5) = if is_aws_chunked(&expected_payload_hash, &headers) {
            let raw = axum::body::to_bytes(body, usize::MAX)
                .await
                .map_err(S3Error::internal)?;
            let decoded = decode_aws_chunked(&raw).map_err(S3Error::internal)?;
            state
                .storage
                .put_part(
                    upload_id,
                    part_number,
                    axum::body::Body::from(bytes::Bytes::from(decoded)),
                    "UNSIGNED-PAYLOAD",
                )
                .await
                .map_err(S3Error::internal)?
        } else {
            state
                .storage
                .put_part(upload_id, part_number, body, &expected_payload_hash)
                .await
                .map_err(|e| {
                    if e.to_string().contains("Checksum mismatch") {
                        S3Error::new(
                            S3ErrorCode::XAmzContentSHA256Mismatch,
                            e.to_string(),
                            StatusCode::BAD_REQUEST,
                        )
                    } else {
                        S3Error::internal(e)
                    }
                })?
        };

        state
            .multipart_meta
            .save_part(
                upload_id,
                MultipartPart {
                    part_number,
                    size,
                    checksum: md5.clone(),
                },
            )
            .await?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::ETAG, format!("\"{}\"", md5))],
        )
            .into_response())
    } else if let Some(copy_source) = headers
        .get("x-amz-copy-source")
        .and_then(|h| h.to_str().ok())
    {
        tracing::info!(bucket = %bucket, key = %key, source = %copy_source, "Copy Object");

        // S3 copy source format: /bucket/key or bucket/key, potentially with ?versionId=...
        let source_path = copy_source.trim_start_matches('/');
        let (full_key, _version) = source_path.split_once('?').unwrap_or((source_path, ""));

        let (src_bucket, src_key_encoded) = full_key.split_once('/').ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Invalid copy source",
                StatusCode::BAD_REQUEST,
            )
        })?;

        let src_key = percent_decode_str(src_key_encoded).decode_utf8_lossy();

        let src_meta = state
            .bucket_meta
            .get_object(src_bucket, &src_key)
            .await?
            .ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::NoSuchKey,
                    "Source object not found",
                    StatusCode::NOT_FOUND,
                )
            })?;

        // Check copy conditions
        let src_etag = src_meta.checksum.trim_matches('"').to_string();
        if let Some(if_match) = headers
            .get("x-amz-copy-source-if-match")
            .and_then(|h| h.to_str().ok())
        {
            let if_match = if_match.trim_matches('"');
            if if_match != src_etag {
                return Err(S3Error::new(
                    S3ErrorCode::AccessDenied,
                    "At least one of the preconditions you specified did not hold",
                    StatusCode::PRECONDITION_FAILED,
                ));
            }
        }
        if let Some(if_none_match) = headers
            .get("x-amz-copy-source-if-none-match")
            .and_then(|h| h.to_str().ok())
        {
            let if_none_match = if_none_match.trim_matches('"');
            if if_none_match == src_etag {
                return Err(S3Error::new(
                    S3ErrorCode::AccessDenied,
                    "At least one of the preconditions you specified did not hold",
                    StatusCode::PRECONDITION_FAILED,
                ));
            }
        }
        if let Some(since) = headers
            .get("x-amz-copy-source-if-unmodified-since")
            .and_then(|h| h.to_str().ok())
        {
            if let Ok(since_dt) = chrono::DateTime::parse_from_rfc2822(since)
                .or_else(|_| chrono::DateTime::parse_from_str(since, "%a, %d %b %Y %H:%M:%S %Z"))
            {
                if src_meta.created_at > since_dt.with_timezone(&chrono::Utc) {
                    return Err(S3Error::new(
                        S3ErrorCode::AccessDenied,
                        "At least one of the preconditions you specified did not hold",
                        StatusCode::PRECONDITION_FAILED,
                    ));
                }
            }
        }
        if let Some(since) = headers
            .get("x-amz-copy-source-if-modified-since")
            .and_then(|h| h.to_str().ok())
        {
            if let Ok(since_dt) = chrono::DateTime::parse_from_rfc2822(since)
                .or_else(|_| chrono::DateTime::parse_from_str(since, "%a, %d %b %Y %H:%M:%S %Z"))
            {
                if src_meta.created_at <= since_dt.with_timezone(&chrono::Utc) {
                    return Err(S3Error::new(
                        S3ErrorCode::AccessDenied,
                        "At least one of the preconditions you specified did not hold",
                        StatusCode::PRECONDITION_FAILED,
                    ));
                }
            }
        }

        state
            .storage
            .copy(src_bucket, &src_key, &bucket, &key)
            .await?;

        // x-amz-storage-class on the copy request overrides the source; absent means inherit
        let storage_class = headers
            .get("x-amz-storage-class")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string())
            .or_else(|| src_meta.storage_class.clone());

        let now = chrono::Utc::now();
        state
            .bucket_meta
            .save_object(S3ObjectMetadata {
                bucket: bucket.clone(),
                key: key.clone(),
                size: src_meta.size,
                content_type: src_meta.content_type,
                checksum: src_meta.checksum.clone(),
                metadata: src_meta.metadata.clone(),
                storage_class,
                created_at: now,
            })
            .await?;

        let response = CopyObjectResponse {
            last_modified: now.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
            etag: format!("\"{}\"", src_meta.checksum),
        };
        let xml = quick_xml::se::to_string(&response).map_err(S3Error::internal)?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
        )
            .into_response())
    } else {
        let snowball_auto_extract = headers
            .get("x-amz-meta-snowball-auto-extract")
            .and_then(|h| h.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        if snowball_auto_extract {
            tracing::info!(bucket = %bucket, key = %key, "PUT Snowball (auto-extract)");
            // Buffer the entire body
            let body_bytes = axum::body::to_bytes(body, usize::MAX)
                .await
                .map_err(S3Error::internal)?;

            // Parse tar in a blocking thread (tar::Archive is not Send)
            let extracted: Vec<(String, bytes::Bytes)> = tokio::task::spawn_blocking(move || {
                use std::io::Read;

                // Decompress if gzip (magic bytes 0x1f 0x8b)
                let tar_data: Vec<u8> = if body_bytes.starts_with(&[0x1f, 0x8b]) {
                    let mut decoder = flate2::read::GzDecoder::new(&body_bytes[..]);
                    let mut buf = Vec::new();
                    decoder.read_to_end(&mut buf)?;
                    buf
                } else {
                    body_bytes.to_vec()
                };

                let mut archive = tar::Archive::new(std::io::Cursor::new(tar_data));
                let mut result = Vec::new();
                for entry in archive.entries()? {
                    let mut entry = entry?;
                    if entry.header().entry_type().is_dir() {
                        continue;
                    }
                    let entry_key = entry
                        .path()?
                        .to_string_lossy()
                        .trim_start_matches("./")
                        .to_string();
                    if entry_key.is_empty() {
                        continue;
                    }
                    let mut data = Vec::new();
                    entry.read_to_end(&mut data)?;
                    result.push((entry_key, bytes::Bytes::from(data)));
                }
                Ok::<_, std::io::Error>(result)
            })
            .await
            .map_err(S3Error::internal)?
            .map_err(S3Error::internal)?;

            for (entry_key, data_bytes) in extracted {
                let (size, md5) = state
                    .storage
                    .put_bytes(&bucket, &entry_key, data_bytes, "UNSIGNED-PAYLOAD")
                    .await
                    .map_err(S3Error::internal)?;
                state
                    .bucket_meta
                    .save_object(S3ObjectMetadata {
                        bucket: bucket.clone(),
                        key: entry_key,
                        size,
                        content_type: "application/octet-stream".to_string(),
                        checksum: md5,
                        metadata: None,
                        storage_class: None,
                        created_at: chrono::Utc::now(),
                    })
                    .await?;
            }

            Ok(StatusCode::OK.into_response())
        } else {
            // Validate Content-MD5 if provided (before streaming, check format; after, check value)
            let content_md5_header = headers
                .get("content-md5")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.trim().to_string());

            tracing::info!(bucket = %bucket, key = %key, "PUT Object (Streaming)");

            // Checksums sent up front, as headers. A trailing one arrives only
            // after the body and is collected further down.
            let mut provided_checksums: Vec<(&str, &str, String)> = CHECKSUM_ALGORITHMS
                .iter()
                .filter_map(|(hdr, algo, _)| {
                    headers
                        .get(*hdr)
                        .and_then(|h| h.to_str().ok())
                        .map(|v| (*hdr, *algo, v.to_string()))
                })
                .collect();

            let (size, md5) = if is_aws_chunked(&expected_payload_hash, &headers) {
                let raw = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .map_err(S3Error::internal)?;
                let (decoded, trailers) =
                    decode_aws_chunked_with_trailers(&raw).map_err(S3Error::internal)?;

                // A trailing checksum is the one the client announced with
                // x-amz-trailer and could only compute once the body was
                // written. It counts exactly like a header one.
                for (name, value) in &trailers {
                    if let Some((hdr, algo, _)) = CHECKSUM_ALGORITHMS
                        .iter()
                        .find(|(hdr, _, _)| *hdr == name.as_str())
                    {
                        if !provided_checksums.iter().any(|(h, _, _)| h == hdr) {
                            provided_checksums.push((*hdr, *algo, value.clone()));
                        }
                    }
                }

                for (_, algo, expected_b64) in &provided_checksums {
                    validate_amz_checksum(algo, &decoded, expected_b64)?;
                }
                state
                    .storage
                    .put_bytes(
                        &bucket,
                        &key,
                        bytes::Bytes::from(decoded),
                        "UNSIGNED-PAYLOAD",
                    )
                    .await
                    .map_err(S3Error::internal)?
            } else if !provided_checksums.is_empty() {
                // Buffer to validate checksum
                let data = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .map_err(S3Error::internal)?;
                for (_, algo, expected_b64) in &provided_checksums {
                    validate_amz_checksum(algo, &data, expected_b64)?;
                }
                state
                    .storage
                    .put_bytes(&bucket, &key, data, &expected_payload_hash)
                    .await
                    .map_err(S3Error::internal)?
            } else {
                state
                    .storage
                    .put(&bucket, &key, body, &expected_payload_hash)
                    .await
                    .map_err(|e| {
                        if e.to_string().contains("Checksum mismatch") {
                            S3Error::new(
                                S3ErrorCode::XAmzContentSHA256Mismatch,
                                e.to_string(),
                                StatusCode::BAD_REQUEST,
                            )
                        } else {
                            S3Error::internal(e)
                        }
                    })?
            };

            // If Content-MD5 was provided, validate it against the computed MD5
            if let Some(ref provided_md5_b64) = content_md5_header {
                use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
                let provided_md5_bytes = BASE64.decode(provided_md5_b64).map_err(|_| {
                    S3Error::new(
                        S3ErrorCode::InvalidDigest,
                        "The Content-MD5 you specified is not valid.",
                        StatusCode::BAD_REQUEST,
                    )
                })?;
                if provided_md5_bytes.len() != 16 {
                    return Err(S3Error::new(
                        S3ErrorCode::InvalidDigest,
                        "The Content-MD5 you specified is not valid.",
                        StatusCode::BAD_REQUEST,
                    ));
                }
                let computed_md5_bytes = hex::decode(&md5).map_err(S3Error::internal)?;
                if provided_md5_bytes != computed_md5_bytes {
                    return Err(S3Error::new(
                        S3ErrorCode::BadDigest,
                        "The Content-MD5 you specified did not match what we received.",
                        StatusCode::BAD_REQUEST,
                    ));
                }
            }

            let mut metadata: HashMap<String, String> = headers
                .iter()
                .filter(|(k, _)| k.as_str().starts_with("x-amz-meta-"))
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            // Store standard content headers so they're returned on GET/HEAD
            for hdr in &[
                "content-language",
                "content-disposition",
                "content-encoding",
                "cache-control",
                "expires",
            ] {
                if let Some(v) = headers.get(*hdr).and_then(|h| h.to_str().ok()) {
                    metadata.insert(hdr.to_string(), v.to_string());
                }
            }
            // Store the checksums so GET, HEAD and GetObjectAttributes can
            // return them. provided_checksums already holds whatever arrived,
            // header or trailer, so a trailing checksum is kept too.
            for (hdr, _, value) in &provided_checksums {
                metadata.insert(hdr.to_string(), value.clone());
            }
            // S3 reports whether the checksum covers the whole object or is
            // composed from part checksums. A single PUT is always the former.
            if !provided_checksums.is_empty() {
                let checksum_type = headers
                    .get("x-amz-checksum-type")
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or("FULL_OBJECT");
                metadata.insert("x-amz-checksum-type".to_string(), checksum_type.to_string());
            }
            // Parse x-amz-tagging header (URL-encoded key=value pairs) and store as _s3_tags
            if let Some(tagging) = headers.get("x-amz-tagging").and_then(|h| h.to_str().ok()) {
                let tags: HashMap<String, String> = tagging
                    .split('&')
                    .filter_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        let k = parts.next().map(|s| {
                            percent_encoding::percent_decode_str(s)
                                .decode_utf8_lossy()
                                .to_string()
                        })?;
                        let v = parts.next().unwrap_or("").to_string();
                        let v = percent_encoding::percent_decode_str(&v)
                            .decode_utf8_lossy()
                            .to_string();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k, v))
                        }
                    })
                    .collect();
                if let Ok(tags_json) = serde_json::to_string(&tags) {
                    metadata.insert("_s3_tags".to_string(), tags_json);
                }
            }
            let metadata_json = serde_json::to_string(&metadata).ok();

            const VALID_STORAGE_CLASSES: &[&str] = &[
                "STANDARD",
                "REDUCED_REDUNDANCY",
                "STANDARD_IA",
                "ONEZONE_IA",
                "INTELLIGENT_TIERING",
                "GLACIER",
                "DEEP_ARCHIVE",
                "GLACIER_IR",
            ];
            let storage_class = if let Some(sc) = headers
                .get("x-amz-storage-class")
                .and_then(|h| h.to_str().ok())
            {
                if !VALID_STORAGE_CLASSES.contains(&sc) {
                    return Err(S3Error::new(
                        S3ErrorCode::InvalidArgument,
                        format!("Invalid storage class: {}", sc),
                        StatusCode::BAD_REQUEST,
                    ));
                }
                Some(sc.to_string())
            } else {
                None
            };

            state
                .bucket_meta
                .save_object(S3ObjectMetadata {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    size,
                    content_type: headers
                        .get("content-type")
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_string(),
                    checksum: md5.clone(),
                    metadata: metadata_json,
                    storage_class,
                    created_at: chrono::Utc::now(),
                })
                .await?;

            // Build response headers: ETag + any checksum headers echoed back
            let mut resp_headers = axum::http::HeaderMap::new();
            resp_headers.insert(
                axum::http::header::ETAG,
                axum::http::HeaderValue::from_str(&format!("\"{}\"", md5)).unwrap(),
            );
            // Echo the checksums back, including one that arrived as a
            // trailer -- the client cannot see its own trailer reflected
            // anywhere else.
            for (hdr, _, value) in &provided_checksums {
                if let (Ok(name), Ok(val)) = (
                    axum::http::HeaderName::from_bytes(hdr.as_bytes()),
                    axum::http::HeaderValue::from_str(value),
                ) {
                    resp_headers.insert(name, val);
                }
            }
            Ok((StatusCode::OK, resp_headers, "").into_response())
        }
    }
}

#[derive(serde::Serialize)]
#[serde(rename = "InitiateMultipartUploadResult")]
#[serde(rename_all = "PascalCase")]
struct InitiateMultipartResponse {
    bucket: String,
    key: String,
    upload_id: String,
}

#[derive(serde::Serialize)]
#[serde(rename = "ListPartsResult")]
#[serde(rename_all = "PascalCase")]
struct ListPartsResponse {
    bucket: String,
    key: String,
    upload_id: String,
    #[serde(rename = "Part")]
    parts: Vec<PartEntry>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "PascalCase")]
struct PartEntry {
    part_number: u32,
    etag: String,
    size: u64,
}

/// Handler for GET ListParts
pub async fn list_parts_handler(
    _method: axum::http::Method,
    _uri: axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    _headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    super::validate_names(&bucket, Some(&key))?;
    let query_map: HashMap<String, String> = all_query.iter().cloned().collect();
    let upload_id = query_map.get("uploadId").ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Missing uploadId",
            StatusCode::BAD_REQUEST,
        )
    })?;

    // Validate MaxParts and PartNumberMarker (must be non-negative integers)
    if let Some(max_parts_str) = query_map.get("max-parts") {
        match max_parts_str.parse::<i64>() {
            Ok(n) if n < 0 => {
                return Err(S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    "max-parts must be a positive integer",
                    StatusCode::BAD_REQUEST,
                ))
            }
            Err(_) => {
                return Err(S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    "max-parts must be a positive integer",
                    StatusCode::BAD_REQUEST,
                ))
            }
            _ => {}
        }
    }
    if let Some(marker_str) = query_map.get("part-number-marker") {
        match marker_str.parse::<i64>() {
            Ok(n) if n < 0 => {
                return Err(S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    "part-number-marker must be a positive integer",
                    StatusCode::BAD_REQUEST,
                ))
            }
            Err(_) => {
                return Err(S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    "part-number-marker must be a positive integer",
                    StatusCode::BAD_REQUEST,
                ))
            }
            _ => {}
        }
    }

    let upload = state
        .multipart_meta
        .get_multipart(upload_id)
        .await?
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::NoSuchUpload,
                "Upload not found",
                StatusCode::NOT_FOUND,
            )
        })?;

    let response = ListPartsResponse {
        bucket: bucket.clone(),
        key: key.clone(),
        upload_id: upload_id.clone(),
        parts: upload.parts.iter().map(|p| {
            let etag = format!("\"{}\"", p.checksum);
            tracing::info!(part_number = p.part_number, checksum = %p.checksum, etag = %etag, "ListParts part");
            PartEntry {
                part_number: p.part_number,
                etag,
                size: p.size,
            }
        }).collect(),
    };

    let xml = quick_xml::se::to_string(&response).map_err(|e| {
        tracing::error!(error = ?e, "Failed to serialize ListPartsResponse to XML");
        S3Error::internal(e)
    })?;
    tracing::info!(xml = %xml, "ListParts XML response");
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
    )
        .into_response())
}

/// Encode a single AWS Event Stream message.
/// Format: [total_len:4BE][headers_len:4BE][prelude_crc32:4BE][headers][payload][msg_crc32:4BE]
/// Header entry: [name_len:1][name_bytes][type:1=7 for string][value_len:2BE][value_bytes]
/// Header names must include the ":" prefix (e.g., ":message-type").
fn encode_event_message(event_headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut hdr_bytes: Vec<u8> = Vec::new();
    for (name, val) in event_headers {
        let nb = name.as_bytes();
        let vb = val.as_bytes();
        hdr_bytes.push(nb.len() as u8);
        hdr_bytes.extend_from_slice(nb);
        hdr_bytes.push(7u8); // string value type
        hdr_bytes.extend_from_slice(&(vb.len() as u16).to_be_bytes());
        hdr_bytes.extend_from_slice(vb);
    }
    let total_len = 4 + 4 + 4 + hdr_bytes.len() + payload.len() + 4;
    let mut prelude = Vec::with_capacity(8);
    prelude.extend_from_slice(&(total_len as u32).to_be_bytes());
    prelude.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&prelude);
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&prelude);
    msg.extend_from_slice(&prelude_crc.to_be_bytes());
    msg.extend_from_slice(&hdr_bytes);
    msg.extend_from_slice(payload);
    let msg_crc = crc32fast::hash(&msg);
    msg.extend_from_slice(&msg_crc.to_be_bytes());
    msg
}

/// Extract a column name from an SQL identifier like `s."Name"` or `"Name"` or `Name`.
fn extract_col_name(s: &str) -> Option<String> {
    let s = s.trim();
    let s = if let Some(dot) = s.rfind('.') {
        &s[dot + 1..]
    } else {
        s
    };
    let s = s.trim().trim_matches('"').trim_matches('`');
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Parse WHERE conditions from an SQL expression.
/// Returns Vec of (column, value) equality pairs.
fn parse_where_conditions(expr: &str) -> Vec<(String, String)> {
    let mut conditions = Vec::new();
    let upper = expr.to_uppercase();
    let where_start = match upper.find(" WHERE ") {
        Some(i) => i + 7,
        None => return conditions,
    };
    let clause = &expr[where_start..];
    // Split on " AND " case-insensitively
    let upper_clause = clause.to_uppercase();
    let mut start = 0;
    let mut parts: Vec<&str> = Vec::new();
    loop {
        match upper_clause[start..].find(" AND ") {
            Some(i) => {
                parts.push(&clause[start..start + i]);
                start += i + 5;
            }
            None => {
                parts.push(&clause[start..]);
                break;
            }
        }
    }
    for part in parts {
        let part = part.trim();
        if let Some(eq_pos) = part.find('=') {
            let lhs = part[..eq_pos].trim();
            let rhs = part[eq_pos + 1..].trim();
            if let Some(col) = extract_col_name(lhs) {
                // Strip a matching pair of single or double quotes. The length
                // check keeps a lone quote character from panicking on the slice.
                let val = match rhs.chars().next() {
                    Some(q @ ('\'' | '"')) if rhs.len() >= 2 && rhs.ends_with(q) => {
                        rhs[1..rhs.len() - 1].to_string()
                    }
                    _ => rhs.to_string(),
                };
                conditions.push((col, val));
            }
        }
    }
    conditions
}

/// Parse a CSV document into records of fields, honouring double-quoted fields.
///
/// Both the record and the field delimiter lose their meaning inside a quoted
/// field, and a doubled quote `""` stands for one literal quote. A quote only
/// opens a quoted field at the start of a field: `A",B` is the two fields `A"`
/// and `B`, not an unterminated quote.
///
/// Records and fields have to be split in one pass. Splitting the document into
/// lines first and each line into fields afterwards -- what this used to do --
/// breaks any record holding a quoted newline, and there is no way to repair it
/// later because the record boundary is already gone.
///
/// Whitespace is significant and is never trimmed: ` abs` and `abs` are
/// different values, and S3 Select keeps them apart.
fn parse_csv(data: &str, field_delim: &str, record_delim: &str) -> Vec<Vec<String>> {
    let fd = if field_delim.is_empty() {
        ","
    } else {
        field_delim
    };
    let rd = if record_delim.is_empty() {
        "\n"
    } else {
        record_delim
    };

    let mut records: Vec<Vec<String>> = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut rest = data;

    while !rest.is_empty() {
        if in_quotes {
            if let Some(r) = rest.strip_prefix("\"\"") {
                field.push('"');
                rest = r;
                continue;
            }
            if let Some(r) = rest.strip_prefix('"') {
                in_quotes = false;
                rest = r;
                continue;
            }
        } else {
            // The record delimiter is tested first: where one delimiter is a
            // prefix of the other, ending the record is the safer reading.
            if let Some(r) = rest.strip_prefix(rd) {
                fields.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut fields));
                at_field_start = true;
                rest = r;
                continue;
            }
            if let Some(r) = rest.strip_prefix(fd) {
                fields.push(std::mem::take(&mut field));
                at_field_start = true;
                rest = r;
                continue;
            }
            if at_field_start {
                if let Some(r) = rest.strip_prefix('"') {
                    in_quotes = true;
                    at_field_start = false;
                    rest = r;
                    continue;
                }
            }
        }

        // Copy one character. Stepping by char keeps every slice index on a
        // UTF-8 boundary, so multi-byte data cannot panic here.
        let c = match rest.chars().next() {
            Some(c) => c,
            None => break,
        };
        field.push(c);
        at_field_start = false;
        rest = &rest[c.len_utf8()..];
    }

    fields.push(field);
    records.push(fields);
    records
}

/// Render one field for CSV output, quoting it only where it has to be.
///
/// This is S3's `QuoteFields=ASNEEDED`: a field is wrapped in double quotes
/// when it holds the field delimiter, the record delimiter, a double quote or a
/// bare newline, and any double quote inside is doubled. Without this the
/// output cannot be parsed back -- a value containing a comma would read as two
/// fields.
fn format_csv_field(field: &str, out_field_delim: &str, out_record_delim: &str) -> String {
    let needs_quotes = field.contains('"')
        || field.contains('\n')
        || field.contains('\r')
        || (!out_field_delim.is_empty() && field.contains(out_field_delim))
        || (!out_record_delim.is_empty() && field.contains(out_record_delim));

    if needs_quotes {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Process CSV data with a SQL SELECT/WHERE expression.
fn process_csv_select(
    data: &str,
    expression: &str,
    file_header_info: &str,
    in_field_delim: &str,
    in_record_delim: &str,
    out_field_delim: &str,
    out_record_delim: &str,
) -> Vec<u8> {
    let in_fd = if in_field_delim.is_empty() {
        ","
    } else {
        in_field_delim
    };
    let in_rd = if in_record_delim.is_empty() {
        "\n"
    } else {
        in_record_delim
    };
    let out_fd = if out_field_delim.is_empty() {
        ","
    } else {
        out_field_delim
    };
    let out_rd = if out_record_delim.is_empty() {
        "\n"
    } else {
        out_record_delim
    };

    let where_conds = parse_where_conditions(expression);
    let upper_expr = expression.to_uppercase();
    let from_pos = upper_expr.find(" FROM ").unwrap_or(upper_expr.len());
    let select_clause = upper_expr[7..from_pos].trim(); // skip "SELECT "
    let select_all = select_clause == "*";
    let select_cols: Vec<String> = if !select_all {
        expression[7..from_pos]
            .split(',')
            .filter_map(extract_col_name)
            .collect()
    } else {
        Vec::new()
    };

    let rows: Vec<Vec<String>> = parse_csv(data, in_fd, in_rd);
    // col_names: the names used in the row_map for WHERE/SELECT lookup
    // data_rows: the rows to process (may or may not skip header)
    let (col_names, data_rows): (Vec<String>, &[Vec<String>]) =
        match file_header_info.to_uppercase().as_str() {
            "USE" if !rows.is_empty() => {
                // Header row provides column names; skip it from output
                (rows[0].clone(), &rows[1..])
            }
            "IGNORE" if !rows.is_empty() => {
                // Skip header row; use positional names _1, _2, ...
                let n = rows[0].len();
                let hdrs = (1..=n).map(|i| format!("_{}", i)).collect();
                (hdrs, &rows[1..])
            }
            _ => {
                // No header; use positional names for all rows
                let max = rows.iter().map(|r| r.len()).max().unwrap_or(0);
                let hdrs = (1..=max).map(|i| format!("_{}", i)).collect();
                (hdrs, &rows[..])
            }
        };

    let mut result = Vec::new();
    for fields in data_rows {
        // A document ending in the record delimiter yields a final record of
        // one empty field; it is not a row.
        if fields.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        // Build column map (unquoted values) for WHERE evaluation and SELECT
        let row_map: HashMap<&str, &str> = col_names
            .iter()
            .enumerate()
            .filter_map(|(i, h)| fields.get(i).map(|f| (h.as_str(), f.as_str())))
            .collect();
        let matches = where_conds.iter().all(|(col, val)| {
            row_map
                .get(col.as_str())
                .map(|v| *v == val.as_str())
                .unwrap_or(false)
        });
        if matches {
            let out_fields: Vec<&str> = if select_all {
                fields.iter().map(|f| f.as_str()).collect()
            } else {
                select_cols
                    .iter()
                    .filter_map(|c| row_map.get(c.as_str()).copied())
                    .collect()
            };
            let out_row = out_fields
                .iter()
                .map(|f| format_csv_field(f, out_fd, out_rd))
                .collect::<Vec<_>>()
                .join(out_fd);
            result.extend_from_slice(out_row.as_bytes());
            result.extend_from_slice(out_rd.as_bytes());
        }
    }
    result
}

/// Handler for POST /bucket/key?select — S3 Select Object Content
async fn select_object_content(
    bucket: String,
    key: String,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    // Parse request XML
    let body_bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(S3Error::internal)?;
    let body_str = std::str::from_utf8(&body_bytes).map_err(S3Error::internal)?;

    // Extract fields from XML using quick_xml.
    //
    // Every one of these starts empty. The text events are appended, not
    // assigned, because an entity reference splits the surrounding text into
    // several events -- so seeding a delimiter with its default would append
    // the client's value to that default: a request that spells out
    // `<FieldDelimiter>,</FieldDelimiter>` would end up splitting on ",,".
    // process_csv_select applies the defaults for whatever stays empty.
    let mut expression = String::new();
    let mut file_header_info = String::new();
    let mut in_field_delim = String::new();
    let mut in_record_delim = String::new();
    let mut out_field_delim = String::new();
    let mut out_record_delim = String::new();

    let mut reader = quick_xml::Reader::from_str(body_str);
    // trim_text would discard a delimiter that is whitespace -- a tab or a
    // newline is a legitimate one, and dropping it silently falls back to the
    // default. Text outside a known element is ignored anyway, because
    // current_tag is cleared on every End event.
    reader.config_mut().trim_text(false);
    let mut current_tag = String::new();
    let mut in_input = false;
    let mut in_output = false;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                let name = e.name().as_ref().to_string();
                match name.as_str() {
                    "InputSerialization" => {
                        in_input = true;
                        in_output = false;
                    }
                    "OutputSerialization" => {
                        in_output = true;
                        in_input = false;
                    }
                    _ => {}
                }
                current_tag = name;
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let name_ref = e.name();
                let name = name_ref.as_ref();
                if name == "InputSerialization" {
                    in_input = false;
                }
                if name == "OutputSerialization" {
                    in_output = false;
                }
                // Leaving an element clears the target. Without this, character
                // data sitting between elements would be appended to whichever
                // field was read last.
                current_tag.clear();
            }
            Ok(quick_xml::events::Event::GeneralRef(e)) => {
                // An entity splits the surrounding text into separate events,
                // so each piece is appended. A SELECT expression almost always
                // contains one: `WHERE a > 5` is written `a &gt; 5`, and
                // assigning rather than appending truncated the expression at
                // the comparison operator.
                if let Some(text) = resolve_xml_ref(&e) {
                    append_select_field(
                        &current_tag,
                        in_input,
                        in_output,
                        &text,
                        &mut expression,
                        &mut file_header_info,
                        &mut in_field_delim,
                        &mut in_record_delim,
                        &mut out_field_delim,
                        &mut out_record_delim,
                    );
                }
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                let text = e.xml10_content().to_string();
                append_select_field(
                    &current_tag,
                    in_input,
                    in_output,
                    &text,
                    &mut expression,
                    &mut file_header_info,
                    &mut in_field_delim,
                    &mut in_record_delim,
                    &mut out_field_delim,
                    &mut out_record_delim,
                );
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    // With trim_text off, a pretty-printed request leaves the SQL surrounded by
    // whitespace. The expression parser expects it to start at "SELECT ", so it
    // is trimmed here rather than in the reader, where it would also strip the
    // delimiters.
    let expression = expression.trim().to_string();
    let file_header_info = file_header_info.trim().to_string();

    // Read the S3 object
    let obj_body = state.storage.get(&bucket, &key).await.map_err(|_| {
        S3Error::new(
            S3ErrorCode::NoSuchKey,
            "Object not found",
            StatusCode::NOT_FOUND,
        )
    })?;
    let obj_bytes = axum::body::to_bytes(obj_body, usize::MAX)
        .await
        .map_err(S3Error::internal)?;
    let obj_str = std::str::from_utf8(&obj_bytes).map_err(S3Error::internal)?;

    let bytes_scanned = obj_bytes.len() as u64;

    // Execute the select
    let result_data = process_csv_select(
        obj_str,
        &expression,
        &file_header_info,
        &in_field_delim,
        &in_record_delim,
        &out_field_delim,
        &out_record_delim,
    );

    let bytes_returned = result_data.len() as u64;

    // Build the event stream
    let mut stream_bytes = Vec::new();

    // Records event (only if there's data)
    if !result_data.is_empty() {
        stream_bytes.extend(encode_event_message(
            &[
                (":message-type", "event"),
                (":event-type", "Records"),
                (":content-type", "application/octet-stream"),
            ],
            &result_data,
        ));
    }

    // Stats event (content-type must be text/xml per minio-js parser)
    let stats_xml = format!(
        "<Stats><BytesScanned>{}</BytesScanned><BytesProcessed>{}</BytesProcessed><BytesReturned>{}</BytesReturned></Stats>",
        bytes_scanned, bytes_scanned, bytes_returned,
    );
    stream_bytes.extend(encode_event_message(
        &[
            (":message-type", "event"),
            (":event-type", "Stats"),
            (":content-type", "text/xml"),
        ],
        stats_xml.as_bytes(),
    ));

    // End event
    stream_bytes.extend(encode_event_message(
        &[(":message-type", "event"), (":event-type", "End")],
        &[],
    ));

    let _ = headers; // auth already validated by caller
    let mut resp_headers = axum::http::HeaderMap::new();
    resp_headers.insert(
        axum::http::header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    Ok((StatusCode::OK, resp_headers, stream_bytes).into_response())
}

/// Unified handler for POST requests (Initiate and Complete Multipart)
pub async fn post_handler(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    super::validate_names(&bucket, Some(&key))?;
    let payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; // SHA256 of empty string

    let query_map: HashMap<String, String> = all_query.iter().cloned().collect();

    // POST /{bucket}/{key} is only valid for multipart upload operations or select.
    // Return MethodNotAllowed before auth for any other case (e.g. malformed presigned POST URLs).
    if !query_map.contains_key("uploads")
        && !query_map.contains_key("uploadId")
        && !query_map.contains_key("select")
        && !query_map.contains_key("select-type")
    {
        return Err(S3Error::new(
            S3ErrorCode::MethodNotAllowed,
            "The specified method is not allowed against this resource.",
            StatusCode::METHOD_NOT_ALLOWED,
        ));
    }

    // 1. Validate Auth
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        payload_hash,
    )
    .await?;

    super::validate_policy(&state, &params, method.as_str(), &bucket, Some(&key)).await?;

    // 2. Proceed with Logic
    if query_map.contains_key("uploads") {
        let mut metadata: HashMap<String, String> = headers
            .iter()
            .filter(|(k, _)| k.as_str().starts_with("x-amz-meta-"))
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        // Store standard content headers so they're preserved in the final object
        for hdr in &[
            "content-language",
            "content-disposition",
            "content-encoding",
            "cache-control",
            "expires",
        ] {
            if let Some(v) = headers.get(*hdr).and_then(|h| h.to_str().ok()) {
                metadata.insert(hdr.to_string(), v.to_string());
            }
        }
        let metadata_json = if metadata.is_empty() {
            None
        } else {
            serde_json::to_string(&metadata).ok()
        };
        let content_type = headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        let storage_class = headers
            .get("x-amz-storage-class")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        let upload_id: String = state
            .multipart_meta
            .initiate_multipart(&bucket, &key, metadata_json, content_type, storage_class)
            .await?;
        let response = InitiateMultipartResponse {
            bucket: bucket.clone(),
            key: key.clone(),
            upload_id,
        };
        let xml = quick_xml::se::to_string(&response).map_err(S3Error::internal)?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
        )
            .into_response())
    } else if let Some(upload_id) = query_map.get("uploadId") {
        tracing::info!(upload_id = %upload_id, "Completing Multipart Upload");
        let upload: MultipartUpload = state
            .multipart_meta
            .get_multipart(upload_id)
            .await?
            .ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::NoSuchUpload,
                    "The specified upload does not exist.",
                    StatusCode::NOT_FOUND,
                )
            })?;

        // Check part sizes: all parts except the last must be >= 5MB
        const MIN_PART_SIZE: u64 = 5 * 1024 * 1024; // 5MB
        let mut sorted_for_check = upload.parts.clone();
        sorted_for_check.sort_by_key(|p| p.part_number);
        if sorted_for_check.len() > 1 {
            for part in &sorted_for_check[..sorted_for_check.len() - 1] {
                if part.size < MIN_PART_SIZE {
                    return Err(S3Error::new(
                        S3ErrorCode::EntityTooSmall,
                        "Your proposed upload is smaller than the minimum allowed object size.",
                        StatusCode::BAD_REQUEST,
                    ));
                }
            }
        }

        let part_numbers: Vec<u32> = upload.parts.iter().map(|p| p.part_number).collect();
        tracing::info!(upload_id = %upload_id, parts = ?part_numbers, "Assembling parts");
        let total_size: u64 = state
            .storage
            .assemble(upload_id, &bucket, &key, part_numbers)
            .await?;

        // S3 multipart ETag = MD5(concat of each part's MD5 bytes) + "-" + part_count
        let etag = {
            use md5::{Digest as Md5Digest, Md5};
            let mut sorted_parts = upload.parts.clone();
            sorted_parts.sort_by_key(|p| p.part_number);
            let mut combined = Vec::with_capacity(sorted_parts.len() * 16);
            for part in &sorted_parts {
                if let Ok(bytes) = hex::decode(&part.checksum) {
                    combined.extend_from_slice(&bytes);
                }
            }
            let md5_hex = hex::encode(Md5::digest(&combined));
            format!("{}-{}", md5_hex, sorted_parts.len())
        };

        tracing::info!(upload_id = %upload_id, total_size = total_size, etag = %etag, "Completing Multipart Upload ETag");

        // Store part info in metadata so GetObjectAttributes can return it
        let mut object_metadata: HashMap<String, String> = if let Some(ref mj) = upload.metadata {
            match serde_json::from_str(mj) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(upload_id = %upload_id, metadata = %mj, error = ?e, "Failed to parse multipart upload metadata JSON");
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };
        tracing::debug!(upload_id = %upload_id, metadata_keys = ?object_metadata.keys().collect::<Vec<_>>(), "Parsed multipart metadata");
        {
            let mut sorted_parts = upload.parts.clone();
            sorted_parts.sort_by_key(|p| p.part_number);
            let parts_json = serde_json::to_string(&sorted_parts.iter().map(|p| {
                serde_json::json!({"part_number": p.part_number, "size": p.size, "checksum": p.checksum})
            }).collect::<Vec<_>>()).unwrap_or_default();
            object_metadata.insert("_s3_parts".to_string(), parts_json);
        }

        state
            .bucket_meta
            .save_object(S3ObjectMetadata {
                bucket: bucket.clone(),
                key: key.clone(),
                size: total_size,
                content_type: upload
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                checksum: etag.clone(),
                metadata: serde_json::to_string(&object_metadata).ok(),
                storage_class: upload.storage_class,
                created_at: chrono::Utc::now(),
            })
            .await?;

        state.multipart_meta.complete_multipart(upload_id).await?;
        state.storage.cleanup_multipart(upload_id).await?;

        #[derive(serde::Serialize)]
        #[serde(rename = "CompleteMultipartUploadResult")]
        #[serde(rename_all = "PascalCase")]
        struct CompleteMultipartResponse {
            location: String,
            bucket: String,
            key: String,
            #[serde(rename = "ETag")]
            etag: String,
        }

        let host = headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("localhost");
        let response = CompleteMultipartResponse {
            location: format!("http://{}/{}/{}", host, bucket, key),
            bucket: bucket.clone(),
            key: key.clone(),
            etag: format!("\"{}\"", etag),
        };

        let xml = quick_xml::se::to_string(&response).map_err(S3Error::internal)?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
        )
            .into_response())
    } else if query_map.contains_key("select") || query_map.contains_key("select-type") {
        tracing::info!(bucket = %bucket, key = %key, "Select Object Content");
        select_object_content(bucket, key, state, headers, body)
            .await
            .map(|r| r.into_response())
    } else {
        Err(S3Error::new(
            S3ErrorCode::InternalError,
            "Invalid POST request",
            StatusCode::BAD_REQUEST,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── decode_aws_chunked ────────────────────────────────────────────────────

    #[test]
    fn test_decode_single_chunk() {
        let input = b"5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"hello");
    }

    #[test]
    fn test_decode_multiple_chunks() {
        let input = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"helloworld");
    }

    // ── XML entity references ─────────────────────────────────────────────────
    //
    // quick-xml 0.43 reports an entity reference as its own GeneralRef event
    // rather than folding it into the surrounding Text. Parsers that only
    // handled Text dropped every entity silently: a tag value of `a&b <x>` was
    // stored as `abx`, and a SELECT expression was truncated at its first
    // `&gt;`.

    #[test]
    fn test_resolve_xml_ref_predefined_entities() {
        assert_eq!(resolve_xml_ref("amp").as_deref(), Some("&"));
        assert_eq!(resolve_xml_ref("lt").as_deref(), Some("<"));
        assert_eq!(resolve_xml_ref("gt").as_deref(), Some(">"));
        assert_eq!(resolve_xml_ref("quot").as_deref(), Some("\""));
        assert_eq!(resolve_xml_ref("apos").as_deref(), Some("'"));
    }

    #[test]
    fn test_resolve_xml_ref_numeric_character_references() {
        assert_eq!(resolve_xml_ref("#60").as_deref(), Some("<"));
        assert_eq!(resolve_xml_ref("#x3C").as_deref(), Some("<"));
        assert_eq!(resolve_xml_ref("#x3c").as_deref(), Some("<"));
        assert_eq!(resolve_xml_ref("#228").as_deref(), Some("ä"));
    }

    #[test]
    fn test_resolve_xml_ref_rejects_nonsense() {
        assert!(resolve_xml_ref("notanentity").is_none());
        assert!(resolve_xml_ref("#xZZ").is_none());
        assert!(resolve_xml_ref("#999999999").is_none());
        assert!(resolve_xml_ref("").is_none());
    }

    #[test]
    fn test_append_select_field_concatenates_pieces() {
        // What the reader produces for `a &gt; 5`: three events.
        let (mut expr, mut fhi) = (String::new(), String::new());
        let (mut ifd, mut ird) = (String::new(), String::new());
        let (mut ofd, mut ord_) = (String::new(), String::new());
        for piece in ["a ", ">", " 5"] {
            append_select_field(
                "Expression",
                true,
                false,
                piece,
                &mut expr,
                &mut fhi,
                &mut ifd,
                &mut ird,
                &mut ofd,
                &mut ord_,
            );
        }
        assert_eq!(expr, "a > 5");
    }

    #[test]
    fn test_append_select_field_routes_by_tag_and_section() {
        let (mut expr, mut fhi) = (String::new(), String::new());
        let (mut ifd, mut ird) = (String::new(), String::new());
        let (mut ofd, mut ord_) = (String::new(), String::new());

        // The same element name means different things inside Input and Output.
        append_select_field(
            "FieldDelimiter",
            true,
            false,
            ";",
            &mut expr,
            &mut fhi,
            &mut ifd,
            &mut ird,
            &mut ofd,
            &mut ord_,
        );
        append_select_field(
            "FieldDelimiter",
            false,
            true,
            "|",
            &mut expr,
            &mut fhi,
            &mut ifd,
            &mut ird,
            &mut ofd,
            &mut ord_,
        );
        assert_eq!(ifd, ";");
        assert_eq!(ofd, "|");

        // An element nobody asked for is ignored rather than misfiled.
        append_select_field(
            "Unrelated",
            true,
            false,
            "x",
            &mut expr,
            &mut fhi,
            &mut ifd,
            &mut ird,
            &mut ofd,
            &mut ord_,
        );
        assert!(expr.is_empty());
    }

    // ── is_aws_chunked ────────────────────────────────────────────────────────
    //
    // Only the original signed sentinel used to be recognised, so a body framed
    // under any of the newer ones was stored with its chunk headers intact: a
    // 14-byte file arrived as 63 bytes on disk and every status code said OK.

    fn headers_with(name: &str, value: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        h
    }

    #[test]
    fn test_is_aws_chunked_signed_payload() {
        let h = axum::http::HeaderMap::new();
        assert!(is_aws_chunked("STREAMING-AWS4-HMAC-SHA256-PAYLOAD", &h));
    }

    #[test]
    fn test_is_aws_chunked_unsigned_trailer() {
        // What current AWS SDKs send by default, now that they compute a CRC32.
        let h = axum::http::HeaderMap::new();
        assert!(is_aws_chunked("STREAMING-UNSIGNED-PAYLOAD-TRAILER", &h));
    }

    #[test]
    fn test_is_aws_chunked_signed_trailer_and_ecdsa() {
        let h = axum::http::HeaderMap::new();
        assert!(is_aws_chunked(
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            &h
        ));
        assert!(is_aws_chunked(
            "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD",
            &h
        ));
        assert!(is_aws_chunked(
            "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER",
            &h
        ));
    }

    #[test]
    fn test_is_aws_chunked_via_content_encoding() {
        let h = headers_with("content-encoding", "aws-chunked");
        assert!(is_aws_chunked("UNSIGNED-PAYLOAD", &h));
    }

    #[test]
    fn test_is_aws_chunked_content_encoding_in_a_list() {
        let h = headers_with("content-encoding", "aws-chunked, gzip");
        assert!(is_aws_chunked("UNSIGNED-PAYLOAD", &h));
    }

    #[test]
    fn test_is_aws_chunked_content_encoding_case_insensitive() {
        let h = headers_with("content-encoding", "AWS-Chunked");
        assert!(is_aws_chunked("UNSIGNED-PAYLOAD", &h));
    }

    #[test]
    fn test_is_not_aws_chunked_for_plain_bodies() {
        let h = axum::http::HeaderMap::new();
        assert!(!is_aws_chunked("UNSIGNED-PAYLOAD", &h));
        assert!(!is_aws_chunked(&"a".repeat(64), &h));
        // gzip alone is a content encoding, but not this framing.
        let g = headers_with("content-encoding", "gzip");
        assert!(!is_aws_chunked("UNSIGNED-PAYLOAD", &g));
    }

    // ── decode_aws_chunked: hostile size headers ──────────────────────────────
    //
    // The declared chunk size is attacker-controlled. Before these guards it was
    // used directly as a slice bound, so an oversized value panicked the request
    // task instead of returning an error.

    #[test]
    fn test_decode_chunk_size_larger_than_body_is_error_not_panic() {
        // Declares 0xFF bytes but supplies 5.
        let input = b"ff\r\nhello\r\n0\r\n\r\n";
        assert!(decode_aws_chunked(input).is_err());
    }

    #[test]
    fn test_decode_chunk_size_at_usize_max_is_error_not_panic() {
        // pos + chunk_size overflows usize; checked_add has to catch it before
        // the bound comparison is even meaningful.
        let input = b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n";
        assert!(decode_aws_chunked(input).is_err());
    }

    #[test]
    fn test_decode_chunk_size_one_byte_past_the_end_is_error_not_panic() {
        // The off-by-one case: 6 declared, 5 available. No trailing CRLF, or
        // those two bytes would satisfy the request and be read as data.
        let input = b"6\r\nhello";
        assert!(decode_aws_chunked(input).is_err());
    }

    #[test]
    fn test_decode_chunk_size_exactly_filling_the_body_is_accepted() {
        // The boundary on the valid side: the body ends right after the data,
        // with no terminating chunk. The bound check must not reject this.
        let input = b"5\r\nhello";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"hello");
    }

    #[test]
    fn test_decode_non_hex_chunk_size_is_error_not_panic() {
        let input = b"zz\r\nhello\r\n0\r\n\r\n";
        assert!(decode_aws_chunked(input).is_err());
    }

    #[test]
    fn test_decode_signed_chunk_header_still_parses() {
        // The real format carries a chunk-signature after a semicolon; the size
        // is the part before it. Guarding the size must not break that.
        let input = b"5;chunk-signature=abc123\r\nhello\r\n0;chunk-signature=def\r\n\r\n";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"hello");
    }

    #[test]
    fn test_decode_empty_body() {
        let input = b"0\r\n\r\n";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"");
    }

    #[test]
    fn test_decode_chunk_with_signature_extension() {
        // Real AWS chunked format: size;chunk-signature=<hex>\r\n
        let input = b"5;chunk-signature=abc123\r\nhello\r\n0;chunk-signature=xyz\r\n\r\n";
        assert_eq!(decode_aws_chunked(input).unwrap(), b"hello");
    }

    #[test]
    fn test_decode_invalid_no_crlf() {
        let input = b"5hello";
        assert!(decode_aws_chunked(input).is_err());
    }

    #[test]
    fn test_decode_invalid_hex_size() {
        let input = b"zz\r\nhello\r\n";
        assert!(decode_aws_chunked(input).is_err());
    }

    // ── validate_amz_checksum ─────────────────────────────────────────────────

    fn sha256_b64(data: &[u8]) -> String {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        use sha2::{Digest, Sha256};
        BASE64.encode(Sha256::digest(data))
    }

    fn crc32_b64(data: &[u8]) -> String {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        BASE64.encode(crc32fast::hash(data).to_be_bytes())
    }

    #[test]
    fn test_validate_checksum_sha256_ok() {
        let data = b"hello world";
        assert!(validate_amz_checksum("sha256", data, &sha256_b64(data)).is_ok());
    }

    #[test]
    fn test_validate_checksum_sha256_bad() {
        let data = b"hello world";
        let result = validate_amz_checksum(
            "sha256",
            data,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_checksum_crc32_ok() {
        let data = b"hello world";
        assert!(validate_amz_checksum("crc32", data, &crc32_b64(data)).is_ok());
    }

    #[test]
    fn test_validate_checksum_crc32_bad() {
        let data = b"hello world";
        assert!(validate_amz_checksum("crc32", data, "AAAAAAAA").is_err());
    }

    #[test]
    fn test_validate_checksum_unknown_algo_passthrough() {
        // Unknown algorithms should not error — they are ignored.
        assert!(validate_amz_checksum("adler32", b"any data", "anything").is_ok());
    }
}

#[cfg(test)]
mod csv_tests {
    use super::{format_csv_field, parse_csv, process_csv_select};

    /// The exact document MinIO Mint's minio-java `selectObjectContent()` test
    /// uploads. Note the fourth record: it carries a newline inside a quoted
    /// field.
    const MINT_CSV: &str = "1997,Ford,E350,\"ac, abs, moon\",3000.00\n\
         1999,Chevy,\"Venture \"\"Extended Edition\"\"\",,4900.00\n\
         1999,Chevy,\"Venture \"\"Extended Edition, Very Large\"\"\",,5000.00\n\
         1996,Jeep,Grand Cherokee,\"MUST SELL!\n\
         air, moon roof, loaded\",4799.00\n";

    // ── Parsing ───────────────────────────────────────────────────────────────

    #[test]
    fn quoted_field_delimiter_does_not_split_the_field() {
        let rows = parse_csv("a,\"b, c\",d\n", ",", "\n");
        assert_eq!(rows[0], vec!["a", "b, c", "d"]);
    }

    /// Regression: splitting on every comma turned `"ac, abs, moon"` into three
    /// fields, and the spaces were eaten by a trim on each piece.
    #[test]
    fn spaces_inside_a_quoted_field_survive() {
        let rows = parse_csv(MINT_CSV, ",", "\n");
        assert_eq!(rows[0][3], "ac, abs, moon");
    }

    #[test]
    fn doubled_quotes_become_one_literal_quote() {
        let rows = parse_csv("\"Venture \"\"Extended Edition\"\"\"\n", ",", "\n");
        assert_eq!(rows[0][0], "Venture \"Extended Edition\"");
    }

    /// Regression: the record delimiter used to be applied before quoting was
    /// considered, so this one record was read as two broken ones.
    #[test]
    fn a_newline_inside_quotes_stays_in_the_field() {
        let rows = parse_csv(MINT_CSV, ",", "\n");
        let records: Vec<_> = rows.iter().filter(|r| r.len() > 1).collect();
        assert_eq!(records.len(), 4, "expected exactly four records");
        assert_eq!(records[3][3], "MUST SELL!\nair, moon roof, loaded");
    }

    /// A quote only opens a quoted field at the start of a field.
    #[test]
    fn a_quote_in_mid_field_is_literal() {
        assert_eq!(parse_csv("A\",B\n", ",", "\n")[0], vec!["A\"", "B"]);
        assert_eq!(parse_csv("A\"\",B\n", ",", "\n")[0], vec!["A\"\"", "B"]);
    }

    #[test]
    fn unquoted_whitespace_is_kept() {
        // RFC 4180 and S3 Select both treat leading spaces as data.
        assert_eq!(parse_csv("a, b ,c\n", ",", "\n")[0], vec!["a", " b ", "c"]);
    }

    #[test]
    fn empty_fields_are_preserved() {
        assert_eq!(parse_csv("a,,c\n", ",", "\n")[0], vec!["a", "", "c"]);
    }

    #[test]
    fn multi_byte_characters_do_not_break_slicing() {
        let rows = parse_csv("ä,\"ö, ü\",日本語\n", ",", "\n");
        assert_eq!(rows[0], vec!["ä", "ö, ü", "日本語"]);
    }

    #[test]
    fn custom_delimiters_are_honoured() {
        let rows = parse_csv("a|b|c;d|e|f;", "|", ";");
        assert_eq!(rows[0], vec!["a", "b", "c"]);
        assert_eq!(rows[1], vec!["d", "e", "f"]);
    }

    // ── Output quoting ────────────────────────────────────────────────────────

    #[test]
    fn plain_fields_are_not_quoted() {
        assert_eq!(format_csv_field("abc", ",", "\n"), "abc");
        assert_eq!(format_csv_field("", ",", "\n"), "");
    }

    #[test]
    fn fields_needing_quotes_get_them() {
        assert_eq!(format_csv_field("a, b", ",", "\n"), "\"a, b\"");
        assert_eq!(format_csv_field("a\nb", ",", "\n"), "\"a\nb\"");
        assert_eq!(
            format_csv_field("Venture \"Extended Edition\"", ",", "\n"),
            "\"Venture \"\"Extended Edition\"\"\""
        );
    }

    #[test]
    fn output_quoting_follows_the_output_delimiter() {
        // A comma is harmless when the output delimiter is a pipe.
        assert_eq!(format_csv_field("a,b", "|", "\n"), "a,b");
        assert_eq!(format_csv_field("a|b", "|", "\n"), "\"a|b\"");
    }

    // ── Serialization fields from the request XML ─────────────────────────────

    /// The handler's parse state, so these tests exercise the same accumulation
    /// the XML reader drives.
    #[derive(Default)]
    struct SelectFields {
        expression: String,
        file_header_info: String,
        in_field_delim: String,
        in_record_delim: String,
        out_field_delim: String,
        out_record_delim: String,
    }

    impl SelectFields {
        fn feed(&mut self, tag: &str, in_input: bool, in_output: bool, text: &str) {
            super::append_select_field(
                tag,
                in_input,
                in_output,
                text,
                &mut self.expression,
                &mut self.file_header_info,
                &mut self.in_field_delim,
                &mut self.in_record_delim,
                &mut self.out_field_delim,
                &mut self.out_record_delim,
            );
        }
    }

    /// Regression: the delimiters used to be seeded with their defaults while
    /// the reader appends to them, so a request that spelled out
    /// `<FieldDelimiter>,</FieldDelimiter>` -- which every AWS SDK does -- ended
    /// up splitting on ",,". Nothing split, and `SELECT *` returned each whole
    /// record as a single field.
    ///
    /// They must start empty; process_csv_select supplies the defaults.
    #[test]
    fn an_explicit_delimiter_is_not_appended_to_a_default() {
        let mut f = SelectFields::default();
        f.feed("FieldDelimiter", true, false, ",");
        f.feed("RecordDelimiter", true, false, "\n");
        assert_eq!(f.in_field_delim, ",", "delimiter must not be doubled");
        assert_eq!(f.in_record_delim, "\n");

        // And the empty default still resolves to a comma downstream.
        let out = process_csv_select(
            "a,b\nc,d\n",
            "select * from S3Object",
            "NONE",
            &f.in_field_delim,
            &f.in_record_delim,
            "",
            "",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "a,b\nc,d\n");
    }

    #[test]
    fn an_absent_delimiter_falls_back_to_the_default() {
        let f = SelectFields::default();
        let out = process_csv_select(
            "a,b\n",
            "select * from S3Object",
            "NONE",
            &f.in_field_delim,
            &f.in_record_delim,
            &f.out_field_delim,
            &f.out_record_delim,
        );
        assert_eq!(String::from_utf8(out).unwrap(), "a,b\n");
    }

    /// A tab or any other whitespace delimiter has to survive. The reader used
    /// to trim text nodes, which dropped it and silently fell back to a comma.
    #[test]
    fn a_whitespace_delimiter_survives() {
        let mut f = SelectFields::default();
        f.feed("FieldDelimiter", true, false, "\t");
        assert_eq!(f.in_field_delim, "\t");

        let out = process_csv_select(
            "a\tb\tc\n",
            "select _2 from S3Object",
            "NONE",
            &f.in_field_delim,
            "",
            "",
            "",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "b\n");
    }

    /// A multi-byte delimiter, as Mint's aws-sdk-go-v2 test uses.
    #[test]
    fn a_multi_byte_delimiter_works() {
        let mut f = SelectFields::default();
        f.feed("FieldDelimiter", true, false, "\u{2566}");
        let out = process_csv_select(
            "\"2011\"\u{2566}\"FEMALE\"\u{2566}\"SOPHIA\"\n",
            "select s._1 from S3Object s",
            "NONE",
            &f.in_field_delim,
            "",
            "",
            "",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "2011\n");
    }

    /// An entity reference splits the text into several events, which is why
    /// the reader appends. That must keep working.
    #[test]
    fn an_expression_split_across_events_is_reassembled() {
        let mut f = SelectFields::default();
        f.feed(
            "Expression",
            false,
            false,
            "select a from S3Object where b ",
        );
        f.feed("Expression", false, false, ">");
        f.feed("Expression", false, false, " 5");
        assert_eq!(f.expression, "select a from S3Object where b > 5");
    }

    // ── End to end ────────────────────────────────────────────────────────────

    /// `SELECT * FROM S3Object` over Mint's document must return it unchanged.
    /// This is the assertion that aborted the whole minio-java suite, taking
    /// twelve further tests down with it.
    #[test]
    fn mint_select_star_round_trips_byte_for_byte() {
        let out = process_csv_select(
            MINT_CSV,
            "select * from S3Object",
            "NONE",
            ",",
            "\n",
            ",",
            "\n",
        );
        assert_eq!(String::from_utf8(out).unwrap(), MINT_CSV);
    }

    #[test]
    fn select_star_with_a_header_row_skips_the_header() {
        let data = "year,make\n1997,Ford\n";
        let out = process_csv_select(data, "select * from S3Object", "USE", ",", "\n", ",", "\n");
        assert_eq!(String::from_utf8(out).unwrap(), "1997,Ford\n");
    }

    #[test]
    fn selecting_named_columns_still_works() {
        let data = "year,make,model\n1997,Ford,E350\n1999,Chevy,Venture\n";
        let out = process_csv_select(
            data,
            "select make from S3Object",
            "USE",
            ",",
            "\n",
            ",",
            "\n",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "Ford\nChevy\n");
    }

    #[test]
    fn a_selected_column_is_requoted_on_output() {
        let data = "a\n\"x, y\"\n";
        let out = process_csv_select(data, "select a from S3Object", "USE", ",", "\n", ",", "\n");
        assert_eq!(String::from_utf8(out).unwrap(), "\"x, y\"\n");
    }

    /// Whitespace around an unquoted value is part of that value, so a WHERE
    /// clause has to match it. This used to be hidden by a trim on every field,
    /// which also ate whitespace inside quotes. Documented in
    /// doc/s3-compatibility.md because it will surprise anyone testing.
    #[test]
    fn unquoted_whitespace_counts_in_a_where_clause() {
        let data = "a,b\n x,1\nx,2\n";
        // ' x' is not 'x'.
        let out = process_csv_select(
            data,
            "select b from S3Object where a = 'x'",
            "USE",
            ",",
            "\n",
            ",",
            "\n",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "2\n");

        // Matching it means asking for the space.
        let out = process_csv_select(
            data,
            "select b from S3Object where a = ' x'",
            "USE",
            ",",
            "\n",
            ",",
            "\n",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "1\n");
    }

    #[test]
    fn a_where_clause_matches_the_unquoted_value() {
        let data = "a,b\n\"x, y\",1\nz,2\n";
        let out = process_csv_select(
            data,
            "select b from S3Object where a = 'x, y'",
            "USE",
            ",",
            "\n",
            ",",
            "\n",
        );
        assert_eq!(String::from_utf8(out).unwrap(), "1\n");
    }
}

#[cfg(test)]
mod checksum_tests {
    use super::*;

    // Reference values for b"hello world", computed independently with
    // Python's hashlib/zlib and a textbook CRC-64/NVME implementation, so a
    // bug in our digest wiring cannot agree with itself and pass.
    const DATA: &[u8] = b"hello world";
    const MD5: &str = "XrY7u+Ae7tCTyyK7j1rNww==";
    const SHA1: &str = "Kq5sNclPz7QV2+lfQIuc6R7oRu0=";
    const SHA256: &str = "uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=";
    const SHA512: &str =
        "MJ7MSJwS1utMxA9QyQLytNDtd+5RGnx6m808qG1M2G+YndNbxf9JlnDaNCVbRbDP2DDoH2Bdz33FVC6TrpzXbw==";
    const CRC32: &str = "DUoRhQ==";
    const CRC64NVME: &str = "jSnVw/bqjr4=";

    #[test]
    fn every_algorithm_matches_an_independent_reference_value() {
        for (algo, expected) in [
            ("md5", MD5),
            ("sha1", SHA1),
            ("sha256", SHA256),
            ("sha512", SHA512),
            ("crc32", CRC32),
            ("crc64nvme", CRC64NVME),
        ] {
            validate_amz_checksum(algo, DATA, expected)
                .unwrap_or_else(|e| panic!("{algo} rejected its own reference value: {e:?}"));
        }
    }

    #[test]
    fn a_wrong_value_is_rejected_for_every_algorithm() {
        for (_, algo, _) in CHECKSUM_ALGORITHMS {
            let err = validate_amz_checksum(algo, DATA, "AAAAAAAAAAA=").unwrap_err();
            assert!(
                matches!(err, S3Error::S3(S3ErrorCode::BadDigest, _, _)),
                "{algo} accepted a wrong checksum, or failed with the wrong code: {err:?}"
            );
        }
    }

    // The regression this whole change exists for: md5, sha512 and crc64nvme
    // were absent from every list, so a client that sent one got an empty
    // value back from GET, HEAD and GetObjectAttributes.
    #[test]
    fn the_table_covers_the_algorithms_clients_actually_send() {
        for name in [
            "x-amz-checksum-crc32",
            "x-amz-checksum-crc32c",
            "x-amz-checksum-crc64nvme",
            "x-amz-checksum-sha1",
            "x-amz-checksum-sha256",
            "x-amz-checksum-sha512",
            "x-amz-checksum-md5",
        ] {
            assert!(
                CHECKSUM_ALGORITHMS.iter().any(|(hdr, _, _)| *hdr == name),
                "{name} missing from CHECKSUM_ALGORITHMS"
            );
        }
    }

    #[test]
    fn every_algorithm_is_actually_computed_not_silently_accepted() {
        // validate_amz_checksum returns Ok for an unknown algorithm. An entry
        // in the table that falls into that arm would accept any value at all,
        // which is worse than not supporting it.
        for (_, algo, _) in CHECKSUM_ALGORITHMS {
            assert!(
                validate_amz_checksum(algo, DATA, "definitely-not-the-checksum").is_err(),
                "{algo} is in the table but is not computed: it accepts anything"
            );
        }
    }

    #[test]
    fn table_entries_are_unique() {
        for (i, (hdr, algo, element)) in CHECKSUM_ALGORITHMS.iter().enumerate() {
            for (hdr2, algo2, element2) in &CHECKSUM_ALGORITHMS[i + 1..] {
                assert_ne!(hdr, hdr2);
                assert_ne!(algo, algo2);
                assert_ne!(element, element2);
            }
        }
    }

    // ── trailing checksums ────────────────────────────────────────────────

    #[test]
    fn a_trailing_checksum_is_read_from_the_chunked_body() {
        // What a client sending `x-amz-trailer: x-amz-checksum-crc32` puts on
        // the wire: the body, a zero chunk, then the checksum.
        let body = format!("b\r\nhello world\r\n0\r\nx-amz-checksum-crc32:{CRC32}\r\n\r\n");
        let (data, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        assert_eq!(data, DATA);
        assert_eq!(
            trailers,
            vec![("x-amz-checksum-crc32".to_string(), CRC32.to_string())]
        );
    }

    #[test]
    fn a_body_without_trailers_still_decodes() {
        let (data, trailers) =
            decode_aws_chunked_with_trailers(b"b\r\nhello world\r\n0\r\n\r\n").unwrap();
        assert_eq!(data, DATA);
        assert!(trailers.is_empty());
    }

    #[test]
    fn trailer_names_are_matched_case_insensitively() {
        // Header names are case-insensitive on the wire; the table is lower
        // case, so a trailer must be folded before it is looked up.
        let body = format!("b\r\nhello world\r\n0\r\nX-Amz-Checksum-CRC32: {CRC32}\r\n\r\n");
        let (_, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        assert_eq!(trailers[0].0, "x-amz-checksum-crc32");
        assert_eq!(trailers[0].1, CRC32);
    }

    #[test]
    fn several_trailers_are_all_returned() {
        let body = format!(
            "b\r\nhello world\r\n0\r\nx-amz-checksum-crc32:{CRC32}\r\nx-amz-checksum-md5:{MD5}\r\n\r\n"
        );
        let (_, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        assert_eq!(trailers.len(), 2);
    }

    #[test]
    fn a_trailing_checksum_validates_against_the_decoded_body() {
        let body = format!("b\r\nhello world\r\n0\r\nx-amz-checksum-md5:{MD5}\r\n\r\n");
        let (data, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        let (_, algo, _) = CHECKSUM_ALGORITHMS
            .iter()
            .find(|(hdr, _, _)| *hdr == trailers[0].0)
            .expect("md5 trailer should map to a known algorithm");
        validate_amz_checksum(algo, &data, &trailers[0].1).unwrap();
    }

    #[test]
    fn a_wrong_trailing_checksum_is_caught() {
        let body = "b\r\nhello world\r\n0\r\nx-amz-checksum-md5:AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n";
        let (data, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        assert!(validate_amz_checksum("md5", &data, &trailers[0].1).is_err());
    }

    #[test]
    fn a_trailer_that_is_not_a_checksum_is_kept_but_maps_to_nothing() {
        let body = "b\r\nhello world\r\n0\r\nx-amz-trailer-signature:abc123\r\n\r\n";
        let (_, trailers) = decode_aws_chunked_with_trailers(body.as_bytes()).unwrap();
        assert_eq!(trailers[0].0, "x-amz-trailer-signature");
        assert!(!CHECKSUM_ALGORITHMS
            .iter()
            .any(|(hdr, _, _)| *hdr == trailers[0].0));
    }
}
