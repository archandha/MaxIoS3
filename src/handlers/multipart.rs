//! Request handlers for S3 multipart upload operations.
//! This file contains Axum handlers for initiating, uploading parts, and completing multipart uploads.
//! It also handles single-part PUT object requests by delegating to the appropriate storage logic.
//! All operations are protected by SigV4 authentication and bucket policy checks.

use super::validate_auth;
use crate::checksum::{
    self, Checksums, Hasher, MultipartChecksum, Wanted, CHECKSUM_ALGORITHMS, CHECKSUM_TYPE,
    COMPOSITE, FULL_OBJECT,
};
use crate::{AppState, MultipartPart, S3Error, S3ErrorCode, S3ObjectMetadata};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::sync::Arc;

/// Validate an x-amz-checksum-* value against the provided data.
/// Returns BadDigest if the checksum doesn't match.
pub(super) fn validate_amz_checksum(
    algo: &str,
    data: &[u8],
    expected_b64: &str,
) -> Result<(), S3Error> {
    let Some(mut hasher) = Hasher::new(algo) else {
        return Ok(());
    };
    hasher.update(data);
    let computed_b64 = hasher.finish_b64();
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

fn invalid_request(message: impl Into<String>) -> S3Error {
    S3Error::new(
        S3ErrorCode::InvalidRequest,
        message,
        StatusCode::BAD_REQUEST,
    )
}

/// Turns a storage failure into the S3 error the client can act on.
fn storage_error(e: anyhow::Error) -> S3Error {
    if e.is::<checksum::ChecksumMismatch>() {
        S3Error::new(
            S3ErrorCode::BadDigest,
            e.to_string(),
            StatusCode::BAD_REQUEST,
        )
    } else if e.to_string().contains("Checksum mismatch") {
        S3Error::new(
            S3ErrorCode::XAmzContentSHA256Mismatch,
            e.to_string(),
            StatusCode::BAD_REQUEST,
        )
    } else {
        S3Error::internal(e)
    }
}

/// The x-amz-checksum-* values sent as headers, as checksums to verify.
fn checksums_from_headers(headers: &axum::http::HeaderMap) -> Vec<Wanted> {
    CHECKSUM_ALGORITHMS
        .iter()
        .filter_map(|(hdr, algo, _)| {
            let value = headers.get(*hdr)?.to_str().ok()?;
            Some((*algo, Some(value.to_string())))
        })
        .collect()
}

/// The algorithm named by x-amz-checksum-algorithm, if the request has one.
///
/// An algorithm the server cannot compute is refused. Accepting it would leave
/// the client believing its data is protected by a checksum nobody stores.
fn requested_algorithm(headers: &axum::http::HeaderMap) -> Result<Option<&'static str>, S3Error> {
    let Some(name) = headers
        .get("x-amz-checksum-algorithm")
        .and_then(|h| h.to_str().ok())
    else {
        return Ok(None);
    };
    checksum::find_algorithm(name).map(Some).ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::InvalidArgument,
            format!("Checksum algorithm not supported: {name}"),
            StatusCode::BAD_REQUEST,
        )
    })
}

/// Where the choice made at CreateMultipartUpload is kept until completion.
/// The leading underscore marks metadata that is never sent as a header.
const UPLOAD_CHECKSUM_ALGORITHM: &str = "_s3_checksum_algorithm";
const UPLOAD_CHECKSUM_TYPE: &str = "_s3_checksum_type";

/// The checksum an upload was created with, if any.
fn upload_checksum(upload: &crate::MultipartUpload) -> Option<MultipartChecksum> {
    let metadata: HashMap<String, String> =
        serde_json::from_str(upload.metadata.as_deref()?).ok()?;
    let algo = checksum::find_algorithm(metadata.get(UPLOAD_CHECKSUM_ALGORITHM)?)?;
    let kind = metadata.get(UPLOAD_CHECKSUM_TYPE).map(String::as_str);
    MultipartChecksum::new(algo, kind).ok()
}

/// Adds the algorithm the upload was created with, so that every part gets the
/// checksum completion needs even if the client did not send it along.
fn want_upload_checksum(wanted: &mut Vec<Wanted>, upload: &crate::MultipartUpload) {
    if let Some(MultipartChecksum { algo, .. }) = upload_checksum(upload) {
        if !wanted.iter().any(|(a, _)| *a == algo) {
            wanted.push((algo, None));
        }
    }
}

/// The body of CompleteMultipartUpload. Each part is read as a plain map of
/// element name to text, so its checksums can be looked up in the table.
#[derive(serde::Deserialize)]
struct CompleteRequest {
    #[serde(rename = "Part", default)]
    parts: Vec<HashMap<String, String>>,
}

/// Picks the parts the client lists, in its order, from those uploaded.
///
/// The list used to be ignored and every uploaded part assembled, which put
/// abandoned parts into the object and left the ETags and checksums the client
/// sent for verification unread.
fn select_parts(body: &[u8], uploaded: &[MultipartPart]) -> Result<Vec<MultipartPart>, S3Error> {
    let malformed = || {
        S3Error::new(
            S3ErrorCode::MalformedXML,
            "The XML you provided was not well-formed or did not validate against our published schema",
            StatusCode::BAD_REQUEST,
        )
    };
    let text = std::str::from_utf8(body).map_err(|_| malformed())?;
    let request: CompleteRequest = quick_xml::de::from_str(text).map_err(|_| malformed())?;
    if request.parts.is_empty() {
        return Err(malformed());
    }

    let mut selected: Vec<MultipartPart> = Vec::with_capacity(request.parts.len());
    for listed in &request.parts {
        let number: u32 = listed
            .get("PartNumber")
            .and_then(|n| n.trim().parse().ok())
            .ok_or_else(malformed)?;
        if selected.last().is_some_and(|p| p.part_number >= number) {
            return Err(S3Error::new(
                S3ErrorCode::InvalidPartOrder,
                "The list of parts was not in ascending order. The parts list must be specified in order by part number.",
                StatusCode::BAD_REQUEST,
            ));
        }
        let invalid_part = |why: &str| {
            S3Error::new(
                S3ErrorCode::InvalidPart,
                format!("Part {number}: {why}"),
                StatusCode::BAD_REQUEST,
            )
        };
        let part = uploaded
            .iter()
            .find(|p| p.part_number == number)
            .ok_or_else(|| invalid_part("the part has not been uploaded."))?;
        if let Some(etag) = listed.get("ETag") {
            if etag.trim().trim_matches('"') != part.checksum {
                return Err(invalid_part("the ETag does not match the uploaded part."));
            }
        }
        let stored = part.checksum_map();
        for (hdr, _, element) in CHECKSUM_ALGORITHMS {
            match listed.get(*element).map(|v| v.trim()) {
                None | Some("") => {}
                Some(value) if stored.get(*hdr).is_some_and(|s| s == value) => {}
                Some(_) => {
                    return Err(invalid_part(&format!(
                        "{element} does not match the uploaded part."
                    )))
                }
            }
        }
        selected.push(part.clone());
    }
    Ok(selected)
}

/// Works out which object checksum to form at completion, and what the client
/// says it should be.
///
/// Normally the algorithm was chosen when the upload was created. A client
/// that names none there may still send a checksum with the completion.
fn completion_checksum(
    headers: &axum::http::HeaderMap,
    created_with: Option<MultipartChecksum>,
) -> Result<Option<(MultipartChecksum, Option<String>)>, S3Error> {
    let kind = headers.get(CHECKSUM_TYPE).and_then(|h| h.to_str().ok());
    let mut claimed = checksums_from_headers(headers);
    if claimed.len() > 1 {
        return Err(invalid_request(
            "Expecting a single x-amz-checksum- header.",
        ));
    }
    let claimed = claimed.pop();
    let spec = match (created_with, &claimed) {
        (Some(spec), _) => spec,
        (None, Some((algo, _))) => MultipartChecksum::new(algo, kind).map_err(invalid_request)?,
        (None, None) => return Ok(None),
    };
    if kind.is_some_and(|k| k != spec.kind) {
        return Err(invalid_request(format!(
            "The upload was created with checksum type {}.",
            spec.kind
        )));
    }
    if claimed.as_ref().is_some_and(|(algo, _)| *algo != spec.algo) {
        return Err(invalid_request(format!(
            "The upload was created with checksum algorithm {}.",
            spec.algo.to_uppercase()
        )));
    }
    Ok(Some((spec, claimed.and_then(|(_, value)| value))))
}

/// Composes the object checksum from the parts and compares it with the one
/// the client sent, which may or may not carry the `-<parts>` suffix.
fn composite_checksum(
    algo: &'static str,
    parts: &[MultipartPart],
    claimed: Option<&str>,
) -> Result<String, S3Error> {
    let sums: Vec<Checksums> = parts.iter().map(|p| p.checksum_map()).collect();
    let values: Option<Vec<&str>> = sums
        .iter()
        .map(|s| s.get(checksum::header_of(algo)).map(String::as_str))
        .collect();
    let value = values
        .and_then(|v| checksum::composite(algo, &v))
        .ok_or_else(|| {
            invalid_request(format!(
                "Not every part was uploaded with a {} checksum.",
                algo.to_uppercase()
            ))
        })?;
    let digest = value.split('-').next();
    if claimed.is_some_and(|c| c != value && Some(c) != digest) {
        return Err(storage_error(checksum::ChecksumMismatch(algo).into()));
    }
    Ok(value)
}

/// Adds x-amz-checksum-* headers to a response.
fn insert_checksum_headers(headers: &mut axum::http::HeaderMap, checksums: &Checksums) {
    for (name, value) in checksums {
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
}

/// Serializes a response and appends the checksum elements, whose names come
/// from the table and therefore cannot be fields of the struct.
fn xml_with_checksums<T: serde::Serialize>(
    response: &T,
    checksums: &Checksums,
) -> Result<String, S3Error> {
    let mut xml = quick_xml::se::to_string(response).map_err(S3Error::internal)?;
    let end = xml
        .rfind("</")
        .ok_or_else(|| S3Error::internal(anyhow::anyhow!("response without a closing tag")))?;
    xml.insert_str(end, &checksum::to_xml(checksums));
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
        xml
    ))
}

/// Where an object's tags are kept in its metadata, as a JSON object.
const OBJECT_TAGS: &str = "_s3_tags";

/// The metadata a request sets on an object: its x-amz-meta-* headers and the
/// standard content headers that GET and HEAD return.
pub(super) fn metadata_from_headers(headers: &axum::http::HeaderMap) -> HashMap<String, String> {
    let mut metadata: HashMap<String, String> = headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("x-amz-meta-"))
        .map(|(k, v)| (k.as_str().to_string(), super::header_text(v)))
        .collect();
    for hdr in [
        "content-language",
        "content-disposition",
        "cache-control",
        "expires",
    ] {
        if let Some(v) = headers.get(hdr) {
            metadata.insert(hdr.to_string(), super::header_text(v));
        }
    }
    // aws-chunked describes how the upload was framed. The framing is gone
    // once the body is stored, so a reader must not be told about it.
    if let Some(v) = headers
        .get("content-encoding")
        .and_then(|h| h.to_str().ok())
    {
        let encodings: Vec<&str> = v
            .split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("aws-chunked"))
            .collect();
        if !encodings.is_empty() {
            metadata.insert("content-encoding".to_string(), encodings.join(","));
        }
    }
    metadata
}

/// The storage class a request asks for, if any.
pub(super) fn validate_storage_class(
    headers: &axum::http::HeaderMap,
) -> Result<Option<String>, S3Error> {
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
    match headers
        .get("x-amz-storage-class")
        .and_then(|h| h.to_str().ok())
    {
        Some(sc) if !VALID_STORAGE_CLASSES.contains(&sc) => Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            format!("Invalid storage class: {}", sc),
            StatusCode::BAD_REQUEST,
        )),
        sc => Ok(sc.map(str::to_string)),
    }
}

/// The x-amz-tagging header, URL-encoded key=value pairs, in stored form.
fn tags_from_header(headers: &axum::http::HeaderMap) -> Option<String> {
    let tagging = headers.get("x-amz-tagging")?.to_str().ok()?;
    let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().to_string();
    let tags: HashMap<String, String> = tagging
        .split('&')
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(k, v)| (decode(k), decode(v)))
        .filter(|(k, _)| !k.is_empty())
        .collect();
    serde_json::to_string(&tags).ok()
}

/// Reads a COPY/REPLACE directive; true means REPLACE. COPY is the default.
fn is_replace(headers: &axum::http::HeaderMap, name: &str) -> Result<bool, S3Error> {
    match headers.get(name).map(|v| v.to_str().unwrap_or("")) {
        None | Some("COPY") => Ok(false),
        Some("REPLACE") => Ok(true),
        Some(other) => Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            format!("Unknown {name}: {other}"),
            StatusCode::BAD_REQUEST,
        )),
    }
}

/// Works out the metadata and content type of a copy from the source's and
/// what the request replaces.
///
/// Metadata and tags have a directive each. Checksums follow neither: they
/// describe the content, which a copy does not change.
fn copied_metadata(
    headers: &axum::http::HeaderMap,
    source: &S3ObjectMetadata,
) -> Result<(HashMap<String, String>, String), S3Error> {
    let mut metadata: HashMap<String, String> = source
        .metadata
        .as_deref()
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default();
    // The copy is one object, however the source was uploaded.
    metadata.remove("_s3_parts");

    let mut content_type = source.content_type.clone();
    if is_replace(headers, "x-amz-metadata-directive")? {
        metadata.retain(|k, _| k.starts_with('_') || k.starts_with("x-amz-checksum-"));
        metadata.extend(metadata_from_headers(headers));
        content_type = headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
    }
    if is_replace(headers, "x-amz-tagging-directive")? {
        metadata.remove(OBJECT_TAGS);
        if let Some(tags) = tags_from_header(headers) {
            metadata.insert(OBJECT_TAGS.to_string(), tags);
        }
    }
    Ok((metadata, content_type))
}

/// Reads the files of a Snowball upload: a tar archive, plain or compressed
/// with gzip or framed Snappy. MinIO's clients use the latter.
fn unpack_snowball(archive: &[u8]) -> std::io::Result<Vec<(String, bytes::Bytes)>> {
    use std::io::Read;
    const GZIP: &[u8] = &[0x1f, 0x8b];
    const FRAMED_SNAPPY: &[u8] = b"\xff\x06\x00\x00sNaPpY";

    let tar: Box<dyn Read + '_> = if archive.starts_with(GZIP) {
        Box::new(flate2::read::GzDecoder::new(archive))
    } else if archive.starts_with(FRAMED_SNAPPY) {
        Box::new(snap::read::FrameDecoder::new(archive))
    } else {
        Box::new(archive)
    };

    let mut files = Vec::new();
    for entry in tar::Archive::new(tar).entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        let key = path.trim_start_matches("./");
        if key.is_empty() {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        files.push((key.to_string(), data.into()));
    }
    Ok(files)
}

/// The object a copy reads from, once the request is known to be allowed to.
struct CopySource {
    bucket: String,
    key: String,
    meta: S3ObjectMetadata,
}

/// Resolves x-amz-copy-source for CopyObject and UploadPartCopy.
///
/// The policy check the handlers run covers the destination. The source is a
/// second object, and reading it needs permission of its own: without that
/// check, anyone denied GetObject could copy the object somewhere they may read.
async fn resolve_copy_source(
    state: &AppState,
    params: &crate::SigV4Params,
    copy_source: &str,
    headers: &axum::http::HeaderMap,
) -> Result<CopySource, S3Error> {
    // Format: /bucket/key or bucket/key, potentially with ?versionId=...
    let path = copy_source.trim_start_matches('/');
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    let (bucket, key) = path.split_once('/').ok_or_else(|| {
        S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Invalid copy source",
            StatusCode::BAD_REQUEST,
        )
    })?;
    let key = percent_decode_str(key).decode_utf8_lossy().to_string();

    super::validate_names(bucket, Some(&key))?;
    super::validate_policy(state, params, "GET", bucket, Some(&key)).await?;

    let meta = state
        .bucket_meta
        .get_object(bucket, &key)
        .await?
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::NoSuchKey,
                "Source object not found",
                StatusCode::NOT_FOUND,
            )
        })?;
    check_copy_conditions(headers, &meta)?;
    Ok(CopySource {
        bucket: bucket.to_string(),
        key,
        meta,
    })
}

/// Evaluates the x-amz-copy-source-if-* headers against the source object.
fn check_copy_conditions(
    headers: &axum::http::HeaderMap,
    source: &S3ObjectMetadata,
) -> Result<(), S3Error> {
    let header = |name: &str| headers.get(name).and_then(|h| h.to_str().ok());
    let date = |name: &str| super::date_header(headers, name);
    let etag = source.checksum.trim_matches('"');
    let modified = source.created_at.timestamp();

    let holds = header("x-amz-copy-source-if-match").is_none_or(|v| v.trim_matches('"') == etag)
        && header("x-amz-copy-source-if-none-match").is_none_or(|v| v.trim_matches('"') != etag)
        && date("x-amz-copy-source-if-unmodified-since").is_none_or(|d| modified <= d)
        && date("x-amz-copy-source-if-modified-since").is_none_or(|d| modified > d);
    if holds {
        Ok(())
    } else {
        Err(S3Error::new(
            S3ErrorCode::PreconditionFailed,
            "At least one of the preconditions you specified did not hold",
            StatusCode::PRECONDITION_FAILED,
        ))
    }
}

/// Parses x-amz-copy-source-range, `bytes=first-last` with both ends inclusive.
///
/// Stricter than Range on a GET, as in S3: both ends are required and must lie
/// within the source. Clamping would silently make a shorter part than asked.
fn parse_copy_range(value: &str, size: u64) -> Result<(u64, u64), S3Error> {
    let invalid = |message: String| {
        S3Error::new(
            S3ErrorCode::InvalidArgument,
            message,
            StatusCode::BAD_REQUEST,
        )
    };
    let (first, last) = value
        .trim()
        .strip_prefix("bytes=")
        .and_then(|r| r.split_once('-'))
        .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
        .filter(|(first, last)| first <= last)
        .ok_or_else(|| {
            invalid(
                "The x-amz-copy-source-range value must be of the form bytes=first-last where first and last are the zero-based offsets of the first and last bytes to copy".into(),
            )
        })?;
    if last >= size {
        return Err(invalid(format!(
            "Range specified is not valid for source object of size: {size}"
        )));
    }
    Ok((first, last))
}

/// Decodes a Content-MD5 header into the form the checksum code compares.
fn content_md5(headers: &axum::http::HeaderMap) -> Result<Option<String>, S3Error> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let Some(value) = headers.get("content-md5").and_then(|h| h.to_str().ok()) else {
        return Ok(None);
    };
    match BASE64.decode(value.trim()) {
        Ok(raw) if raw.len() == 16 => Ok(Some(BASE64.encode(raw))),
        _ => Err(S3Error::new(
            S3ErrorCode::InvalidDigest,
            "The Content-MD5 you specified is not valid.",
            StatusCode::BAD_REQUEST,
        )),
    }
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
#[cfg(test)]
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
    let (params, signed_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;
    super::validate_policy(&state, &params, method.as_str(), &bucket, Some(&key)).await?;

    let body_bytes = super::read_signed_body(body, 1024 * 1024, &signed_hash).await?;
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
    let _guard = state.key_locks.lock(&bucket, &key).await;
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
    super::reject_sub_resource_strictly(&all_query)?;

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
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|n| (1..=10_000).contains(n));

    // Half an UploadPart is an error. Taken for a PutObject, it would replace
    // the finished object with a single part.
    if (query_map.contains_key("uploadId") || query_map.contains_key("partNumber"))
        && (upload_id.is_none() || part_number.is_none())
    {
        return Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "UploadPart needs an uploadId and a partNumber between 1 and 10000.",
            StatusCode::BAD_REQUEST,
        ));
    }

    if let (Some(upload_id), Some(part_number)) = (upload_id, part_number) {
        let upload = super::find_upload(&state, upload_id, &bucket, &key).await?;

        // Check for UploadPartCopy: uploadId + partNumber + x-amz-copy-source
        if let Some(copy_source) = headers.get("x-amz-copy-source").map(super::header_text) {
            tracing::info!(upload_id = %upload_id, part = part_number, source = %copy_source, "Upload Part Copy");

            let source = resolve_copy_source(&state, &params, &copy_source, &headers).await?;
            let range = match headers.get("x-amz-copy-source-range") {
                Some(value) => {
                    let size = state
                        .storage
                        .size(&source.bucket, &source.key)
                        .await
                        .map_err(S3Error::internal)?;
                    Some(parse_copy_range(value.to_str().unwrap_or(""), size)?)
                }
                None => None,
            };

            let mut wanted = Vec::new();
            want_upload_checksum(&mut wanted, &upload);
            let (size, md5, checksums) = state
                .storage
                .copy_to_part(
                    &source.bucket,
                    &source.key,
                    range,
                    upload_id,
                    part_number,
                    &wanted,
                )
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
                        checksums: serde_json::to_string(&checksums).ok(),
                    },
                )
                .await?;

            let now = chrono::Utc::now();
            let response = CopyPartResponse {
                last_modified: now.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
                etag: format!("\"{}\"", md5),
            };
            let xml = xml_with_checksums(&response, &checksums)?;

            return Ok((
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/xml")],
                xml,
            )
                .into_response());
        }

        tracing::info!(upload_id = %upload_id, part = part_number, "Upload Part (Streaming)");
        let mut wanted = checksums_from_headers(&headers);
        let (body, payload_hash) = if is_aws_chunked(&expected_payload_hash, &headers) {
            let raw = axum::body::to_bytes(body, usize::MAX)
                .await
                .map_err(S3Error::internal)?;
            let (decoded, trailers) =
                decode_aws_chunked_with_trailers(&raw).map_err(S3Error::internal)?;
            for (name, value) in trailers {
                if let Some((_, algo, _)) =
                    CHECKSUM_ALGORITHMS.iter().find(|(hdr, _, _)| *hdr == name)
                {
                    wanted.push((*algo, Some(value)));
                }
            }
            (axum::body::Body::from(decoded), "UNSIGNED-PAYLOAD")
        } else {
            (body, expected_payload_hash.as_str())
        };
        want_upload_checksum(&mut wanted, &upload);

        // Content-MD5 is checked like any other checksum, but it is not one of
        // the x-amz-checksum-* values and is not stored or echoed as such.
        let md5_is_checksum = wanted.iter().any(|(algo, _)| *algo == "md5");
        if let Some(value) = content_md5(&headers)? {
            wanted.push(("md5", Some(value)));
        }

        let (size, md5, mut checksums) = state
            .storage
            .put_part(upload_id, part_number, body, payload_hash, &wanted)
            .await
            .map_err(storage_error)?;
        if !md5_is_checksum {
            checksums.remove(checksum::header_of("md5"));
        }

        state
            .multipart_meta
            .save_part(
                upload_id,
                MultipartPart {
                    part_number,
                    size,
                    checksum: md5.clone(),
                    checksums: serde_json::to_string(&checksums).ok(),
                },
            )
            .await?;

        let mut resp_headers = axum::http::HeaderMap::new();
        resp_headers.insert(
            axum::http::header::ETAG,
            format!("\"{}\"", md5).parse().map_err(S3Error::internal)?,
        );
        insert_checksum_headers(&mut resp_headers, &checksums);
        Ok((StatusCode::OK, resp_headers).into_response())
    } else if let Some(copy_source) = headers.get("x-amz-copy-source").map(super::header_text) {
        tracing::info!(bucket = %bucket, key = %key, source = %copy_source, "Copy Object");

        // Taken before the source is read, which may be this very object.
        let _guard = super::lock_for_write(&state, &headers, &bucket, &key).await?;
        let source = resolve_copy_source(&state, &params, &copy_source, &headers).await?;
        let src_meta = source.meta;

        let (mut metadata, content_type) = copied_metadata(&headers, &src_meta)?;

        // Without parts, the checksum has to cover the whole object. A
        // composite value is therefore replaced by one that is computed here.
        let composite = metadata.get(CHECKSUM_TYPE).is_some_and(|t| t == COMPOSITE);
        let wanted: Vec<Wanted> = match requested_algorithm(&headers)? {
            Some(algo) => vec![(algo, None)],
            None => CHECKSUM_ALGORITHMS
                .iter()
                .filter(|(hdr, _, _)| composite && metadata.contains_key(*hdr))
                .map(|(_, algo, _)| (*algo, None))
                .collect(),
        };
        let computed = state
            .storage
            .copy(&source.bucket, &source.key, &bucket, &key, &wanted)
            .await?;
        if !computed.is_empty() {
            for (hdr, _, _) in CHECKSUM_ALGORITHMS {
                metadata.remove(*hdr);
            }
            metadata.extend(computed);
            metadata.insert(CHECKSUM_TYPE.to_string(), FULL_OBJECT.to_string());
        }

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
                content_type,
                checksum: src_meta.checksum.clone(),
                metadata: serde_json::to_string(&metadata).ok(),
                storage_class,
                created_at: now,
            })
            .await?;

        let response = CopyObjectResponse {
            last_modified: now.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
            etag: format!("\"{}\"", src_meta.checksum),
        };
        let xml = xml_with_checksums(&response, &metadata)?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            xml,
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
            let mut archive = axum::body::to_bytes(body, usize::MAX)
                .await
                .map_err(S3Error::internal)?;
            let mut checksums = checksums_from_headers(&headers);
            if is_aws_chunked(&expected_payload_hash, &headers) {
                let (decoded, trailers) =
                    decode_aws_chunked_with_trailers(&archive).map_err(S3Error::internal)?;
                archive = decoded.into();
                for (_, algo, _) in CHECKSUM_ALGORITHMS {
                    let hdr = checksum::header_of(algo);
                    if let Some((_, value)) = trailers.iter().find(|(name, _)| name == hdr) {
                        checksums.push((*algo, Some(value.clone())));
                    }
                }
            } else {
                super::check_signed_body(&expected_payload_hash, &archive)?;
            }
            for (algo, expected) in &checksums {
                validate_amz_checksum(algo, &archive, expected.as_deref().unwrap_or_default())?;
            }
            // S3 clients expect an ETag for any PutObject, and some fail
            // without one. It is that of the archive.
            let etag = {
                use md5::Digest;
                format!("\"{}\"", hex::encode(md5::Md5::digest(&archive)))
            };

            // tar::Archive is not Send, so it is read on a blocking thread.
            let extracted = tokio::task::spawn_blocking(move || unpack_snowball(&archive))
                .await
                .map_err(S3Error::internal)?
                .map_err(|e| {
                    // The error quotes raw bytes of the archive, which would
                    // make the XML of the response invalid.
                    tracing::warn!(error = ?e, "Snowball archive could not be unpacked");
                    invalid_request("The archive could not be unpacked.")
                })?;
            // Checked for all of them first: a bad name must not leave half of
            // the archive behind.
            for (entry_key, _) in &extracted {
                super::validate_names(&bucket, Some(entry_key))?;
                super::validate_policy(&state, &params, "PUT", &bucket, Some(entry_key)).await?;
            }

            for (entry_key, data_bytes) in extracted {
                let _guard = state.key_locks.lock(&bucket, &entry_key).await;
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

            Ok((StatusCode::OK, [(axum::http::header::ETAG, etag)]).into_response())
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

            let staged = if is_aws_chunked(&expected_payload_hash, &headers) {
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
                    .stage(decoded.into(), "UNSIGNED-PAYLOAD")
                    .await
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
                    .stage(data.into(), &expected_payload_hash)
                    .await
            } else {
                state.storage.stage(body, &expected_payload_hash).await
            }
            .map_err(storage_error)?;
            let md5 = staged.md5.clone();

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

            let mut metadata = metadata_from_headers(&headers);
            // Store the checksums so GET, HEAD and GetObjectAttributes can
            // return them. provided_checksums already holds whatever arrived,
            // header or trailer, so a trailing checksum is kept too.
            for (hdr, _, value) in &provided_checksums {
                metadata.insert(hdr.to_string(), value.clone());
            }
            // S3 reports whether the checksum covers the whole object or is
            // composed from part checksums. A single PUT is always the former.
            if !provided_checksums.is_empty() {
                metadata.insert(CHECKSUM_TYPE.to_string(), FULL_OBJECT.to_string());
            }
            if let Some(tags) = tags_from_header(&headers) {
                metadata.insert(OBJECT_TAGS.to_string(), tags);
            }
            let metadata_json = serde_json::to_string(&metadata).ok();

            let storage_class = validate_storage_class(&headers)?;

            // Everything that can refuse the request has to come before this:
            // from here on the existing object is replaced.
            let size = staged.size;
            let _guard = super::lock_for_write(&state, &headers, &bucket, &key).await?;
            state
                .storage
                .commit(staged, &bucket, &key)
                .await
                .map_err(S3Error::internal)?;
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
            if !provided_checksums.is_empty() {
                resp_headers.insert(
                    CHECKSUM_TYPE,
                    axum::http::HeaderValue::from_static(FULL_OBJECT),
                );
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
}

/// Handler for GET ListParts
pub async fn list_parts_handler(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    super::validate_names(&bucket, Some(&key))?;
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

    let upload = super::find_upload(&state, upload_id, &bucket, &key).await?;

    let mut parts = upload.parts.clone();
    parts.sort_by_key(|p| p.part_number);

    let mut details = String::new();
    if let Some(spec) = upload_checksum(&upload) {
        details.push_str(&format!(
            "<ChecksumAlgorithm>{}</ChecksumAlgorithm><ChecksumType>{}</ChecksumType>",
            spec.algo.to_uppercase(),
            spec.kind
        ));
    }
    for part in &parts {
        details.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>&quot;{}&quot;</ETag><Size>{}</Size>{}</Part>",
            part.part_number,
            super::xml_escape(&part.checksum),
            part.size,
            checksum::to_xml(&part.checksum_map())
        ));
    }

    let response = ListPartsResponse {
        bucket: bucket.clone(),
        key: key.clone(),
        upload_id: upload_id.clone(),
    };
    let mut xml = quick_xml::se::to_string(&response).map_err(S3Error::internal)?;
    let end = xml
        .rfind("</")
        .ok_or_else(|| S3Error::internal(anyhow::anyhow!("response without a closing tag")))?;
    xml.insert_str(end, &details);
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
    // Only ASCII: other letters may change their length, and the positions found
    // here are used in the original text.
    let upper = expr.to_ascii_uppercase();
    let where_start = match upper.find(" WHERE ") {
        Some(i) => i + 7,
        None => return conditions,
    };
    let clause = &expr[where_start..];
    // Split on " AND " case-insensitively
    let upper_clause = clause.to_ascii_uppercase();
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

/// The text between SELECT and FROM, or nothing if this is no SELECT.
fn select_columns(expression: &str) -> Option<&str> {
    let (select, rest) = expression.split_at_checked("SELECT ".len())?;
    if !select.eq_ignore_ascii_case("SELECT ") {
        return None;
    }
    let end = rest.to_ascii_uppercase().find(" FROM ");
    let columns = rest[..end.unwrap_or(rest.len())].trim();
    (!columns.is_empty()).then_some(columns)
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
    let columns = select_columns(expression).unwrap_or_default();
    let select_all = columns == "*";
    let select_cols: Vec<String> = if !select_all {
        columns.split(',').filter_map(extract_col_name).collect()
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
    signed_hash: &str,
) -> Result<impl IntoResponse, S3Error> {
    // Parse request XML
    let body_bytes = super::read_signed_body(body, 1024 * 1024, signed_hash).await?;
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
    if select_columns(&expression).is_none() {
        return Err(S3Error::new(
            S3ErrorCode::ParseSelectFailure,
            "The expression must be a SELECT statement",
            StatusCode::BAD_REQUEST,
        ));
    }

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
    let (params, signed_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        payload_hash,
    )
    .await?;

    // S3 Select reads the object, although it is a POST.
    let method = if super::is_select(&all_query) {
        axum::http::Method::GET
    } else {
        method
    };
    super::validate_policy(&state, &params, method.as_str(), &bucket, Some(&key)).await?;

    // 2. Proceed with Logic
    if query_map.contains_key("uploads") {
        let mut metadata = metadata_from_headers(&headers);
        let checksum_type = headers.get(CHECKSUM_TYPE).and_then(|h| h.to_str().ok());
        let checksum_spec = match (requested_algorithm(&headers)?, checksum_type) {
            (Some(algo), kind) => {
                Some(MultipartChecksum::new(algo, kind).map_err(invalid_request)?)
            }
            (None, Some(_)) => {
                return Err(invalid_request(
                    "x-amz-checksum-type requires x-amz-checksum-algorithm.",
                ))
            }
            (None, None) => None,
        };
        if let Some(spec) = checksum_spec {
            metadata.insert(UPLOAD_CHECKSUM_ALGORITHM.to_string(), spec.algo.to_string());
            metadata.insert(UPLOAD_CHECKSUM_TYPE.to_string(), spec.kind.to_string());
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
        let mut resp_headers = axum::http::HeaderMap::new();
        resp_headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/xml"),
        );
        if let Some(spec) = checksum_spec {
            resp_headers.insert(
                "x-amz-checksum-algorithm",
                spec.algo
                    .to_uppercase()
                    .parse()
                    .map_err(S3Error::internal)?,
            );
            resp_headers.insert(
                CHECKSUM_TYPE,
                axum::http::HeaderValue::from_static(spec.kind),
            );
        }
        Ok((
            StatusCode::OK,
            resp_headers,
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
        )
            .into_response())
    } else if let Some(upload_id) = query_map.get("uploadId") {
        tracing::info!(upload_id = %upload_id, "Completing Multipart Upload");
        let upload = super::find_upload(&state, upload_id, &bucket, &key).await?;

        // 10,000 parts, each with an ETag and a checksum, stay well below this.
        const MAX_COMPLETE_BODY: usize = 16 * 1024 * 1024;
        let request_body = super::read_signed_body(body, MAX_COMPLETE_BODY, &signed_hash).await?;
        let parts = select_parts(&request_body, &upload.parts)?;

        // Check part sizes: all parts except the last must be >= 5MB
        const MIN_PART_SIZE: u64 = 5 * 1024 * 1024; // 5MB
        if parts.len() > 1 {
            for part in &parts[..parts.len() - 1] {
                if part.size < MIN_PART_SIZE {
                    return Err(S3Error::new(
                        S3ErrorCode::EntityTooSmall,
                        "Your proposed upload is smaller than the minimum allowed object size.",
                        StatusCode::BAD_REQUEST,
                    ));
                }
            }
        }

        // A composite checksum is known, and refused if wrong, before any data
        // is moved. A full-object one is computed while the parts are joined.
        let mut object_checksums = Checksums::new();
        let mut wanted: Vec<Wanted> = Vec::new();
        let checksum_spec = completion_checksum(&headers, upload_checksum(&upload))?;
        if let Some((spec, claimed)) = &checksum_spec {
            if spec.kind == COMPOSITE {
                let value = composite_checksum(spec.algo, &parts, claimed.as_deref())?;
                object_checksums.insert(checksum::header_of(spec.algo).to_string(), value);
            } else {
                wanted.push((spec.algo, claimed.clone()));
            }
        }

        let _guard = super::lock_for_write(&state, &headers, &bucket, &key).await?;
        let part_numbers: Vec<u32> = parts.iter().map(|p| p.part_number).collect();
        tracing::info!(upload_id = %upload_id, parts = ?part_numbers, "Assembling parts");
        let (total_size, computed) = state
            .storage
            .assemble(upload_id, &bucket, &key, part_numbers, &wanted)
            .await
            .map_err(storage_error)?;
        object_checksums.extend(computed);
        if let Some((spec, _)) = &checksum_spec {
            object_checksums.insert(CHECKSUM_TYPE.to_string(), spec.kind.to_string());
        }

        // S3 multipart ETag = MD5(concat of each part's MD5 bytes) + "-" + part_count
        let etag = {
            use md5::{Digest as Md5Digest, Md5};
            let mut combined = Vec::with_capacity(parts.len() * 16);
            for part in &parts {
                if let Ok(bytes) = hex::decode(&part.checksum) {
                    combined.extend_from_slice(&bytes);
                }
            }
            let md5_hex = hex::encode(Md5::digest(&combined));
            format!("{}-{}", md5_hex, parts.len())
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
            let parts_json = serde_json::to_string(&parts.iter().map(|p| {
                serde_json::json!({"part_number": p.part_number, "size": p.size, "checksum": p.checksum, "checksums": p.checksum_map()})
            }).collect::<Vec<_>>()).unwrap_or_default();
            object_metadata.insert("_s3_parts".to_string(), parts_json);
        }
        object_metadata.remove(UPLOAD_CHECKSUM_ALGORITHM);
        object_metadata.remove(UPLOAD_CHECKSUM_TYPE);
        object_metadata.extend(object_checksums.clone());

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

        let xml = xml_with_checksums(&response, &object_checksums)?;
        Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response())
    } else if super::is_select(&all_query) {
        tracing::info!(bucket = %bucket, key = %key, "Select Object Content");
        select_object_content(bucket, key, state, headers, body, &signed_hash)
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
    /// Regression: the first seven bytes were skipped unseen, and positions of
    /// the upper-case text were used in the original, where `ß` is shorter.
    #[test]
    fn no_expression_makes_the_parser_panic() {
        for text in [
            "",
            "SELECT",
            "SELECT ",
            "SELECT  FROM x",
            "DELETE FROM x",
            "ääääää",
            "SELECTß*",
        ] {
            assert!(super::select_columns(text).is_none(), "{text:?}");
        }
        for text in [
            "select ß, ßß, a from x where ß = 'ß' and a = 'ßß'",
            "SELECT ŉ FROM ŉ WHERE ŉ AND ",
            "",
            "é",
        ] {
            super::process_csv_select("a,ß\n1,2\n", text, "USE", "", "", "", "");
        }
        assert_eq!(super::select_columns("Select * From x"), Some("*"));
        let sum = super::process_csv_select(
            "ß,a\nß,1\nx,2\n",
            "SELECT a FROM s WHERE ß = 'ß'",
            "USE",
            "",
            "",
            "",
            "",
        );
        assert_eq!(sum, b"1\n");
    }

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
            // From the Go packages cespare/xxhash and zeebo/xxh3.
            ("xxhash64", "RatnNLIeaWg="),
            ("xxhash3", "1Eex6kDmmIs="),
            ("xxhash128", "340J6T+HSQCpm4d1zBW2xw=="),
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
            "x-amz-checksum-xxhash64",
            "x-amz-checksum-xxhash3",
            "x-amz-checksum-xxhash128",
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

#[cfg(test)]
mod completion_tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn part(number: u32, etag: &str, crc32: &str) -> MultipartPart {
        MultipartPart {
            part_number: number,
            checksum: etag.to_string(),
            size: 1,
            checksums: Some(format!(r#"{{"x-amz-checksum-crc32":"{crc32}"}}"#)),
        }
    }

    fn uploaded() -> Vec<MultipartPart> {
        // Out of order, as a database may return them.
        vec![
            part(2, "bbb", "AAAAAg=="),
            part(1, "aaa", "AAAAAQ=="),
            part(3, "ccc", "AAAAAw=="),
        ]
    }

    fn code<T: std::fmt::Debug>(result: Result<T, S3Error>) -> String {
        match result.unwrap_err() {
            S3Error::S3(code, _, _) => format!("{code:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_the_listed_parts_are_selected() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
              <Part><ETag>&quot;aaa&quot;</ETag><PartNumber>1</PartNumber>
                <ChecksumCRC32>AAAAAQ==</ChecksumCRC32><ChecksumSHA1></ChecksumSHA1></Part>
              <Part><PartNumber>3</PartNumber><ETag>"ccc"</ETag></Part>
            </CompleteMultipartUpload>"#;
        let parts = select_parts(xml.as_bytes(), &uploaded()).unwrap();
        let numbers: Vec<u32> = parts.iter().map(|p| p.part_number).collect();
        assert_eq!(numbers, [1, 3]);
    }

    #[test]
    fn a_list_that_does_not_match_the_upload_is_refused() {
        let complete = |inner: &str| {
            let xml = format!("<CompleteMultipartUpload>{inner}</CompleteMultipartUpload>");
            code(select_parts(xml.as_bytes(), &uploaded()))
        };
        let p = |n: u32, rest: &str| format!("<Part><PartNumber>{n}</PartNumber>{rest}</Part>");

        assert_eq!(complete(&p(4, "")), "InvalidPart");
        assert_eq!(complete(&p(1, "<ETag>bbb</ETag>")), "InvalidPart");
        assert_eq!(
            complete(&p(1, "<ChecksumCRC32>AAAAAg==</ChecksumCRC32>")),
            "InvalidPart"
        );
        // A checksum the part was never uploaded with cannot be confirmed.
        assert_eq!(
            complete(&p(1, "<ChecksumSHA1>x</ChecksumSHA1>")),
            "InvalidPart"
        );
        assert_eq!(complete(&(p(2, "") + &p(1, ""))), "InvalidPartOrder");
        assert_eq!(complete(&(p(1, "") + &p(1, ""))), "InvalidPartOrder");
        assert_eq!(complete(""), "MalformedXML");
        assert_eq!(code(select_parts(b"", &uploaded())), "MalformedXML");
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), HeaderValue::from_static(v)))
            .collect()
    }

    #[test]
    fn completion_uses_the_checksum_the_upload_was_created_with() {
        let spec = MultipartChecksum::new("crc32", None).unwrap();
        assert_eq!(
            completion_checksum(&headers(&[]), Some(spec)).unwrap(),
            Some((spec, None))
        );
        assert_eq!(completion_checksum(&headers(&[]), None).unwrap(), None);
        for wrong in [
            headers(&[(CHECKSUM_TYPE, FULL_OBJECT)]),
            headers(&[("x-amz-checksum-sha1", "x")]),
            headers(&[("x-amz-checksum-sha1", "x"), ("x-amz-checksum-crc32", "x")]),
        ] {
            assert_eq!(
                code(completion_checksum(&wrong, Some(spec))),
                "InvalidRequest"
            );
        }
    }

    #[test]
    fn a_composite_is_compared_with_or_without_its_suffix() {
        let mut parts = uploaded();
        parts.sort_by_key(|p| p.part_number);
        let value = composite_checksum("crc32", &parts, None).unwrap();
        let (digest, suffix) = value.split_once('-').unwrap();
        assert_eq!(suffix, "3");
        assert!(composite_checksum("crc32", &parts, Some(&value)).is_ok());
        assert!(composite_checksum("crc32", &parts, Some(digest)).is_ok());
        for wrong in ["AAAAAA==", &format!("{digest}-2")] {
            assert_eq!(
                code(composite_checksum("crc32", &parts, Some(wrong))),
                "BadDigest"
            );
        }
        assert_eq!(
            code(composite_checksum("sha1", &parts, None)),
            "InvalidRequest"
        );
    }

    #[test]
    fn an_algorithm_the_server_cannot_compute_is_refused() {
        let ask = |name| requested_algorithm(&headers(&[("x-amz-checksum-algorithm", name)]));
        assert_eq!(ask("CRC64NVME").unwrap(), Some("crc64nvme"));
        assert_eq!(code(ask("BLAKE3")), "InvalidArgument");
    }
}

#[cfg(test)]
mod copy_source_tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn a_copy_range_must_be_complete_and_inside_the_source() {
        assert_eq!(parse_copy_range("bytes=0-9", 10).unwrap(), (0, 9));
        assert_eq!(parse_copy_range("bytes=4-4", 10).unwrap(), (4, 4));
        for bad in [
            "bytes=0-10",
            "bytes=5-4",
            "bytes=5-",
            "bytes=-5",
            "bytes=a-b",
            "0-5",
            "",
            "bytes=0-1,3-4",
            "bytes=0-99999999999999999999999",
        ] {
            assert!(parse_copy_range(bad, 10).is_err(), "{bad:?}");
        }
        assert!(parse_copy_range("bytes=0-0", 0).is_err());
    }

    #[test]
    fn copy_conditions_compare_etag_and_whole_seconds() {
        let source = S3ObjectMetadata {
            bucket: "b".into(),
            key: "k".into(),
            size: 1,
            content_type: String::new(),
            checksum: "abc".into(),
            metadata: None,
            storage_class: None,
            created_at: "2026-12-26T10:00:00.750Z".parse().unwrap(),
        };
        let holds = |name: &'static str, value: &str| {
            let mut h = HeaderMap::new();
            h.insert(name, value.parse().unwrap());
            check_copy_conditions(&h, &source).is_ok()
        };
        let same = "Sat, 26 Dec 2026 10:00:00 GMT";
        let before = "Sat, 26 Dec 2026 09:59:59 GMT";
        assert!(holds("x-amz-copy-source-if-match", "\"abc\""));
        assert!(!holds("x-amz-copy-source-if-match", "abd"));
        assert!(!holds("x-amz-copy-source-if-none-match", "abc"));
        assert!(holds("x-amz-copy-source-if-unmodified-since", same));
        assert!(!holds("x-amz-copy-source-if-unmodified-since", before));
        assert!(!holds("x-amz-copy-source-if-modified-since", same));
        assert!(holds("x-amz-copy-source-if-modified-since", before));
    }

    fn request(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
            .collect()
    }

    #[test]
    fn directives_replace_metadata_and_tags_independently() {
        let source = S3ObjectMetadata {
            bucket: "b".into(),
            key: "k".into(),
            size: 1,
            content_type: "text/plain".into(),
            checksum: "abc".into(),
            metadata: Some(
                r#"{"x-amz-meta-old":"1","cache-control":"no-cache","_s3_tags":"{}","_s3_parts":"[]",
                    "x-amz-checksum-crc32":"DUoRhQ==","x-amz-checksum-type":"FULL_OBJECT"}"#
                    .into(),
            ),
            storage_class: None,
            created_at: chrono::Utc::now(),
        };
        let keys = |m: &HashMap<String, String>| {
            let mut k: Vec<_> = m.keys().cloned().collect();
            k.sort();
            k.join(" ")
        };

        // New values without a directive are ignored, as in S3.
        let headers = request(&[("x-amz-meta-new", "2"), ("content-type", "text/html")]);
        let (m, content_type) = copied_metadata(&headers, &source).unwrap();
        assert_eq!(content_type, "text/plain");
        assert_eq!(
            keys(&m),
            "_s3_tags cache-control x-amz-checksum-crc32 x-amz-checksum-type x-amz-meta-old"
        );

        let headers = request(&[
            ("x-amz-metadata-directive", "REPLACE"),
            ("x-amz-meta-new", "2"),
        ]);
        let (m, content_type) = copied_metadata(&headers, &source).unwrap();
        assert_eq!(content_type, "application/octet-stream");
        assert_eq!(
            keys(&m),
            "_s3_tags x-amz-checksum-crc32 x-amz-checksum-type x-amz-meta-new"
        );

        let headers = request(&[
            ("x-amz-tagging-directive", "REPLACE"),
            ("x-amz-tagging", "a%20b=c%26d&e"),
        ]);
        let (m, _) = copied_metadata(&headers, &source).unwrap();
        assert_eq!(m["x-amz-meta-old"], "1");
        let tags: HashMap<String, String> = serde_json::from_str(&m[OBJECT_TAGS]).unwrap();
        assert_eq!((tags["a b"].as_str(), tags["e"].as_str()), ("c&d", ""));

        let bad = request(&[("x-amz-metadata-directive", "replace")]);
        assert!(copied_metadata(&bad, &source).is_err());
    }

    #[test]
    fn the_transfer_framing_is_not_stored_as_content_encoding() {
        let stored = |v| {
            metadata_from_headers(&request(&[("content-encoding", v)])).remove("content-encoding")
        };
        assert_eq!(stored("aws-chunked"), None);
        assert_eq!(stored("aws-chunked, gzip").as_deref(), Some("gzip"));
        assert_eq!(stored("gzip,aws-chunked").as_deref(), Some("gzip"));
        assert_eq!(stored("gzip").as_deref(), Some("gzip"));
    }
}

#[cfg(test)]
mod snowball_tests {
    use super::*;
    use std::io::Write;

    fn tar() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in [("./a.txt", "first"), ("dir/b.txt", "second")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, data.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn archives_are_unpacked_plain_and_compressed() {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gzip.write_all(&tar()).unwrap();
        let mut snappy = snap::write::FrameEncoder::new(Vec::new());
        snappy.write_all(&tar()).unwrap();

        let expected = vec![
            ("a.txt".to_string(), bytes::Bytes::from("first")),
            ("dir/b.txt".to_string(), bytes::Bytes::from("second")),
        ];
        assert_eq!(unpack_snowball(&tar()).unwrap(), expected);
        assert_eq!(unpack_snowball(&gzip.finish().unwrap()).unwrap(), expected);
        let snappy = snappy.into_inner().unwrap();
        assert_eq!(unpack_snowball(&snappy).unwrap(), expected);
    }

    #[test]
    fn something_that_is_no_archive_is_an_error() {
        assert!(unpack_snowball(&[b'x'; 2048]).is_err());
    }
}
