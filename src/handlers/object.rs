//! Request handlers for S3 object-level operations.
//! This file contains Axum handlers for retrieving (GET) and deleting (DELETE) individual objects.
//! It ensures that requests are authenticated and authorized via bucket policies
//! before interacting with the underlying storage and metadata engines.

use super::validate_auth;
use crate::{AppState, S3Error, S3ErrorCode};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

/// Handler for GET Object requests
pub async fn get_object(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    super::validate_names(&bucket, Some(&key))?;
    tracing::info!(bucket = %bucket, key = %key, query = ?all_query, "GET Object");

    if all_query.iter().any(|(k, _)| k == "uploadId") {
        return crate::handlers::multipart::list_parts_handler(
            method,
            axum::extract::OriginalUri(uri),
            Path((bucket, key)),
            Query(all_query),
            State(state),
            headers,
        )
        .await
        .map(|r| r.into_response());
    }

    // GET /bucket/key?attributes — GetObjectAttributes
    if all_query.iter().any(|(k, _)| k == "attributes") {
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
        let meta = state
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

        // SDK may send multiple X-Amz-Object-Attributes headers (one per attribute)
        // or a single comma-separated header — collect all values
        let requested_attrs: Vec<String> = headers
            .get_all("x-amz-object-attributes")
            .iter()
            .filter_map(|h| h.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let etag_xml = if requested_attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("ETag"))
        {
            format!(
                "<ETag>{}</ETag>",
                super::xml_escape(meta.checksum.trim_matches('"'))
            )
        } else {
            String::new()
        };

        let size_xml = if requested_attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("ObjectSize"))
        {
            format!("<ObjectSize>{}</ObjectSize>", meta.size)
        } else {
            String::new()
        };

        let sc_xml = if requested_attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("StorageClass"))
        {
            format!(
                "<StorageClass>{}</StorageClass>",
                super::xml_escape(meta.storage_class.as_deref().unwrap_or("STANDARD"))
            )
        } else {
            String::new()
        };

        // Checksum if stored and requested
        let checksum_xml = if requested_attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("Checksum"))
        {
            if let Some(ref mj) = meta.metadata {
                if let Ok(mmap) = serde_json::from_str::<HashMap<String, String>>(mj) {
                    // A composite value is reported here without its
                    // `-<parts>` suffix, unlike in the HEAD response; the
                    // number of parts is an attribute of its own.
                    let mut sums = mmap;
                    for (hdr, _, _) in crate::checksum::CHECKSUM_ALGORITHMS {
                        if let Some(v) = sums.get_mut(*hdr) {
                            if let Some((digest, _)) = v.split_once('-') {
                                *v = digest.to_string();
                            }
                        }
                    }
                    let parts = crate::checksum::to_xml(&sums);
                    if !parts.is_empty() {
                        format!("<Checksum>{}</Checksum>", parts)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        // Multipart ObjectParts if requested
        let multipart_xml = if requested_attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("ObjectParts"))
        {
            if let Some(ref mj) = meta.metadata {
                if let Ok(mmap) = serde_json::from_str::<HashMap<String, String>>(mj) {
                    if let Some(parts_str) = mmap.get("_s3_parts") {
                        if let Ok(parts) = serde_json::from_str::<Vec<serde_json::Value>>(parts_str)
                        {
                            object_parts_xml(&parts, &headers)?
                        } else {
                            String::new()
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<GetObjectAttributesResponse \
            xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}{}{}{}{}</GetObjectAttributesResponse>",
            etag_xml, size_xml, sc_xml, checksum_xml, multipart_xml
        );
        let mut resp_headers = axum::http::HeaderMap::new();
        resp_headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/xml".parse().unwrap(),
        );
        resp_headers.insert(
            axum::http::header::LAST_MODIFIED,
            meta.created_at
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
                .parse()
                .unwrap_or_else(|_| "".parse().unwrap()),
        );
        return Ok((StatusCode::OK, resp_headers, body).into_response());
    }

    // GET /bucket/key?tagging — return object tags as XML
    if all_query.iter().any(|(k, _)| k == "tagging") {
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
        let meta = state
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
        let tags_xml = if let Some(meta_json) = &meta.metadata {
            if let Ok(meta_map) = serde_json::from_str::<HashMap<String, String>>(meta_json) {
                if let Some(tags_str) = meta_map.get("_s3_tags") {
                    if let Ok(tags) = serde_json::from_str::<HashMap<String, String>>(tags_str) {
                        let tag_entries: String = tags
                            .iter()
                            .map(|(k, v)| {
                                format!(
                                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                                    super::xml_escape(k),
                                    super::xml_escape(v)
                                )
                            })
                            .collect();
                        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging><TagSet>{}</TagSet></Tagging>", tag_entries)
                    } else {
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging><TagSet/></Tagging>"
                            .to_string()
                    }
                } else {
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging><TagSet/></Tagging>"
                        .to_string()
                }
            } else {
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging><TagSet/></Tagging>"
                    .to_string()
            }
        } else {
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging><TagSet/></Tagging>".to_string()
        };
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            tags_xml,
        )
            .into_response());
    }

    super::reject_sub_resource(&all_query)?;

    super::authorize_read(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        &bucket,
        Some(&key),
    )
    .await?;

    if !state.storage.exists(&bucket, &key).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchKey,
            "The specified key does not exist.",
            StatusCode::NOT_FOUND,
        ));
    }

    let meta = state
        .bucket_meta
        .get_object(&bucket, &key)
        .await?
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::NoSuchKey,
                "Object metadata not found",
                StatusCode::NOT_FOUND,
            )
        })?;

    tracing::info!(bucket = %bucket, key = %key, size = meta.size, checksum = %meta.checksum, "GET Object metadata");

    let etag = meta.checksum.trim_matches('"').to_string();
    let quoted_etag = format!("\"{}\"", etag);
    let last_modified = meta
        .created_at
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let total_size = meta.size;

    if super::check_read_conditions(&headers, &meta)? == super::ReadCondition::NotModified {
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::ETAG, quoted_etag.parse().unwrap());
        h.insert(
            axum::http::header::LAST_MODIFIED,
            last_modified.parse().unwrap(),
        );
        // A cache takes the new lifetime of its copy from the 304.
        let stored: HashMap<String, String> = meta
            .metadata
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok())
            .unwrap_or_default();
        for name in [
            axum::http::header::CACHE_CONTROL,
            axum::http::header::EXPIRES,
        ] {
            if let Some(v) = stored.get(name.as_str()).and_then(|v| v.parse().ok()) {
                h.insert(name, v);
            }
        }
        // A stream rather than an empty body: of the latter the length is known,
        // and HEAD would report `Content-Length: 0` for the object.
        let no_body = axum::body::Body::from_stream(futures::stream::empty::<
            Result<axum::body::Bytes, std::convert::Infallible>,
        >());
        return Ok((StatusCode::NOT_MODIFIED, h, no_body).into_response());
    }

    // Parse Range header: "bytes=start-end" or "bytes=start-"
    let range_header = headers
        .get("range")
        .or_else(|| headers.get("Range"))
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("bytes="))
        .filter(|_| super::if_range_holds(&headers, &meta));

    let requested_part = all_query
        .iter()
        .find(|(k, _)| k == "partNumber")
        .map(|(_, v)| v.as_str());
    if requested_part.is_some() && range_header.is_some() {
        return Err(S3Error::new(
            S3ErrorCode::InvalidRequest,
            "Cannot specify both Range header and partNumber query parameter.",
            StatusCode::BAD_REQUEST,
        ));
    }
    let part = match requested_part {
        Some(n) => find_part(n, meta.metadata.as_deref())?,
        None => None,
    };

    let (range_start, range_end) = if let Some(part) = &part {
        (part.first_byte, part.last_byte)
    } else if let Some(range_str) = range_header {
        let parts: Vec<&str> = range_str.splitn(2, '-').collect();
        if parts.first().map(|s| s.is_empty()).unwrap_or(false) {
            // Suffix range: bytes=-N means last N bytes
            let suffix_len: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let start = total_size.saturating_sub(suffix_len);
            (Some(start), Some(total_size.saturating_sub(1)))
        } else {
            let start: u64 = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
            let end: u64 = parts
                .get(1)
                .and_then(|s| if s.is_empty() { None } else { s.parse().ok() })
                .unwrap_or(total_size.saturating_sub(1));
            (Some(start), Some(end))
        }
    } else {
        (None, None)
    };

    let is_range = range_start.is_some();

    // The object is streamed from disk, never collected into memory first.
    // Buffering it here meant a GET of an n-byte object cost n bytes of RAM,
    // which for a store whose whole point is large objects put the process one
    // request away from the OOM killer.
    let on_disk_size = state
        .storage
        .size(&bucket, &key)
        .await
        .map_err(S3Error::internal)?;

    let (response_body, content_length, status) =
        if let (Some(start), Some(end)) = (range_start, range_end) {
            // A range that begins at or past the end is unsatisfiable. The old
            // code clamped only the upper bound and then sliced start..=end,
            // so `Range: bytes=100-200` on a 14-byte object produced a reversed
            // range and panicked the request task.
            if start >= on_disk_size {
                let mut h = HeaderMap::new();
                if let Ok(v) = format!("bytes */{}", on_disk_size).parse() {
                    h.insert(axum::http::header::CONTENT_RANGE, v);
                }
                return Ok((StatusCode::RANGE_NOT_SATISFIABLE, h).into_response());
            }
            let (body, len) = state
                .storage
                .get_range(&bucket, &key, start, end)
                .await
                .map_err(S3Error::internal)?;
            (body, len, StatusCode::PARTIAL_CONTENT)
        } else {
            let body = state
                .storage
                .get(&bucket, &key)
                .await
                .map_err(S3Error::internal)?;
            (body, on_disk_size, StatusCode::OK)
        };

    tracing::info!(bucket = %bucket, key = %key, etag = %quoted_etag, "GET Object ETag");

    // Support S3 response header overrides via query params
    let query_map: HashMap<String, String> = all_query.iter().cloned().collect();
    let content_type = query_map
        .get("response-content-type")
        .map(|s| s.as_str())
        .unwrap_or(&meta.content_type)
        .to_string();

    let mut response_headers = HeaderMap::new();
    response_headers.insert(axum::http::header::ETAG, quoted_etag.parse().unwrap());
    response_headers.insert(
        axum::http::header::CONTENT_TYPE,
        content_type
            .parse()
            .unwrap_or_else(|_| "application/octet-stream".parse().unwrap()),
    );
    response_headers.insert(
        axum::http::header::CONTENT_LENGTH,
        content_length.to_string().parse().unwrap(),
    );
    response_headers.insert(
        axum::http::header::LAST_MODIFIED,
        last_modified.parse().unwrap(),
    );
    if is_range {
        // Report the range actually served, not the one asked for. A client may
        // request more than exists; get_range clamps to the object, so deriving
        // the end from content_length keeps the header and the body in step.
        let start = range_start.unwrap_or(0);
        let end = start + content_length.saturating_sub(1);
        let cr = format!("bytes {}-{}/{}", start, end, on_disk_size);
        if let Ok(v) = cr.parse() {
            response_headers.insert(axum::http::header::CONTENT_RANGE, v);
        }
    }
    if let Some(v) = query_map.get("response-content-disposition") {
        if let Ok(hv) = v.parse() {
            response_headers.insert(axum::http::header::CONTENT_DISPOSITION, hv);
        }
    }
    if let Some(v) = query_map.get("response-content-encoding") {
        if let Ok(hv) = v.parse() {
            response_headers.insert(axum::http::header::CONTENT_ENCODING, hv);
        }
    }
    if let Some(v) = query_map.get("response-content-language") {
        if let Ok(hv) = v.parse() {
            response_headers.insert(axum::http::header::CONTENT_LANGUAGE, hv);
        }
    }
    if let Some(v) = query_map.get("response-cache-control") {
        if let Ok(hv) = v.parse() {
            response_headers.insert(axum::http::header::CACHE_CONTROL, hv);
        }
    }
    if let Some(v) = query_map.get("response-expires") {
        if let Ok(hv) = v.parse() {
            response_headers.insert(axum::http::header::EXPIRES, hv);
        }
    }
    if let Some(sc) = &meta.storage_class {
        if sc != "STANDARD" {
            if let Ok(v) = sc.parse() {
                response_headers.insert(
                    axum::http::header::HeaderName::from_static("x-amz-storage-class"),
                    v,
                );
            }
        }
    }

    if let Some(metadata_json) = meta.metadata {
        if let Ok(metadata) = serde_json::from_str::<HashMap<String, String>>(&metadata_json) {
            for (key, value) in &metadata {
                // Skip internal keys not meant to be HTTP headers
                if key.starts_with('_') {
                    continue;
                }
                // A stored checksum covers the whole object, so it must not be
                // sent with a partial body: the client checks what it received
                // against the header and rejects a range it read correctly.
                // S3 omits the checksum from a ranged response for the same
                // reason.
                if is_range && key.starts_with("x-amz-checksum-") {
                    continue;
                }
                tracing::debug!(key = %key, value = %value, "Setting metadata header");
                if let Ok(header_name) = HeaderName::from_str(key) {
                    if let Some(header_value) = super::metadata_header_value(key, value) {
                        response_headers.insert(header_name, header_value);
                    } else {
                        tracing::warn!(key = %key, value = %value, "Header value invalid");
                    }
                } else {
                    tracing::warn!(key = %key, "Header name invalid");
                }
            }
        } else {
            tracing::warn!(json = %metadata_json, "Failed to parse object metadata JSON");
        }
    }

    // The part's own checksum covers exactly the bytes sent, so unlike the
    // object's it belongs in this response.
    if let Some(part) = part {
        response_headers.insert("x-amz-mp-parts-count", HeaderValue::from(part.count));
        for (name, value) in &part.checksums {
            if let (Ok(name), Ok(value)) =
                (HeaderName::from_str(name), HeaderValue::from_str(value))
            {
                response_headers.insert(name, value);
            }
        }
    }

    Ok((status, response_headers, response_body).into_response())
}

/// One part of an object that was uploaded in parts, as a byte range of it.
#[derive(Debug, PartialEq)]
struct ObjectPart {
    /// Both None when the only part is empty, and with it the object.
    first_byte: Option<u64>,
    last_byte: Option<u64>,
    count: usize,
    checksums: crate::checksum::Checksums,
}

/// Resolves the partNumber query parameter against the parts recorded when the
/// upload was completed.
///
/// An object uploaded in one go counts as having a single part, itself; asking
/// for part 1 of it returns None, meaning the whole object. Otherwise the
/// number is the one the part was uploaded under, which is also the one
/// GetObjectAttributes reports; the numbers may have gaps.
fn find_part(requested: &str, metadata: Option<&str>) -> Result<Option<ObjectPart>, S3Error> {
    #[derive(serde::Deserialize)]
    struct Stored {
        part_number: usize,
        size: u64,
        #[serde(default)]
        checksums: crate::checksum::Checksums,
    }

    let number = requested
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=10_000).contains(n))
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::InvalidArgument,
                "Part number must be an integer between 1 and 10000, inclusive",
                StatusCode::BAD_REQUEST,
            )
        })?;
    let mut parts: Vec<Stored> = metadata
        .and_then(|json| serde_json::from_str::<HashMap<String, String>>(json).ok())
        .and_then(|m| serde_json::from_str(m.get("_s3_parts")?).ok())
        .unwrap_or_default();

    if parts.is_empty() && number == 1 {
        return Ok(None);
    }
    let count = parts.len();
    // An empty last part has no bytes a range could name.
    let index = parts
        .iter()
        .position(|p| p.part_number == number)
        .filter(|i| parts[*i].size > 0 || count == 1)
        .ok_or_else(|| {
            S3Error::new(
                S3ErrorCode::InvalidPartNumber,
                "The requested partnumber is not satisfiable",
                StatusCode::RANGE_NOT_SATISFIABLE,
            )
        })?;
    let start: u64 = parts[..index].iter().map(|p| p.size).sum();
    let part = parts.swap_remove(index);
    let range = (part.size > 0).then(|| (start, start + part.size - 1));
    Ok(Some(ObjectPart {
        first_byte: range.map(|r| r.0),
        last_byte: range.map(|r| r.1),
        count,
        checksums: part.checksums,
    }))
}

fn is_below(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Decides whether a slash in front of a path belongs to the keys. If there are
/// objects for both, nothing is deleted rather than the wrong ones.
fn forced_prefix<'a>(
    keys: impl Iterator<Item = &'a str> + Clone,
    literal: &'a str,
) -> Result<&'a str, S3Error> {
    let trimmed = literal.trim_start_matches('/');
    let any = |prefix: &str| keys.clone().any(|key| is_below(key, prefix));
    if trimmed == literal || !any(literal) {
        return Ok(trimmed);
    }
    if any(trimmed) {
        return Err(S3Error::new(
            S3ErrorCode::InvalidRequest,
            format!("Both {literal} and {trimmed} have objects, delete them one by one"),
            StatusCode::CONFLICT,
        ));
    }
    Ok(literal)
}

/// Handler for DELETE Object requests
pub async fn delete_object(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path((bucket, key)): Path<(String, String)>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    // MinIO extension: deletes the object named by the key and everything below
    // it. This takes a path rather than a key, and minio-js puts a slash in
    // front of it. The same path can mean a key that starts with one.
    if super::is_force_delete(&headers) {
        let literal = key.trim_end_matches('/');
        super::validate_names(&bucket, Some(literal))?;
        super::reject_sub_resource_strictly(&all_query)?;
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        // Before anything is said about what is there.
        let trimmed = literal.trim_start_matches('/');
        super::validate_policy(&state, &params, method.as_str(), &bucket, Some(trimmed)).await?;
        let all = state.bucket_meta.list_objects(&bucket).await?;
        let prefix = forced_prefix(all.iter().map(|o| o.key.as_str()), literal)?;
        super::validate_policy(&state, &params, method.as_str(), &bucket, Some(prefix)).await?;

        let objects: Vec<_> = all
            .iter()
            .filter(|o| is_below(&o.key, prefix))
            .cloned()
            .collect();
        super::delete_all(&state, &params, &bucket, &objects).await?;
        return Ok(StatusCode::NO_CONTENT);
    }

    super::validate_names(&bucket, Some(&key))?;

    // DELETE /bucket/key?tagging — remove the tags, not the object
    if all_query.iter().any(|(k, _)| k == "tagging") {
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

        let _guard = state.key_locks.lock(&bucket, &key).await;
        let mut meta = state
            .bucket_meta
            .get_object(&bucket, &key)
            .await?
            .ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::NoSuchKey,
                    "The specified key does not exist.",
                    StatusCode::NOT_FOUND,
                )
            })?;
        let mut entries: HashMap<String, String> = meta
            .metadata
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok())
            .unwrap_or_default();
        if entries.remove("_s3_tags").is_some() {
            meta.metadata = serde_json::to_string(&entries).ok();
            state.bucket_meta.save_object(meta).await?;
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    super::reject_sub_resource_strictly(&all_query)?;

    // AbortMultipartUpload: DELETE /bucket/key?uploadId=...
    if let Some(upload_id) = all_query
        .iter()
        .find(|(k, _)| k == "uploadId")
        .map(|(_, v)| v.clone())
    {
        tracing::info!(bucket = %bucket, key = %key, upload_id = %upload_id, "Abort Multipart Upload");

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

        // Aborting an upload that does not exist, or no longer does, succeeds:
        // clients repeat the request and expect 204. Nothing is touched then,
        // because the id is only known to be a safe path once it was found.
        if state
            .multipart_meta
            .get_multipart(&upload_id)
            .await?
            .is_none()
        {
            return Ok(StatusCode::NO_CONTENT);
        }
        super::find_upload(&state, &upload_id, &bucket, &key).await?;
        state.storage.cleanup_multipart(&upload_id).await?;
        state.multipart_meta.complete_multipart(&upload_id).await?;
        return Ok(StatusCode::NO_CONTENT);
    }

    tracing::info!(bucket = %bucket, key = %key, "DELETE Object");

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

    let _guard = state.key_locks.lock(&bucket, &key).await;

    // Conditional delete: If-Match header
    if let Some(if_match) = headers
        .get("if-match")
        .or_else(|| headers.get("If-Match"))
        .and_then(|h| h.to_str().ok())
    {
        let if_match_val = if_match.trim();
        match state.bucket_meta.get_object(&bucket, &key).await? {
            Some(meta) => {
                let etag = format!("\"{}\"", meta.checksum.trim_matches('"'));
                if if_match_val != "*"
                    && if_match_val != etag
                    && if_match_val != meta.checksum.trim_matches('"')
                {
                    return Err(S3Error::new(
                        S3ErrorCode::PreconditionFailed,
                        "At least one of the pre-conditions you specified did not hold",
                        StatusCode::PRECONDITION_FAILED,
                    ));
                }
            }
            None => {
                // If-Match: * on a non-existent object is a precondition failure
                return Err(S3Error::new(
                    S3ErrorCode::PreconditionFailed,
                    "At least one of the pre-conditions you specified did not hold",
                    StatusCode::PRECONDITION_FAILED,
                ));
            }
        }
    }

    state.storage.delete(&bucket, &key).await?;
    state.bucket_meta.delete_object(&bucket, &key).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Renders the ObjectParts element of GetObjectAttributes: the page of parts
/// that x-amz-max-parts and x-amz-part-number-marker ask for.
fn object_parts_xml(parts: &[serde_json::Value], headers: &HeaderMap) -> Result<String, S3Error> {
    /// The most S3 returns at once, and what it returns by default.
    const MAX_PARTS: u64 = 1000;
    let number = |name: &str| match headers.get(name) {
        None => Ok(None),
        Some(v) => v
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Some)
            .ok_or_else(|| {
                S3Error::new(
                    S3ErrorCode::InvalidArgument,
                    format!("{name} must be a non-negative integer"),
                    StatusCode::BAD_REQUEST,
                )
            }),
    };
    let max_parts = number("x-amz-max-parts")?
        .unwrap_or(MAX_PARTS)
        .min(MAX_PARTS);
    let marker = number("x-amz-part-number-marker")?.unwrap_or(0);

    let field = |part: &serde_json::Value, name: &str| part[name].as_u64().unwrap_or(0);
    let mut rest: Vec<_> = parts
        .iter()
        .filter(|p| field(p, "part_number") > marker)
        .collect();
    rest.sort_by_key(|p| field(p, "part_number"));
    let truncated = rest.len() as u64 > max_parts;
    rest.truncate(max_parts as usize);
    let next_marker = rest.last().map_or(marker, |p| field(p, "part_number"));

    // The SDKs call the count TotalPartsCount, but on the wire it is this.
    let mut xml = format!(
        "<ObjectParts><PartsCount>{}</PartsCount><PartNumberMarker>{}</PartNumberMarker>\
         <NextPartNumberMarker>{}</NextPartNumberMarker><MaxParts>{}</MaxParts>\
         <IsTruncated>{}</IsTruncated>",
        parts.len(),
        marker,
        next_marker,
        max_parts,
        truncated
    );
    for part in rest {
        let sums: crate::checksum::Checksums =
            serde_json::from_value(part["checksums"].clone()).unwrap_or_default();
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><Size>{}</Size>{}</Part>",
            field(part, "part_number"),
            field(part, "size"),
            crate::checksum::to_xml(&sums)
        ));
    }
    xml.push_str("</ObjectParts>");
    Ok(xml)
}

#[cfg(test)]
mod tests {
    #[test]
    fn object_parts_are_paged() {
        let parts: Vec<serde_json::Value> =
            serde_json::from_str(r#"[{"part_number":1,"size":10},{"part_number":3,"size":5},{"part_number":4,"size":2}]"#)
                .unwrap();
        let page = |pairs: &[(&'static str, &'static str)]| {
            let headers = pairs
                .iter()
                .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
                .collect();
            object_parts_xml(&parts, &headers)
        };
        let all = page(&[]).unwrap();
        assert!(all.starts_with("<ObjectParts><PartsCount>3</PartsCount>"));
        assert!(all.contains("<IsTruncated>false</IsTruncated>"));
        assert_eq!(all.matches("<Part>").count(), 3);

        let first = page(&[("x-amz-max-parts", "2")]).unwrap();
        assert!(first.contains("<NextPartNumberMarker>3</NextPartNumberMarker>"));
        assert!(first.contains("<IsTruncated>true</IsTruncated>"));
        assert_eq!(first.matches("<Part>").count(), 2);

        let last = page(&[("x-amz-max-parts", "2"), ("x-amz-part-number-marker", "3")]).unwrap();
        assert!(last.contains("<PartsCount>3</PartsCount>"));
        assert!(last.contains("<IsTruncated>false</IsTruncated>"));
        assert!(last.contains("<Part><PartNumber>4</PartNumber><Size>2</Size></Part>"));
        assert_eq!(last.matches("<Part>").count(), 1);

        assert!(page(&[("x-amz-max-parts", "many")]).is_err());
    }

    use super::*;

    fn metadata(parts: &str) -> String {
        serde_json::to_string(&HashMap::from([("_s3_parts", parts)])).unwrap()
    }

    fn code(result: Result<Option<ObjectPart>, S3Error>) -> String {
        match result.unwrap_err() {
            S3Error::S3(code, _, _) => format!("{code:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_part_is_found_by_its_upload_number_and_becomes_a_byte_range() {
        // Written before parts had checksums, and with a gap in the numbers.
        let m = metadata(
            r#"[{"part_number":1,"size":10,"checksum":"x"},{"part_number":3,"size":5,"checksum":"y"}]"#,
        );
        let part = find_part("3", Some(&m)).unwrap().unwrap();
        assert_eq!((part.first_byte, part.last_byte), (Some(10), Some(14)));
        assert_eq!(part.count, 2);
        assert_eq!(code(find_part("2", Some(&m))), "InvalidPartNumber");
    }

    #[test]
    fn an_object_uploaded_in_one_go_has_only_part_one() {
        assert_eq!(find_part("1", None).unwrap(), None);
        assert_eq!(code(find_part("2", None)), "InvalidPartNumber");
    }

    #[test]
    fn empty_parts_do_not_underflow() {
        let only = metadata(r#"[{"part_number":1,"size":0}]"#);
        assert_eq!(
            find_part("1", Some(&only)).unwrap().unwrap().first_byte,
            None
        );
        let last = metadata(r#"[{"part_number":1,"size":4},{"part_number":2,"size":0}]"#);
        assert_eq!(code(find_part("2", Some(&last))), "InvalidPartNumber");
    }

    #[test]
    fn a_part_number_that_is_not_one_is_refused() {
        for n in ["0", "-1", "x", "", "10001"] {
            assert_eq!(code(find_part(n, None)), "InvalidArgument", "{n:?}");
        }
    }

    #[test]
    fn a_forced_delete_never_guesses() {
        let prefix =
            |keys: &[&'static str], path: &'static str| forced_prefix(keys.iter().copied(), path);
        assert_eq!(prefix(&["tree/a", "tree-2"], "/tree").unwrap(), "tree");
        assert_eq!(prefix(&["/tree/a", "/tree-2"], "/tree").unwrap(), "/tree");
        assert_eq!(prefix(&["/tree/a", "tree/a"], "tree").unwrap(), "tree");
        assert!(prefix(&["/tree/a", "tree/a"], "/tree").is_err());
        assert!(is_below("tree", "tree") && !is_below("tree-2", "tree"));
    }
}
