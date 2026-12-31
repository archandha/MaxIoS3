//! Request handlers for S3 bucket-level operations.
//! This file contains Axum handlers for listing buckets, creating/deleting buckets,
//! and listing objects within a bucket. It also implements the management of
//! bucket policies, allowing users to get, set, and delete JSON-based access controls.

use super::validate_auth;
use crate::{AppState, S3BucketMetadata, S3Error, S3ErrorCode, S3ObjectMetadata};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use quick_xml::se::to_string;
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
#[serde(rename = "ListAllMyBucketsResult")]
#[serde(rename_all = "PascalCase")]
pub struct ListBucketsResponse {
    pub owner: Owner,
    pub buckets: BucketsList,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Owner {
    #[serde(rename = "ID")]
    pub id: String,
    pub display_name: String,
}

impl Owner {
    /// The owner of a bucket, and of everything in it.
    async fn of(state: &AppState, bucket: &str) -> Result<Self, S3Error> {
        let owner = state.bucket_meta.get_bucket_owner(bucket).await?;
        // Without a recorded one, it belongs to the administrators.
        let id = owner.unwrap_or_else(|| "admin".to_string());
        Ok(Self {
            display_name: id.clone(),
            id,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BucketsList {
    #[serde(rename = "Bucket")]
    pub bucket: Vec<BucketEntry>,
}

#[derive(serde::Deserialize)]
#[serde(rename = "Delete")]
#[serde(rename_all = "PascalCase")]
pub struct DeleteObjectsRequest {
    pub quiet: Option<bool>,
    #[serde(rename = "Object")]
    pub objects: Vec<DeleteObjectEntry>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DeleteObjectEntry {
    pub key: String,
}

#[derive(Serialize)]
#[serde(rename = "DeleteResult")]
#[serde(rename_all = "PascalCase")]
pub struct DeleteObjectsResponse {
    #[serde(rename = "Deleted")]
    pub deleted: Vec<DeletedEntry>,
    #[serde(rename = "Error")]
    pub errors: Vec<DeleteErrorEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DeleteErrorEntry {
    pub key: String,
    pub code: S3ErrorCode,
    pub message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DeletedEntry {
    pub key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BucketEntry {
    pub name: String,
    pub creation_date: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CommonPrefixEntry {
    pub prefix: String,
}

#[derive(Serialize)]
#[serde(rename = "ListBucketResult")]
#[serde(rename_all = "PascalCase")]
pub struct ListObjectsV1Response {
    pub name: String,
    pub prefix: String,
    pub marker: String,
    pub max_keys: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<String>,
    pub is_truncated: bool,
    #[serde(rename = "Contents")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contents: Vec<ObjectEntry>,
    #[serde(rename = "CommonPrefixes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub common_prefixes: Vec<CommonPrefixEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_marker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding_type: Option<String>,
}

#[derive(Serialize)]
#[serde(rename = "ListBucketResult")]
#[serde(rename_all = "PascalCase")]
pub struct ListObjectsV2Response {
    pub name: String,
    pub prefix: String,
    pub max_keys: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<String>,
    pub is_truncated: bool,
    pub key_count: usize,
    #[serde(rename = "Contents")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contents: Vec<ObjectEntry>,
    #[serde(rename = "CommonPrefixes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub common_prefixes: Vec<CommonPrefixEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_continuation_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding_type: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ObjectEntry {
    pub key: String,
    pub last_modified: String,
    #[serde(rename = "ETag")]
    pub etag: String,
    pub size: u64,
    pub storage_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

/// The storage class to report; none is stored for the default one.
fn storage_class_of(stored: Option<&str>) -> &str {
    stored.unwrap_or("STANDARD")
}

/// Cut one page out of a listing.
///
/// `entries` are the whole listing, each paired with the key it sorts and
/// resumes on; they must already be in order. `resume_after` is exclusive:
/// the page starts at the first key strictly greater than it. Returns the page,
/// whether anything was left over, and the key a follow-up request resumes
/// after.
///
/// A truncated page always yields a resume key. The two must not come apart:
/// `IsTruncated` with nothing to continue from is what makes a well-behaved
/// client ask for the same page forever.
fn paginate_listing<T>(
    mut entries: Vec<(String, T)>,
    resume_after: Option<&str>,
    limit: usize,
) -> (Vec<(String, T)>, bool, Option<String>) {
    if let Some(after) = resume_after {
        entries.retain(|(key, _)| key.as_bytes() > after.as_bytes());
    }

    // A listing capped at zero is never reported as truncated: there is no
    // last key to resume from, so saying otherwise would strand the client.
    let is_truncated = limit > 0 && entries.len() > limit;
    entries.truncate(limit);

    let next_key = if is_truncated {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    (entries, is_truncated, next_key)
}

/// A V2 continuation token, as it goes on the wire.
///
/// S3's token is opaque and clients hand it back untouched, so the only real
/// requirements are that it survives a round trip through a query string and
/// that it does not invite anyone to hand-craft one. Base64 of the key the
/// next page resumes after satisfies both.
fn encode_continuation_token(key: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    BASE64.encode(key.as_bytes())
}

/// The reverse. A token this server did not hand out is rejected rather than
/// guessed at: resuming from a key we cannot read would silently skip or
/// repeat part of the listing.
fn decode_continuation_token(token: &str) -> Result<String, S3Error> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let invalid = || {
        S3Error::new(
            S3ErrorCode::InvalidArgument,
            "The continuation token provided is incorrect",
            StatusCode::BAD_REQUEST,
        )
    };
    let bytes = BASE64.decode(token.as_bytes()).map_err(|_| invalid())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

/// Handler for GET List Buckets
pub async fn list_buckets(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    tracing::info!("List Buckets");

    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    // As in S3, this lists what the caller owns, not what a policy lets them use.
    let caller = super::Caller::load(&state, &params).await?;
    caller.check_not_denied("s3:ListAllMyBuckets", "arn:aws:s3:::*")?;
    let mut buckets: Vec<S3BucketMetadata> = state.bucket_meta.list_buckets().await?;
    buckets.retain(|b| caller.owns(b.owner.as_deref()));

    let response = ListBucketsResponse {
        owner: Owner {
            id: caller.user_id.clone(),
            display_name: caller.user_id,
        },
        buckets: BucketsList {
            bucket: buckets
                .into_iter()
                .map(|b| BucketEntry {
                    name: b.name,
                    creation_date: b.created_at.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
                })
                .collect(),
        },
    };

    let xml = to_string(&response).map_err(S3Error::internal)?;
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
    )
        .into_response())
}

#[derive(Serialize)]
#[serde(rename = "LocationConstraint")]
pub struct GetBucketLocationResponse {
    #[serde(rename = "$value")]
    pub location: String,
}

/// Handler for GET List Objects in a Bucket
pub async fn list_objects(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(bucket): Path<String>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    super::validate_names(&bucket, None)?;
    if all_query.iter().any(|(k, _)| k == "policy") {
        return get_bucket_policy(method, uri, bucket, all_query, state, headers).await;
    }
    if all_query.iter().any(|(k, _)| k == "location") {
        return get_bucket_location(method, uri, bucket, all_query, state, headers).await;
    }
    if all_query.iter().any(|(k, _)| k == "uploads") {
        return list_multipart_uploads(method, uri, bucket, all_query, state, headers).await;
    }
    if bucket == "minio" && all_query.iter().any(|(k, _)| k == "metrics") {
        return get_metrics().await;
    }

    // GET /bucket?lifecycle
    if all_query.iter().any(|(k, _)| k == "lifecycle") {
        return get_bucket_lifecycle(method, uri, bucket, all_query, state, headers).await;
    }

    // GET /bucket?events=... — listenBucketNotification: return NotImplemented so client gets proper error
    if all_query.iter().any(|(k, _)| k == "events") {
        let (_params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        return Err(S3Error::new(
            S3ErrorCode::NotImplemented,
            "A specified event is not supported for notifications.",
            StatusCode::NOT_IMPLEMENTED,
        ));
    }

    // GET /bucket?notification — return empty config (200 OK, not 404)
    if all_query.iter().any(|(k, _)| k == "notification") {
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, "notification").await?;
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>".to_string(),
        ).into_response());
    }

    // GET /bucket?versions — ListObjectVersions (no versioning: return each object as a single version)
    if all_query.iter().any(|(k, _)| k == "versions") {
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        // Without versioning this is the same listing, so the same right.
        super::validate_policy(&state, &params, method.as_str(), &bucket, None).await?;
        // The policy may allow only certain prefixes.
        let prefix = all_query
            .iter()
            .find(|(k, _)| k == "prefix")
            .map_or("", |(_, v)| v.as_str());
        let mut objects = state.bucket_meta.list_objects(&bucket).await?;
        objects.retain(|obj| obj.key.starts_with(prefix));
        let versions_xml: String = objects
            .iter()
            .map(|obj| {
                format!(
                    "<Version><Key>{}</Key><VersionId>null</VersionId>\
                <IsLatest>true</IsLatest><LastModified>{}</LastModified>\
                <ETag>&quot;{}&quot;</ETag><Size>{}</Size>\
                <StorageClass>{}</StorageClass></Version>",
                    xml_escape(&obj.key),
                    obj.created_at.format("%Y-%m-%dT%H:%M:%S.000Z"),
                    obj.checksum,
                    obj.size,
                    xml_escape(storage_class_of(obj.storage_class.as_deref()))
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <ListVersionsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
            <Name>{}</Name><Prefix>{}</Prefix><KeyMarker/><VersionIdMarker/>\
            <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>\
            {}</ListVersionsResult>",
            bucket,
            xml_escape(prefix),
            versions_xml
        );
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            body,
        )
            .into_response());
    }

    // GET /bucket?versioning
    if all_query.iter().any(|(k, _)| k == "versioning") {
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, "versioning").await?;
        let body = match state.bucket_meta.get_bucket_versioning(&bucket).await? {
            Some(status) => format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                <VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                <Status>{}</Status></VersioningConfiguration>",
                status
            ),
            None => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                <VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>"
                .to_string(),
        };
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            body,
        )
            .into_response());
    }

    // GET /bucket?object-lock
    if all_query.iter().any(|(k, _)| k == "object-lock") {
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, "object-lock").await?;
        let body = match state.bucket_meta.get_object_lock_config(&bucket).await? {
            Some(xml) => {
                // Strip xmlns to avoid SimpleXML namespace matching issues in minio-java
                xml.replace(" xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"", "")
            }
            None => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                <ObjectLockConfiguration>\
                <ObjectLockEnabled>Enabled</ObjectLockEnabled>\
                </ObjectLockConfiguration>"
                .to_string(),
        };
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            body,
        )
            .into_response());
    }

    // GET /bucket?<config sub-resource> — return stored XML or 404
    const CONFIG_GET_SUB: &[&str] = &[
        "tagging",
        "acl",
        "cors",
        "website",
        "logging",
        "replication",
        "accelerate",
        "requestPayment",
        "encryption",
        "intelligent-tiering",
        "inventory",
        "metrics",
        "ownershipControls",
        "publicAccessBlock",
    ];
    if let Some((config_type, _)) = all_query
        .iter()
        .find(|(k, _)| CONFIG_GET_SUB.contains(&k.as_str()))
    {
        let config_type = config_type.clone();
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, &config_type).await?;
        let stored = state
            .bucket_meta
            .get_bucket_config(&bucket, &config_type)
            .await?;
        let xml = match stored {
            Some(xml) => xml,
            None => return Err(crate::error::missing_config_error(&config_type)),
        };
        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response());
    }

    tracing::info!(bucket = %bucket, "List Objects");

    super::authorize_read(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        &bucket,
        None,
    )
    .await?;

    if !state.bucket_meta.bucket_exists(&bucket).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }

    let mut objects: Vec<S3ObjectMetadata> = state.bucket_meta.list_objects(&bucket).await?;

    let prefix = all_query
        .iter()
        .find(|(k, _)| k == "prefix")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let delimiter = all_query
        .iter()
        .find(|(k, _)| k == "delimiter")
        .map(|(_, v)| v.clone())
        .filter(|d| !d.is_empty());

    // Prefix filtering
    if !prefix.is_empty() {
        objects.retain(|o| o.key.starts_with(&prefix));
    }

    // S3 lists keys in lexicographic order of their UTF-8 bytes, and without a
    // stable order pagination means nothing: the same page could come back
    // twice while another is never served. The order is imposed here rather
    // than in SQL because the backends disagree -- SQLite compares BINARY,
    // PostgreSQL uses the database collation, which is locale-dependent and
    // would, for instance, sort "B" before "a".
    objects.sort_by(|a, b| a.key.as_bytes().cmp(b.key.as_bytes()));

    // BTreeSet, not HashSet: common prefixes have to come out in a defined
    // order for the same reason.
    let mut common_prefixes = std::collections::BTreeSet::new();
    if let Some(delim) = &delimiter {
        let mut filtered_objects = Vec::new();
        for obj in objects {
            let relative_key = if prefix.is_empty() {
                &obj.key
            } else {
                &obj.key[prefix.len()..]
            };

            if let Some(idx) = relative_key.find(delim) {
                let common_prefix = format!("{}{}{}", prefix, &relative_key[..idx], delim);
                common_prefixes.insert(common_prefix);
            } else {
                filtered_objects.push(obj);
            }
        }
        objects = filtered_objects;
    }

    // Parse max-keys: negative values are invalid per S3 spec → return error
    let max_keys: i64 = all_query
        .iter()
        .find(|(k, _)| k == "max-keys")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(1000);
    if max_keys < 0 {
        return Err(S3Error::new(
            S3ErrorCode::InvalidArgument,
            "Argument maxKeys must be an integer between 0 and 2147483647",
            StatusCode::BAD_REQUEST,
        ));
    }
    let effective_limit = max_keys as usize;
    let is_v2 = all_query.iter().any(|(k, v)| k == "list-type" && v == "2");

    let query_value = |name: &str| -> Option<String> {
        all_query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let marker_param = query_value("marker");
    let continuation_token_param = query_value("continuation-token");
    let start_after_param = query_value("start-after");

    // Where this page resumes. V2 prefers its continuation token and falls
    // back to start-after; V1 uses marker. All three are exclusive: listing
    // continues at the first key strictly after the one given.
    let resume_after: Option<String> = if is_v2 {
        match &continuation_token_param {
            Some(token) => Some(decode_continuation_token(token)?),
            None => start_after_param.clone(),
        }
    } else {
        marker_param.clone()
    };

    // Objects and common prefixes are paginated as one sequence. S3 counts
    // both against MaxKeys and resumes after whichever key came last, so
    // truncating only the objects -- as this used to -- drops prefixes from
    // the count and loses the position.
    enum ListEntry {
        Object(Box<S3ObjectMetadata>),
        Prefix(String),
    }
    let mut entries: Vec<(String, ListEntry)> =
        Vec::with_capacity(objects.len() + common_prefixes.len());
    for obj in objects {
        entries.push((obj.key.clone(), ListEntry::Object(Box::new(obj))));
    }
    for p in common_prefixes {
        entries.push((p.clone(), ListEntry::Prefix(p)));
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    if let Some(after) = &resume_after {
        entries.retain(|(key, _)| key.as_bytes() > after.as_bytes());
    }

    let (entries, is_truncated, next_key) =
        paginate_listing(entries, resume_after.as_deref(), effective_limit);

    let mut objects: Vec<S3ObjectMetadata> = Vec::new();
    let mut common_prefixes: Vec<String> = Vec::new();
    for (_, entry) in entries {
        match entry {
            ListEntry::Object(obj) => objects.push(*obj),
            ListEntry::Prefix(p) => common_prefixes.push(p),
        }
    }

    let key_count = objects.len() + common_prefixes.len();
    let with_metadata = is_v2
        && all_query
            .iter()
            .any(|(k, v)| k == "metadata" && v == "true");
    let encoding_type = all_query
        .iter()
        .find(|(k, _)| k == "encoding-type")
        .map(|(_, v)| v.clone());
    let use_url_encoding = encoding_type.as_deref() == Some("url");

    fn maybe_encode(s: String, encode: bool) -> String {
        if encode {
            url_encode(&s)
        } else {
            s
        }
    }

    fn url_encode(s: &str) -> String {
        let mut encoded = String::new();
        for b in s.as_bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    encoded.push(*b as char);
                }
                _ => {
                    encoded.push_str(&format!("%{:02X}", b));
                }
            }
        }
        encoded
    }

    // Convert "x-amz-meta-key" to HTTP title-case "X-Amz-Meta-Key"
    fn http_title_case(s: &str) -> String {
        s.split('-')
            .map(|part| {
                let mut c = part.chars();
                match c.next() {
                    None => String::new(),
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                }
            })
            .collect::<Vec<_>>()
            .join("-")
    }

    // XML-escape a string value
    use super::xml_escape;

    let common_prefixes_encoded: Vec<CommonPrefixEntry> = common_prefixes
        .into_iter()
        .map(|p| CommonPrefixEntry {
            prefix: maybe_encode(p, use_url_encoding),
        })
        .collect();

    // When metadata=true with list-type=2, build XML manually to include UserTags and UserMetadata
    if with_metadata {
        let name_enc = xml_escape(&bucket);
        let prefix_enc = xml_escape(&maybe_encode(prefix.clone(), use_url_encoding));
        let delim_str = delimiter
            .as_ref()
            .map(|d| {
                format!(
                    "<Delimiter>{}</Delimiter>",
                    xml_escape(&maybe_encode(d.clone(), use_url_encoding))
                )
            })
            .unwrap_or_default();
        let cont_token = continuation_token_param.clone();
        let start_after = start_after_param.clone();

        let mut xml = format!(
            "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><MaxKeys>{}</MaxKeys>{}",
            name_enc, prefix_enc, max_keys, delim_str
        );
        xml.push_str(&format!(
            "<IsTruncated>{}</IsTruncated><KeyCount>{}</KeyCount>",
            is_truncated, key_count
        ));
        if let Some(ct) = &cont_token {
            xml.push_str(&format!(
                "<ContinuationToken>{}</ContinuationToken>",
                xml_escape(ct)
            ));
        }
        if let Some(sa) = &start_after {
            xml.push_str(&format!(
                "<StartAfter>{}</StartAfter>",
                xml_escape(&maybe_encode(sa.clone(), use_url_encoding))
            ));
        }
        // Without this the client takes the encoded keys for the real ones.
        if let Some(encoding) = &encoding_type {
            xml.push_str(&format!(
                "<EncodingType>{}</EncodingType>",
                xml_escape(encoding)
            ));
        }
        // This branch builds its XML by hand, so the continuation token has to
        // be added here too -- leaving it out is what made a truncated listing
        // unresumable.
        if let Some(key) = &next_key {
            xml.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml_escape(&encode_continuation_token(key))
            ));
        }

        for o in &objects {
            let key_out = xml_escape(&maybe_encode(o.key.clone(), use_url_encoding));
            let lm = o.created_at.format("%Y-%m-%dT%H:%M:%S.000Z").to_string();
            let etag = xml_escape(&format!("\"{}\"", o.checksum));
            xml.push_str(&format!(
                "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>{}</StorageClass>",
                key_out,
                lm,
                etag,
                o.size,
                xml_escape(storage_class_of(o.storage_class.as_deref()))
            ));

            // Parse metadata JSON
            let meta_map: std::collections::HashMap<String, String> = o
                .metadata
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();

            // UserTags from _s3_tags
            if let Some(tags_str) = meta_map.get("_s3_tags") {
                if let Ok(tags) =
                    serde_json::from_str::<std::collections::HashMap<String, String>>(tags_str)
                {
                    if !tags.is_empty() {
                        let tags_encoded: Vec<String> = tags
                            .iter()
                            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                            .collect();
                        xml.push_str(&format!(
                            "<UserTags>{}</UserTags>",
                            xml_escape(&tags_encoded.join("&"))
                        ));
                    }
                }
            }

            // UserMetadata from x-amz-meta-* keys
            let user_meta: Vec<(String, String)> = meta_map
                .iter()
                .filter(|(k, _)| k.starts_with("x-amz-meta-"))
                .map(|(k, v)| (http_title_case(k), v.clone()))
                .collect();
            if !user_meta.is_empty() {
                xml.push_str("<UserMetadata>");
                for (k, v) in &user_meta {
                    xml.push_str(&format!("<{}>{}</{}>", k, xml_escape(v), k));
                }
                xml.push_str("</UserMetadata>");
            }

            xml.push_str("</Contents>");
        }

        for cp in &common_prefixes_encoded {
            xml.push_str(&format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                xml_escape(&cp.prefix)
            ));
        }

        xml.push_str("</ListBucketResult>");

        return Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
        )
            .into_response());
    }

    // V2 names the owner only on request. Nobody needs to know the users of this
    // server without being one.
    let wants_owner = !is_v2
        || all_query
            .iter()
            .any(|(k, v)| k == "fetch-owner" && v == "true");
    let owner = if wants_owner && !super::is_anonymous(&all_query, &headers) {
        Some(Owner::of(&state, &bucket).await?)
    } else {
        None
    };
    let contents: Vec<ObjectEntry> = objects
        .into_iter()
        .map(|o| ObjectEntry {
            key: maybe_encode(o.key, use_url_encoding),
            last_modified: o.created_at.format("%Y-%m-%dT%H:%M:%S.000Z").to_string(),
            etag: format!("\"{}\"", o.checksum),
            size: o.size,
            storage_class: storage_class_of(o.storage_class.as_deref()).to_string(),
            owner: owner.clone(),
        })
        .collect();

    let xml = if is_v2 {
        let response = ListObjectsV2Response {
            name: bucket,
            prefix: maybe_encode(prefix, use_url_encoding),
            max_keys,
            delimiter: delimiter.map(|d| maybe_encode(d, use_url_encoding)),
            is_truncated,
            key_count,
            contents,
            common_prefixes: common_prefixes_encoded,
            // Tokens are opaque and not among the fields encoding-type covers.
            continuation_token: continuation_token_param.clone(),
            next_continuation_token: next_key.as_deref().map(encode_continuation_token),
            start_after: start_after_param
                .clone()
                .map(|v| maybe_encode(v, use_url_encoding)),
            encoding_type,
        };
        to_string(&response).map_err(S3Error::internal)?
    } else {
        let response = ListObjectsV1Response {
            name: bucket,
            prefix: maybe_encode(prefix, use_url_encoding),
            marker: marker_param
                .clone()
                .map(|v| maybe_encode(v, use_url_encoding))
                .unwrap_or_default(),
            max_keys,
            delimiter: delimiter.map(|d| maybe_encode(d, use_url_encoding)),
            is_truncated,
            contents,
            common_prefixes: common_prefixes_encoded,
            // V1 clients that see no NextMarker fall back to the last key they
            // were sent, so sending it is belt and braces -- but a listing
            // rolled up by a delimiter can end on a common prefix, which is
            // not among the keys, and then the fallback would resume in the
            // wrong place.
            next_marker: next_key.clone().map(|k| maybe_encode(k, use_url_encoding)),
            encoding_type,
        };
        to_string(&response).map_err(S3Error::internal)?
    };

    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
    )
        .into_response())
}

/// Handler for PUT Create Bucket
pub async fn create_bucket(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(bucket): Path<String>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::response::Response, S3Error> {
    super::validate_names(&bucket, None)?;
    if all_query.iter().any(|(k, _)| k == "policy") {
        return put_bucket_policy(method, uri, bucket, all_query, state, headers, body).await;
    }

    // PUT /bucket?lifecycle
    if all_query.iter().any(|(k, _)| k == "lifecycle") {
        return put_bucket_lifecycle(method, uri, bucket, all_query, state, headers, body).await;
    }

    // PUT /bucket?versioning — versioning is not supported; return NotImplemented
    // so SDK sets isVersioningSupported=false and skips all versioning tests gracefully
    if all_query.iter().any(|(k, _)| k == "versioning") {
        let (_params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        return Err(S3Error::new(
            S3ErrorCode::NotImplemented,
            "A header you provided implies functionality that is not implemented",
            StatusCode::NOT_IMPLEMENTED,
        ));
    }

    // PUT /bucket?object-lock
    if all_query.iter().any(|(k, _)| k == "object-lock") {
        let (params, signed_hash) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, "object-lock").await?;
        let body_bytes = super::read_signed_body(body, 1024 * 1024, &signed_hash).await?;
        let xml = String::from_utf8_lossy(&body_bytes).to_string();
        state
            .bucket_meta
            .set_object_lock_config(&bucket, xml)
            .await?;
        tracing::info!(bucket = %bucket, "Set object lock configuration");
        return Ok(StatusCode::OK.into_response());
    }

    // PUT /bucket?<config sub-resource>: store the XML body
    const CONFIG_PUT_SUB: &[&str] = &[
        "tagging",
        "acl",
        "cors",
        "website",
        "logging",
        "replication",
        "notification",
        "accelerate",
        "requestPayment",
        "encryption",
        "intelligent-tiering",
        "inventory",
        "metrics",
        "ownershipControls",
        "publicAccessBlock",
    ];
    if let Some((config_type, _)) = all_query
        .iter()
        .find(|(k, _)| CONFIG_PUT_SUB.contains(&k.as_str()))
    {
        let config_type = config_type.clone();
        let (params, signed_hash) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, &config_type).await?;
        let body_bytes = super::read_signed_body(body, 1024 * 1024, &signed_hash).await?;
        let xml = String::from_utf8_lossy(&body_bytes).to_string();
        if config_type == "cors" {
            super::cors::validate(&xml)?;
        }
        state
            .bucket_meta
            .set_bucket_config(&bucket, &config_type, xml)
            .await?;
        tracing::info!(bucket = %bucket, config_type = %config_type, "PUT bucket config");
        return Ok(StatusCode::OK.into_response());
    }

    tracing::info!(bucket = %bucket, "Create Bucket");

    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    // Object lock on bucket creation is not supported
    if headers
        .get("x-amz-bucket-object-lock-enabled")
        .and_then(|h| h.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return Err(S3Error::new(
            S3ErrorCode::NotImplemented,
            "A header you provided implies functionality that is not implemented",
            StatusCode::NOT_IMPLEMENTED,
        ));
    }

    let caller = super::Caller::load(&state, &params).await?;
    caller.check_not_denied("s3:CreateBucket", &format!("arn:aws:s3:::{bucket}"))?;
    if state.bucket_meta.bucket_exists(&bucket).await? {
        let owner = state.bucket_meta.get_bucket_owner(&bucket).await?;
        if !caller.owns(owner.as_deref()) {
            return Err(S3Error::new(
                S3ErrorCode::BucketAlreadyExists,
                "The requested bucket name is not available. Please select a different name.",
                StatusCode::CONFLICT,
            ));
        }
        return Err(S3Error::new(
            S3ErrorCode::BucketAlreadyOwnedByYou,
            "Your previous request to create the named bucket succeeded and you already own it.",
            StatusCode::CONFLICT,
        ));
    }

    let _room = crate::limits::room_for_bucket(&state, &caller.user_id).await?;
    state
        .bucket_meta
        .create_bucket(&bucket, &caller.user_id)
        .await?;
    state.storage.create_bucket(&bucket).await?;

    Ok(StatusCode::OK.into_response())
}

/// Handler for DELETE Bucket
pub async fn delete_bucket(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(bucket): Path<String>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    super::validate_names(&bucket, None)?;
    if all_query.iter().any(|(k, _)| k == "policy") {
        return delete_bucket_policy(method, uri, bucket, all_query, state, headers).await;
    }

    // DELETE /bucket?lifecycle
    if all_query.iter().any(|(k, _)| k == "lifecycle") {
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, "lifecycle").await?;
        state.bucket_meta.delete_bucket_lifecycle(&bucket).await?;
        tracing::info!(bucket = %bucket, "Delete lifecycle");
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    // DELETE /bucket?<config sub-resource> — delete stored config and ack 204
    const CONFIG_DEL_SUB: &[&str] = &[
        "versioning",
        "tagging",
        "cors",
        "acl",
        "website",
        "logging",
        "replication",
        "notification",
        "accelerate",
        "requestPayment",
        "encryption",
        "intelligent-tiering",
        "inventory",
        "metrics",
        "ownershipControls",
        "publicAccessBlock",
    ];
    if let Some((config_type, _)) = all_query
        .iter()
        .find(|(k, _)| CONFIG_DEL_SUB.contains(&k.as_str()))
    {
        let config_type = config_type.clone();
        let (params, _) = validate_auth(
            &state,
            method.as_str(),
            uri.path(),
            &all_query,
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .await?;
        super::validate_settings(&state, &params, method.as_str(), &bucket, &config_type).await?;
        state
            .bucket_meta
            .delete_bucket_config(&bucket, &config_type)
            .await?;
        tracing::info!(bucket = %bucket, config_type = %config_type, "Delete bucket config");
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    super::reject_sub_resource_strictly(&all_query)?;

    tracing::info!(bucket = %bucket, "Delete Bucket");

    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    super::validate_policy(&state, &params, method.as_str(), &bucket, None).await?;

    if !state.bucket_meta.bucket_exists(&bucket).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }

    let objects = state.bucket_meta.list_objects(&bucket).await?;
    if !objects.is_empty() {
        if !super::is_force_delete(&headers) {
            return Err(S3Error::new(
                S3ErrorCode::BucketNotEmpty,
                "The bucket you tried to delete is not empty",
                StatusCode::CONFLICT,
            ));
        }
        super::delete_all(&state, &params, &bucket, &objects).await?;
    }

    state.bucket_meta.delete_bucket(&bucket).await?;
    state.storage.delete_bucket(&bucket).await?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Handler for POST Bucket (e.g. DeleteObjects)
pub async fn bucket_post_handler(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(bucket): Path<String>,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::response::Response, S3Error> {
    super::validate_names(&bucket, None)?;
    if all_query.iter().any(|(k, _)| k == "delete") {
        return delete_objects(method, uri, bucket, all_query, state, headers, body).await;
    }

    // Check if it's a multipart form (Presigned POST)
    if let Some(content_type) = headers.get(axum::http::header::CONTENT_TYPE) {
        if content_type
            .to_str()
            .unwrap_or("")
            .contains("multipart/form-data")
        {
            return super::post_object::post_object(bucket, &state, &headers, body).await;
        }
    }

    Err(S3Error::new(
        S3ErrorCode::MethodNotAllowed,
        "The specified method is not allowed against this resource.",
        StatusCode::METHOD_NOT_ALLOWED,
    ))
}

async fn delete_objects(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::response::Response, S3Error> {
    let body_bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .map_err(S3Error::internal)?;

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&body_bytes);
    let payload_hash = hex::encode(hasher.finalize());

    let (params, signed_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        &payload_hash,
    )
    .await?;
    super::check_signed_body(&signed_hash, &body_bytes)?;

    let req: DeleteObjectsRequest = quick_xml::de::from_reader(&body_bytes[..]).map_err(|e| {
        S3Error::new(
            S3ErrorCode::MalformedXML,
            format!("Invalid Delete XML: {}", e),
            StatusCode::BAD_REQUEST,
        )
    })?;

    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    for DeleteObjectEntry { key } in req.objects {
        // Each key is a request of its own: what the policy says about it
        // decides, and a refusal does not keep the others from being deleted.
        let result = async {
            super::validate_names(&bucket, Some(&key))?;
            super::validate_policy(&state, &params, "DELETE", &bucket, Some(&key)).await?;
            let _guard = state.key_locks.lock(&bucket, &key).await;
            state.storage.delete(&bucket, &key).await?;
            state.bucket_meta.delete_object(&bucket, &key).await?;
            Ok::<_, S3Error>(())
        }
        .await;
        match result {
            Ok(()) => deleted.push(DeletedEntry { key }),
            Err(S3Error::S3(code, message, _)) => {
                errors.push(DeleteErrorEntry { key, code, message })
            }
            Err(e) => return Err(e),
        }
    }

    // quiet=true omits successfully deleted entries but still requires a 200 + XML body
    let response_deleted = if req.quiet.unwrap_or(false) {
        vec![]
    } else {
        deleted
    };
    let response = DeleteObjectsResponse {
        deleted: response_deleted,
        errors,
    };
    let xml = to_string(&response).map_err(S3Error::internal)?;
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
    )
        .into_response())
}

async fn get_bucket_policy(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    super::validate_settings(&state, &params, method.as_str(), &bucket, "policy").await?;

    let policy = state.bucket_meta.get_bucket_policy(&bucket).await?;
    if let Some(policy) = policy {
        Ok(axum::Json(policy).into_response())
    } else {
        Err(S3Error::new(
            S3ErrorCode::NoSuchBucketPolicy,
            "The bucket policy does not exist.",
            StatusCode::NOT_FOUND,
        ))
    }
}

async fn put_bucket_policy(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::response::Response, S3Error> {
    // For PUT policy, we need the body hash
    let body_bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .map_err(S3Error::internal)?;

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&body_bytes);
    let payload_hash = hex::encode(hasher.finalize());

    let (params, signed_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        &payload_hash,
    )
    .await?;
    super::check_signed_body(&signed_hash, &body_bytes)?;

    super::validate_settings(&state, &params, method.as_str(), &bucket, "policy").await?;

    use crate::auth::policy::PolicyEvaluator;
    let malformed = |message| {
        S3Error::new(
            S3ErrorCode::MalformedPolicy,
            message,
            StatusCode::BAD_REQUEST,
        )
    };
    let policy: crate::metadata::bucket::BucketPolicy = serde_json::from_slice(&body_bytes)
        .map_err(|e| malformed(format!("Invalid policy JSON: {e}")))?;
    PolicyEvaluator::validate(&policy).map_err(malformed)?;
    if PolicyEvaluator::is_public(&policy) {
        if super::public_access_block(&state, &bucket)
            .await?
            .block_policy
        {
            return Err(S3Error::new(
                S3ErrorCode::AccessDenied,
                "Public policies are blocked by the BlockPublicPolicy setting of this bucket",
                StatusCode::FORBIDDEN,
            ));
        }
        tracing::warn!(bucket = %bucket, "The new bucket policy applies to everybody");
    }

    state.bucket_meta.set_bucket_policy(&bucket, policy).await?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn get_bucket_location(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    super::validate_location(&state, &params, &bucket).await?;

    if !state.bucket_meta.bucket_exists(&bucket).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }

    let response = GetBucketLocationResponse {
        location: "us-east-1".to_string(),
    };

    let xml = to_string(&response).map_err(S3Error::internal)?;
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}", xml),
    )
        .into_response())
}

async fn delete_bucket_policy(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;

    super::validate_settings(&state, &params, method.as_str(), &bucket, "policy").await?;

    state.bucket_meta.delete_bucket_policy(&bucket).await?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_multipart_uploads(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;
    super::validate_policy(&state, &params, method.as_str(), &bucket, None).await?;

    let prefix = all_query
        .iter()
        .find(|(k, _)| k == "prefix")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let uploads = state
        .multipart_meta
        .list_multipart_uploads(&bucket, prefix)
        .await?;

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListMultipartUploadsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Bucket>{}</Bucket><KeyMarker/><UploadIdMarker/><MaxUploads>1000</MaxUploads>\
         <IsTruncated>false</IsTruncated>",
        bucket
    );
    // Who started an upload is not recorded.
    let owner = super::xml_escape(&Owner::of(&state, &bucket).await?.id);
    for u in &uploads {
        xml.push_str(&format!(
            "<Upload><Key>{}</Key><UploadId>{}</UploadId>\
             <Initiator><ID>{owner}</ID><DisplayName>{owner}</DisplayName></Initiator>\
             <Owner><ID>{owner}</ID><DisplayName>{owner}</DisplayName></Owner>\
             <StorageClass>{}</StorageClass>\
             <Initiated>{}</Initiated></Upload>",
            super::xml_escape(&u.key),
            u.upload_id,
            super::xml_escape(storage_class_of(u.storage_class.as_deref())),
            u.initiated.format("%Y-%m-%dT%H:%M:%S.000Z")
        ));
    }
    xml.push_str("</ListMultipartUploadsResult>");

    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/xml")],
        xml,
    )
        .into_response())
}

async fn get_bucket_lifecycle(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let (params, _) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    .await?;
    super::validate_settings(&state, &params, method.as_str(), &bucket, "lifecycle").await?;

    match state.bucket_meta.get_bucket_lifecycle(&bucket).await? {
        Some(xml) => Ok((
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response()),
        None => Err(crate::error::missing_config_error("lifecycle")),
    }
}

async fn put_bucket_lifecycle(
    method: axum::http::Method,
    uri: axum::http::Uri,
    bucket: String,
    all_query: Vec<(String, String)>,
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::response::Response, S3Error> {
    let body_bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .map_err(S3Error::internal)?;

    use sha2::Digest;
    let payload_hash = hex::encode(sha2::Sha256::new().chain_update(&body_bytes).finalize());

    let (params, signed_hash) = validate_auth(
        &state,
        method.as_str(),
        uri.path(),
        &all_query,
        &headers,
        &payload_hash,
    )
    .await?;
    super::check_signed_body(&signed_hash, &body_bytes)?;
    super::validate_settings(&state, &params, method.as_str(), &bucket, "lifecycle").await?;

    let xml = String::from_utf8(body_bytes.to_vec()).map_err(S3Error::internal)?;
    state.bucket_meta.set_bucket_lifecycle(&bucket, xml).await?;
    tracing::info!(bucket = %bucket, "PUT lifecycle");
    Ok(StatusCode::OK.into_response())
}

async fn get_metrics() -> Result<axum::response::Response, S3Error> {
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/plain")],
        "maxios3_metrics 1\n".to_string(),
    )
        .into_response())
}

#[cfg(test)]
mod pagination_tests {
    use super::{decode_continuation_token, encode_continuation_token, paginate_listing};

    /// Build a listing of bare keys, as the handler does after merging objects
    /// and common prefixes.
    fn listing(keys: &[&str]) -> Vec<(String, ())> {
        keys.iter().map(|k| (k.to_string(), ())).collect()
    }

    fn keys(page: &[(String, ())]) -> Vec<String> {
        page.iter().map(|(k, _)| k.clone()).collect()
    }

    /// Regression: a truncated listing used to come back without any resume
    /// key, so a client asking for the next page got the first one again --
    /// for ever. One run of Mint's minio-java suite sent 8924 identical
    /// ListObjects requests before it gave up.
    ///
    /// Truncation and a resume key must always appear together.
    #[test]
    fn a_truncated_page_always_carries_a_resume_key() {
        let (page, truncated, next) = paginate_listing(listing(&["a", "b", "c"]), None, 2);
        assert_eq!(keys(&page), ["a", "b"]);
        assert!(truncated);
        assert_eq!(next.as_deref(), Some("b"));
    }

    #[test]
    fn a_complete_page_carries_none() {
        let (page, truncated, next) = paginate_listing(listing(&["a", "b"]), None, 2);
        assert_eq!(keys(&page), ["a", "b"]);
        assert!(!truncated);
        assert_eq!(next, None);
    }

    /// The property that matters: following the resume key to the end visits
    /// every entry exactly once and stops.
    #[test]
    fn paging_through_visits_every_entry_once() {
        let all: Vec<String> = (0..25).map(|i| format!("key-{:02}", i)).collect();
        let refs: Vec<&str> = all.iter().map(|s| s.as_str()).collect();

        let mut seen: Vec<String> = Vec::new();
        let mut resume: Option<String> = None;
        for _ in 0..100 {
            let (page, truncated, next) = paginate_listing(listing(&refs), resume.as_deref(), 4);
            seen.extend(keys(&page));
            if !truncated {
                break;
            }
            resume = Some(next.expect("a truncated page must say where to resume"));
        }
        assert_eq!(seen, all, "every key exactly once, in order");
    }

    /// Resuming is exclusive: the key handed back is not served again.
    #[test]
    fn the_resume_key_is_not_repeated() {
        let (page, _, _) = paginate_listing(listing(&["a", "b", "c"]), Some("a"), 2);
        assert_eq!(keys(&page), ["b", "c"]);
    }

    #[test]
    fn resuming_past_the_end_yields_nothing() {
        let (page, truncated, next) = paginate_listing(listing(&["a", "b"]), Some("z"), 10);
        assert!(page.is_empty());
        assert!(!truncated);
        assert_eq!(next, None);
    }

    /// A zero limit must not claim truncation: there would be no key to resume
    /// from, which is the looping shape again.
    #[test]
    fn a_zero_limit_is_never_truncated() {
        let (page, truncated, next) = paginate_listing(listing(&["a", "b"]), None, 0);
        assert!(page.is_empty());
        assert!(
            !truncated,
            "IsTruncated=true with no resume key strands the client"
        );
        assert_eq!(next, None);
    }

    /// Objects and common prefixes are paginated as one sequence, so a page
    /// boundary can fall on a prefix and the resume key is then that prefix.
    #[test]
    fn a_page_can_end_on_a_common_prefix() {
        let (page, truncated, next) =
            paginate_listing(listing(&["a.txt", "dir1/", "dir2/", "m.txt"]), None, 3);
        assert_eq!(keys(&page), ["a.txt", "dir1/", "dir2/"]);
        assert!(truncated);
        assert_eq!(next.as_deref(), Some("dir2/"));
    }

    /// Ordering is by UTF-8 bytes, which is what S3 specifies -- not by any
    /// locale-aware collation a database might apply.
    #[test]
    fn comparison_is_by_bytes_not_collation() {
        // Under a typical locale collation "a" sorts before "B"; by bytes it
        // does not, and resuming after "B" must still yield "a".
        let (page, _, _) = paginate_listing(listing(&["B", "a"]), Some("B"), 10);
        assert_eq!(keys(&page), ["a"]);
    }

    // ── Continuation tokens ───────────────────────────────────────────────────

    #[test]
    fn a_token_round_trips() {
        for key in ["simple.txt", "dir/with spaces/ümlaut.txt", "a+b=c&d", ""] {
            let token = encode_continuation_token(key);
            assert_eq!(decode_continuation_token(&token).unwrap(), key);
        }
    }

    #[test]
    fn a_token_is_not_the_bare_key() {
        // Opaque by contract: clients must not read or construct one.
        assert_ne!(encode_continuation_token("obj-2.txt"), "obj-2.txt");
    }

    #[test]
    fn a_token_we_did_not_issue_is_rejected() {
        // Guessing at it would silently skip or repeat part of the listing.
        assert!(decode_continuation_token("not base64!!!").is_err());
        assert!(decode_continuation_token("////").is_err());
    }
}
