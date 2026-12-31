//! PostObject: uploads from an HTML form, authorised by a signed policy.
//!
//! Such a request has no Authorization header. The form carries a policy
//! document instead, which names what may be uploaded and until when, and a
//! signature over it. Whoever holds valid credentials hands both to somebody
//! who does not, typically a browser. Everything in the form is therefore
//! chosen by a stranger unless the policy pins it down.

use super::multipart::{metadata_from_headers, validate_amz_checksum, validate_storage_class};
use crate::checksum::{self, CHECKSUM_ALGORITHMS, CHECKSUM_TYPE, FULL_OBJECT};
use crate::limits;
use crate::{AppState, S3Error, S3ErrorCode, S3ObjectMetadata, SigV4Params};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::collections::HashMap;

/// Limit for all fields before the file together, as in S3. They are read
/// before the signature can be checked, so anybody can send them.
const MAX_FORM_FIELDS: usize = 20 * 1024;
/// S3's limit for a single upload.
const MAX_FILE_SIZE: u64 = 5 * 1024 * 1024 * 1024;

/// Fields that prove who made the policy and so cannot be part of it.
const NOT_IN_POLICY: &[&str] = &["policy", "x-amz-signature", "awsaccesskeyid", "signature"];

type Fields = HashMap<String, String>;

fn denied(message: impl Into<String>) -> S3Error {
    S3Error::new(S3ErrorCode::AccessDenied, message, StatusCode::FORBIDDEN)
}

fn bad_request(code: S3ErrorCode, message: impl Into<String>) -> S3Error {
    S3Error::new(code, message, StatusCode::BAD_REQUEST)
}

fn malformed(e: impl std::fmt::Display) -> S3Error {
    tracing::debug!(error = %e, "Malformed form upload");
    bad_request(
        S3ErrorCode::MalformedPOSTRequest,
        "The body of your POST request is not well-formed multipart/form-data.",
    )
}

pub async fn post_object(
    bucket: String,
    state: &AppState,
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<Response, S3Error> {
    let boundary = headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| multer::parse_boundary(v).ok())
        .ok_or_else(|| malformed("no boundary"))?;
    let mut form = multer::Multipart::new(body.into_data_stream(), boundary);

    let (mut fields, mut file) = read_fields(&mut form).await?;

    // Browsers may send a whole path as the name of the file.
    let file_name = file.file_name().unwrap_or_default();
    let file_name = file_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let key = fields
        .get("key")
        .ok_or_else(|| bad_request(S3ErrorCode::InvalidArgument, "Missing key in form"))?
        .replace("${filename}", file_name);
    // The policy is checked against what will really be stored.
    fields.insert("key".to_string(), key.clone());

    // Nothing of the file has been read so far, and nothing will be unless
    // the request turns out to be authorised.
    let params = authenticate(state, &fields).await?;
    let limits = check_policy(&fields, &bucket, chrono::Utc::now())?;
    super::validate_names(&bucket, Some(&key))?;
    super::validate_policy(state, &params, "POST", &bucket, Some(&key)).await?;
    if !state.bucket_meta.bucket_exists(&bucket).await? {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }
    if fields.contains_key("tagging") {
        // Better than to drop the tags and report success.
        return Err(S3Error::new(
            S3ErrorCode::NotImplemented,
            "The tagging field is not supported in form uploads.",
            StatusCode::NOT_IMPLEMENTED,
        ));
    }

    let mut data = Vec::new();
    while let Some(chunk) = file.chunk().await.map_err(malformed)? {
        if (data.len() + chunk.len()) as u64 > limits.max {
            return Err(bad_request(
                S3ErrorCode::EntityTooLarge,
                "Your proposed upload exceeds the maximum allowed size",
            ));
        }
        data.extend_from_slice(&chunk);
    }
    if (data.len() as u64) < limits.min {
        return Err(bad_request(
            S3ErrorCode::EntityTooSmall,
            "Your proposed upload is smaller than the minimum allowed size",
        ));
    }

    // From here on a field means what the header of that name means on a PUT.
    let object_headers: HeaderMap = fields
        .iter()
        .filter_map(|(k, v)| Some((k.parse::<HeaderName>().ok()?, header_value(v)?)))
        .collect();
    let mut metadata = metadata_from_headers(&object_headers);
    let mut response_headers = HeaderMap::new();
    for (hdr, algo, _) in CHECKSUM_ALGORITHMS {
        if let Some(value) = fields.get(*hdr) {
            validate_amz_checksum(algo, &data, value)?;
            metadata.insert(hdr.to_string(), value.clone());
            metadata.insert(CHECKSUM_TYPE.to_string(), FULL_OBJECT.to_string());
            if let Some(v) = header_value(value) {
                response_headers.insert(checksum::header_of(algo), v);
            }
        }
    }
    let storage_class = validate_storage_class(&object_headers)?;

    let _guard = state.key_locks.lock(&bucket, &key).await;
    let _room = limits::room_for_object(state, &bucket, &key, data.len() as u64).await?;
    let (size, md5) = state
        .storage
        .put_bytes(&bucket, &key, data.into(), "UNSIGNED-PAYLOAD")
        .await?;
    state
        .bucket_meta
        .save_object(S3ObjectMetadata {
            bucket: bucket.clone(),
            key: key.clone(),
            size,
            // Not the type given with the file: no policy covers that one.
            content_type: fields
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            checksum: md5.clone(),
            metadata: serde_json::to_string(&metadata).ok(),
            storage_class,
            created_at: chrono::Utc::now(),
        })
        .await?;

    let etag = format!("\"{md5}\"");
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    let location = format!("http://{host}/{bucket}/{}", encode(&key, true));
    response_headers.insert(header::ETAG, etag.parse().map_err(S3Error::internal)?);

    // The policy has to cover this field like any other, so it cannot be used
    // to send people somewhere its author did not intend.
    if let Some(target) = fields.get("success_action_redirect") {
        let separator = if target.contains('?') { '&' } else { '?' };
        let target = format!(
            "{target}{separator}bucket={}&key={}&etag={}",
            encode(&bucket, false),
            encode(&key, false),
            encode(&etag, false)
        );
        if let (true, Some(v)) = (target.starts_with("http"), header_value(&target)) {
            response_headers.insert(header::LOCATION, v);
            return Ok((StatusCode::SEE_OTHER, response_headers).into_response());
        }
    }
    if let Some(v) = header_value(&location) {
        response_headers.insert(header::LOCATION, v);
    }
    match fields.get("success_action_status").map(String::as_str) {
        Some("200") => Ok((StatusCode::OK, response_headers).into_response()),
        Some("201") => {
            response_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml"),
            );
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PostResponse><Location>{}</Location>\
                 <Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></PostResponse>",
                super::xml_escape(&location),
                super::xml_escape(&bucket),
                super::xml_escape(&key),
                super::xml_escape(&etag)
            );
            Ok((StatusCode::CREATED, response_headers, xml).into_response())
        }
        _ => Ok((StatusCode::NO_CONTENT, response_headers).into_response()),
    }
}

/// Unlike `from_str`, this keeps non-ASCII text such as UTF-8 metadata.
fn header_value(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_bytes(value.as_bytes()).ok()
}

/// Percent-encodes everything but unreserved characters.
fn encode(value: &str, keep_slash: bool) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const ALL: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    const PATH: &AsciiSet = &ALL.remove(b'/');
    utf8_percent_encode(value, if keep_slash { PATH } else { ALL }).to_string()
}

/// Reads the fields up to the file, which has to be the last one: S3 ignores
/// whatever follows it. Names are not case sensitive and come back lowercase.
async fn read_fields(
    form: &mut multer::Multipart<'static>,
) -> Result<(Fields, multer::Field<'static>), S3Error> {
    let mut fields = Fields::new();
    let mut total = 0;
    while let Some(mut field) = form.next_field().await.map_err(malformed)? {
        let name = field.name().unwrap_or_default().to_ascii_lowercase();
        if name == "file" {
            return Ok((fields, field));
        }
        if name.is_empty() {
            return Err(malformed("a field has no name"));
        }
        let mut value = Vec::new();
        total += name.len();
        while let Some(chunk) = field.chunk().await.map_err(malformed)? {
            total += chunk.len();
            if total > MAX_FORM_FIELDS {
                return Err(bad_request(
                    S3ErrorCode::MaxPostPreDataLengthExceededError,
                    "Your POST request fields preceding the upload file were too large.",
                ));
            }
            value.extend_from_slice(&chunk);
        }
        let value = String::from_utf8(value).map_err(malformed)?;
        // With two values, the one checked might not be the one used.
        if fields.insert(name.clone(), value).is_some() {
            return Err(bad_request(
                S3ErrorCode::InvalidArgument,
                format!("The form field {name} was sent more than once."),
            ));
        }
    }
    Err(malformed("no file"))
}

/// Checks the signature over the policy and returns who made it.
async fn authenticate(state: &AppState, fields: &Fields) -> Result<SigV4Params, S3Error> {
    let field = |name: &str| {
        fields
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| denied(format!("Access Denied: the form has no {name} field")))
    };
    let policy = field("policy")?;

    let v4 = fields.contains_key("x-amz-signature");
    let (access_key, scope, signature) = if v4 {
        if field("x-amz-algorithm")? != "AWS4-HMAC-SHA256" {
            return Err(denied("Only AWS4-HMAC-SHA256 is supported"));
        }
        let (access_key, scope) = field("x-amz-credential")?
            .split_once('/')
            .ok_or_else(|| denied("Malformed x-amz-credential"))?;
        (access_key, scope, field("x-amz-signature")?)
    } else {
        (field("awsaccesskeyid")?, "", field("signature")?)
    };

    let user = state
        .user_meta
        .get_user(access_key)
        .await?
        .ok_or_else(|| denied("Invalid Access Key"))?;
    if let Some(reason) = user.refusal(chrono::Utc::now()) {
        return Err(denied(reason));
    }
    if user.read_only {
        return Err(denied("This access key is read-only"));
    }
    let valid = if v4 {
        state
            .auth
            .validate_post_policy(policy, scope, signature, &user.secret_key)
    } else {
        state
            .auth
            .validate_post_policy_sigv2(policy, signature, &user.secret_key)
    };
    if !valid {
        return Err(S3Error::new(
            S3ErrorCode::SignatureDoesNotMatch,
            "The request signature we calculated does not match the signature you provided.",
            StatusCode::FORBIDDEN,
        ));
    }
    super::note_use(state, access_key).await;
    Ok(SigV4Params {
        access_key: access_key.to_string(),
        credential_scope: scope.to_string(),
        signed_headers: Vec::new(),
        signature: signature.to_string(),
        is_presigned: true,
        expires: None,
        amz_date: None,
    })
}

/// How large the file may be, both ends inclusive.
#[derive(Debug, PartialEq, Eq)]
struct SizeLimits {
    min: u64,
    max: u64,
}

/// Checks the form against its policy: not expired, every condition met, and
/// no field that the policy does not mention.
fn check_policy(
    fields: &Fields,
    bucket: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SizeLimits, S3Error> {
    let invalid = |why: &str| {
        bad_request(
            S3ErrorCode::InvalidPolicyDocument,
            format!("Invalid Policy: {why}"),
        )
    };
    let refused = |why: String| denied(format!("Invalid according to Policy: {why}"));

    let policy: serde_json::Value = fields
        .get("policy")
        .and_then(|p| BASE64.decode(p).ok())
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or_else(|| invalid("not a base64-encoded JSON document."))?;
    let expiration = policy["expiration"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or_else(|| invalid("missing or malformed expiration."))?;
    if now >= expiration {
        return Err(refused("Policy expired.".into()));
    }
    let conditions = policy["conditions"]
        .as_array()
        .ok_or_else(|| invalid("missing conditions."))?;

    let mut limits = SizeLimits {
        min: 0,
        max: MAX_FILE_SIZE,
    };
    let mut covered = std::collections::HashSet::new();
    let mut check = |operator: &str, name: &str, wanted: &str| {
        let name = name.to_ascii_lowercase();
        // The bucket is the one addressed, whatever the form says.
        let actual = match name.as_str() {
            "bucket" => bucket,
            _ => fields.get(&name).map_or("", String::as_str),
        };
        let holds = match operator {
            "eq" => actual == wanted,
            "starts-with" => actual.starts_with(wanted),
            _ => return Err(invalid("unknown condition.")),
        };
        if !holds {
            return Err(refused(format!(
                "Policy Condition failed: [\"{operator}\", \"${name}\", \"{wanted}\"]"
            )));
        }
        covered.insert(name);
        Ok(())
    };
    for condition in conditions {
        match condition {
            serde_json::Value::Object(pairs) => {
                for (name, wanted) in pairs {
                    let wanted = wanted
                        .as_str()
                        .ok_or_else(|| invalid("a condition value is not a string."))?;
                    check("eq", name, wanted)?;
                }
            }
            serde_json::Value::Array(parts) if parts.len() == 3 => {
                let operator = parts[0].as_str().unwrap_or_default().to_ascii_lowercase();
                if operator == "content-length-range" {
                    // Some SDKs write the bounds as strings.
                    let bound = |v: &serde_json::Value| {
                        v.as_u64()
                            .or_else(|| v.as_str()?.parse().ok())
                            .ok_or_else(|| invalid("malformed content-length-range."))
                    };
                    // Of several ranges, all have to hold.
                    limits.min = limits.min.max(bound(&parts[1])?);
                    limits.max = limits.max.min(bound(&parts[2])?);
                    continue;
                }
                let name = parts[1].as_str().and_then(|n| n.strip_prefix('$'));
                match (name, parts[2].as_str()) {
                    (Some(name), Some(wanted)) => check(&operator, name, wanted)?,
                    _ => return Err(invalid("malformed condition.")),
                }
            }
            _ => return Err(invalid("malformed condition.")),
        }
    }

    let mut extra: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|name| {
            !covered.contains(*name)
                && !NOT_IN_POLICY.contains(name)
                && !name.starts_with("x-ignore-")
        })
        .collect();
    extra.sort_unstable();
    if !extra.is_empty() {
        return Err(refused(format!("Extra input fields: {}", extra.join(", "))));
    }
    // Covered means compared with the address, not with the field.
    if fields.get("bucket").is_some_and(|b| b != bucket) {
        return Err(refused("the form names another bucket.".into()));
    }
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(conditions: &str, pairs: &[(&str, &str)]) -> Fields {
        let policy =
            format!(r#"{{"expiration":"2030-01-01T00:00:00Z","conditions":{conditions}}}"#);
        let mut fields: Fields = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        fields.insert("policy".into(), BASE64.encode(policy));
        fields.insert("x-amz-signature".into(), "s".into());
        fields
    }

    fn check(fields: &Fields) -> Result<SizeLimits, String> {
        let now = "2026-12-27T00:00:00Z".parse().unwrap();
        check_policy(fields, "bkt", now).map_err(|e| match e {
            S3Error::S3(code, message, _) => format!("{code:?}: {message}"),
            other => panic!("{other:?}"),
        })
    }

    #[test]
    fn a_form_that_meets_its_policy_is_accepted() {
        let fields = form(
            r#"[{"bucket":"bkt"},["starts-with","$key","user/"],["eq","$Content-Type","text/plain"],
                ["content-length-range",1,"100"],["content-length-range",5,200]]"#,
            &[
                ("key", "user/a.txt"),
                ("content-type", "text/plain"),
                ("bucket", "bkt"),
                ("x-ignore-this", "x"),
            ],
        );
        assert_eq!(check(&fields), Ok(SizeLimits { min: 5, max: 100 }));
    }

    #[test]
    fn whatever_the_policy_does_not_allow_is_refused() {
        let refused = |conditions, pairs: &[(&str, &str)], why: &str| {
            let error = check(&form(conditions, pairs)).unwrap_err();
            assert!(error.starts_with("AccessDenied"), "{error}");
            assert!(error.contains(why), "{error}");
        };
        let key = r#"[["starts-with","$key","user/"]]"#;
        refused(
            key,
            &[("key", "other/a")],
            r#"["starts-with", "$key", "user/"]"#,
        );
        refused(key, &[], "Policy Condition failed");
        // Not mentioned by the policy, so the uploader made it up.
        refused(
            key,
            &[("key", "user/a"), ("content-type", "text/html")],
            "Extra input fields: content-type",
        );
        refused("[]", &[("key", "a")], "Extra input fields: key");
        // Signed for another bucket.
        refused(r#"[{"bucket":"other"}]"#, &[], "$bucket");
        refused(
            r#"[{"bucket":"bkt"}]"#,
            &[("bucket", "other")],
            "another bucket",
        );
    }

    #[test]
    fn an_expired_or_broken_policy_is_refused() {
        let fields = form("[]", &[]);
        let expiry = "2030-01-01T00:00:00Z".parse().unwrap();
        assert!(check_policy(&fields, "bkt", expiry).is_err());

        for conditions in [
            "{}",
            r#"["eq"]"#,
            r#"[["eq","key","a"]]"#,
            r#"[["like","$key","a"]]"#,
            r#"[["content-length-range",-1,5]]"#,
            r#"[{"key":1}]"#,
        ] {
            let error = check(&form(conditions, &[("key", "a")])).unwrap_err();
            assert!(
                error.starts_with("InvalidPolicyDocument"),
                "{conditions}: {error}"
            );
        }
        let mut fields = form("[]", &[]);
        fields.insert("policy".into(), "%%%".into());
        assert!(check(&fields)
            .unwrap_err()
            .starts_with("InvalidPolicyDocument"));
        fields.remove("policy");
        assert!(check(&fields).is_err());
    }

    // Computed with Python's hmac module.
    #[test]
    fn policy_signatures_match_independent_reference_values() {
        const POLICY: &str = "eyJleHBpcmF0aW9uIjoiMjAzMC0wMS0wMVQwMDowMDowMFoiLCJjb25kaXRpb25zIjpbWyJlcSIsIiRrZXkiLCJrIl1dfQ==";
        const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        const V4: &str = "27b0fb7fc3054d10556779ff006481e3106f16cff5993b3d69da775b888ed797";
        const V2: &str = "+yGEkmKfZZRa3tojccbfU2wlqf4=";
        let auth = crate::SignatureValidator::new();
        let v4 = |policy, scope, sig, secret| auth.validate_post_policy(policy, scope, sig, secret);
        let scope = "20261227/us-east-1/s3/aws4_request";
        assert!(v4(POLICY, scope, V4, SECRET));
        assert!(!v4(POLICY, scope, V4, "other"));
        assert!(!v4("e30=", scope, V4, SECRET));
        assert!(!v4(
            POLICY,
            "20261228/us-east-1/s3/aws4_request",
            V4,
            SECRET
        ));
        assert!(!v4(POLICY, "20261227/us-east-1/s3", V4, SECRET));
        assert!(!v4(POLICY, scope, "", SECRET));

        assert!(auth.validate_post_policy_sigv2(POLICY, V2, SECRET));
        assert!(!auth.validate_post_policy_sigv2(POLICY, V2, "other"));
        assert!(!auth.validate_post_policy_sigv2(POLICY, "", SECRET));
    }
}
