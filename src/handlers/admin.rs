// Handlers for the minimal user management admin API.
// All endpoints are protected by SigV4 authentication and require the caller
// to be a user whose `user_id` is "admin", or one whose policies allow them the
// action.
//
// Endpoints:
//   GET    /minio/v1/admin/listusers                         — list all users
//   PUT    /minio/v1/admin/adduser?accessKey=X               — create / replace a user
//   DELETE /minio/v1/admin/removeuser?accessKey=X            — delete a user
//   PUT    /minio/v1/admin/setuserinfo?accessKey=X&status=.. — enable or disable a user
//   GET    /minio/v1/admin/listbuckets                       — all buckets and their owners
//   PUT    /minio/v1/admin/setbucketowner?bucket=B&userId=U  — hand a bucket over

use super::validate_auth;
use crate::auth::{context::RequestContext, identity::IdentityPolicies, policy::PolicyResult};
use crate::{AppState, S3Error, S3ErrorCode, S3User};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

// ── Response type ─────────────────────────────────────────────────────────────

/// What `listusers` reports about a user.
///
/// Deliberately carries no secretKey. The secret *is* the credential: anyone
/// who reads it can sign requests as that user, so a listing endpoint must not
/// hand out every secret in the system in a single response. MinIO's own
/// ListUsers omits it for the same reason. maxios3 offers no way to read a
/// secret back out — a lost secret is replaced with `adduser`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UserInfo {
    /// `expired` only for a key that would work otherwise.
    status: &'static str,
    read_only: bool,
    user_id: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    /// Accurate to some minutes. Nothing for a key that was never used.
    last_used_at: Option<DateTime<Utc>>,
    /// The access keys that created this one and last changed its secret.
    created_by: Option<String>,
    secret_changed_at: Option<DateTime<Utc>>,
    secret_changed_by: Option<String>,
}

/// Leaves out the names of keys that are not in the list itself, such as those
/// of administrators.
pub(super) fn hide_others(keys: &mut BTreeMap<String, UserInfo>) {
    let known: HashSet<String> = keys.keys().cloned().collect();
    for key in keys.values_mut() {
        for by in [&mut key.created_by, &mut key.secret_changed_by] {
            by.take_if(|by| !known.contains(by));
        }
    }
}

impl From<S3User> for UserInfo {
    fn from(user: S3User) -> Self {
        Self {
            status: match (user.is_active, user.refusal(Utc::now())) {
                (false, _) => "disabled",
                (true, Some(_)) => "expired",
                (true, None) => "enabled",
            },
            read_only: user.read_only,
            user_id: user.user_id,
            created_at: user.created_at,
            expires_at: user.expires_at,
            last_used_at: user.last_used_at,
            created_by: user.created_by,
            secret_changed_at: user.secret_changed_at,
            secret_changed_by: user.secret_changed_by,
        }
    }
}

// ── Request body for add_user ─────────────────────────────────────────────────

// A misspelt readOnly must not create a key that can write.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddUserRequest {
    #[serde(rename = "secretKey")]
    secret_key: String,
    #[serde(rename = "userId")]
    user_id: String,
    /// Left out, an existing key keeps its restriction.
    #[serde(rename = "readOnly")]
    read_only: Option<bool>,
    /// Left out, an existing key keeps its date. `null` removes it.
    #[serde(rename = "expiresAt", default, deserialize_with = "given")]
    expires_at: Option<Option<DateTime<Utc>>>,
}

/// Tells `null` from a field that is not there.
fn given<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<DateTime<Utc>>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

// ── Admin auth guard ──────────────────────────────────────────────────────────

/// The administrator who sent a request.
pub(super) struct Admin {
    pub access_key: String,
    /// The hash of the body that was signed.
    pub signed_hash: String,
    user_id: String,
    /// What a partial administrator may do. Nothing for a full one.
    policies: Option<IdentityPolicies>,
}

impl Admin {
    fn may(&self, action: &str, resource: &str) -> Result<bool, S3Error> {
        let Some(policies) = &self.policies else {
            return Ok(true);
        };
        let request = RequestContext::current()?;
        let result = policies.evaluate(&self.user_id, action, resource, &request);
        Ok(result == PolicyResult::Allow)
    }

    fn may_see_user(&self, action: &str, user_id: &str) -> Result<bool, S3Error> {
        self.may(action, &format!("arn:aws:iam:::user/{user_id}"))
    }

    /// Checks whether the keys of a user may be changed. Partial administrators
    /// must not touch the keys of any administrator, including their own ones:
    /// with a key of somebody who may do more, they could do more themselves.
    async fn check_user(
        &self,
        state: &AppState,
        action: &str,
        user_id: &str,
    ) -> Result<(), S3Error> {
        if self.policies.is_none() {
            return Ok(());
        }
        if !self.may_see_user(action, user_id)? {
            return Err(denied(format!("No permission for {action} on {user_id}")));
        }
        let is_admin = user_id == "admin"
            || super::policies_of(state, user_id)
                .await?
                .allow_administration();
        if is_admin {
            return Err(denied(
                "Only a full administrator may change administrators",
            ));
        }
        Ok(())
    }
}

fn denied(message: impl Into<String>) -> S3Error {
    S3Error::new(S3ErrorCode::AccessDenied, message, StatusCode::FORBIDDEN)
}

/// Validates that the request is signed by somebody who may administrate
/// something. The handler has to ask what.
async fn require_some_admin(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
) -> Result<Admin, S3Error> {
    let (params, signed_hash) =
        validate_auth(state, method, uri, query, headers, "UNSIGNED-PAYLOAD").await?;
    let user = state
        .user_meta
        .get_user(&params.access_key)
        .await?
        .ok_or_else(|| denied("User not found"))?;
    let policies = if user.user_id == "admin" {
        None
    } else {
        let policies = super::policies_of(state, &user.user_id).await?;
        if !policies.allow_administration() {
            return Err(denied("Admin access required"));
        }
        Some(policies)
    };
    Ok(Admin {
        access_key: user.access_key,
        signed_hash,
        user_id: user.user_id,
        policies,
    })
}

/// Validates that the request is signed by a user with user_id == "admin".
pub(super) async fn require_admin(
    state: &AppState,
    method: &str,
    uri: &str,
    query: &[(String, String)],
    headers: &axum::http::HeaderMap,
) -> Result<Admin, S3Error> {
    let admin = require_some_admin(state, method, uri, query, headers).await?;
    if admin.policies.is_some() {
        return Err(denied("Only a full administrator may do this"));
    }
    Ok(admin)
}

// ── Checks ────────────────────────────────────────────────────────────────────

pub(super) fn invalid(message: impl Into<String>) -> S3Error {
    S3Error::new(
        S3ErrorCode::InvalidArgument,
        message,
        StatusCode::BAD_REQUEST,
    )
}

pub(super) fn no_such_user(message: String) -> S3Error {
    S3Error::new(S3ErrorCode::NoSuchUser, message, StatusCode::NOT_FOUND)
}

pub(super) fn parameter(query: &[(String, String)], name: &str) -> Result<String, S3Error> {
    query
        .iter()
        .find(|(known, _)| known == name)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| invalid(format!("Missing {name} query parameter")))
}

/// Access keys are a part of the signature header, and user ids one of the
/// principals in policies. Neither has a place for `/`, `,` or `:`.
pub(super) fn check_name(what: &str, name: &str) -> Result<(), S3Error> {
    let valid = |c: char| c.is_ascii_alphanumeric() || "+=.@_-".contains(c);
    if name.is_empty() || name.len() > 128 || !name.chars().all(valid) {
        return Err(invalid(format!(
            "Invalid {what}: use 1 to 128 letters, digits and the characters + = . @ _ -"
        )));
    }
    Ok(())
}

/// Whoever sees a signed request can try out secrets at leisure.
pub(super) fn check_secret(secret: &str) -> Result<(), S3Error> {
    if secret.chars().count() < 8 {
        return Err(invalid("The secretKey needs at least 8 characters"));
    }
    Ok(())
}

pub(super) fn no_such_key(access_key: &str) -> S3Error {
    no_such_user(format!("No access key {access_key}"))
}

pub(super) fn check_expiry(end: Option<DateTime<Utc>>) -> Result<(), S3Error> {
    match end {
        Some(end) if end <= Utc::now() => Err(invalid("expiresAt must be in the future")),
        _ => Ok(()),
    }
}

/// One change at a time, so that two of them cannot remove the last two
/// administrators.
pub(super) static CHANGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Refuses a change that would leave nobody to undo it. `after` is what becomes
/// of the access key, or nothing if it is removed.
async fn keep_an_admin(
    state: &AppState,
    access_key: &str,
    after: Option<&S3User>,
) -> Result<(), S3Error> {
    let users = state.user_meta.list_users().await?;
    if has_admin(&users, access_key, after) {
        return Ok(());
    }
    Err(no_admin_left())
}

fn no_admin_left() -> S3Error {
    S3Error::new(
        S3ErrorCode::InvalidRequest,
        "This would leave no enabled administrator who may make changes",
        StatusCode::CONFLICT,
    )
}

fn has_admin(users: &[S3User], access_key: &str, after: Option<&S3User>) -> bool {
    users
        .iter()
        .filter(|user| user.access_key != access_key)
        .chain(after)
        .any(S3User::is_lasting_admin)
}

// ── Handlers ──────────────────────────────────────────────────────────────────

/// GET /minio/v1/admin/listusers
pub async fn list_users(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;

    let mut map: BTreeMap<String, UserInfo> = BTreeMap::new();
    for user in state.user_meta.list_users().await? {
        if admin.may_see_user("admin:ListUsers", &user.user_id)? {
            map.insert(user.access_key.clone(), user.into());
        }
    }

    if admin.policies.is_some() {
        hide_others(&mut map);
    }
    Ok(axum::Json(map))
}

/// PUT /minio/v1/admin/adduser?accessKey=X
/// Body: {"secretKey": "...", "userId": "...", "readOnly": false, "expiresAt": null}
pub async fn add_user(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;
    let access_key = parameter(&all_query, "accessKey")?;

    let body_bytes = super::read_signed_body(body, 1024 * 1024, &admin.signed_hash).await?;
    let req: AddUserRequest = serde_json::from_slice(&body_bytes)
        .map_err(|e| invalid(format!("Invalid JSON body: {e}")))?;
    check_name("accessKey", &access_key)?;
    check_name("userId", &req.user_id)?;
    check_secret(&req.secret_key)?;
    check_expiry(req.expires_at.flatten())?;

    let _guard = CHANGES.lock().await;
    let existing = state.user_meta.get_user(&access_key).await?;
    let affected = existing.iter().map(|user| &user.user_id);
    for user_id in affected.chain([&req.user_id]) {
        admin
            .check_user(&state, "admin:CreateUser", user_id)
            .await?;
    }
    let user = S3User {
        read_only: req
            .read_only
            .unwrap_or(existing.as_ref().is_some_and(|user| user.read_only)),
        expires_at: req
            .expires_at
            .unwrap_or(existing.as_ref().and_then(|user| user.expires_at)),
        last_used_at: None,
        created_by: None,
        secret_changed_at: None,
        secret_changed_by: None,
        is_active: existing.as_ref().is_none_or(|user| user.is_active),
        access_key,
        secret_key: req.secret_key,
        user_id: req.user_id,
        created_at: Utc::now(),
    };
    keep_an_admin(&state, &user.access_key, Some(&user)).await?;
    state
        .user_meta
        .create_user(
            &user.access_key,
            &user.secret_key,
            &user.user_id,
            user.read_only,
            user.expires_at,
            existing
                .as_ref()
                .is_none_or(|former| former.secret_key != user.secret_key)
                .then_some(&admin.access_key),
        )
        .await?;
    tracing::info!(
        by = %admin.access_key,
        access_key = %user.access_key,
        user_id = %user.user_id,
        read_only = user.read_only,
        expires_at = ?user.expires_at,
        replaced = existing.is_some(),
        "Access key set"
    );

    Ok(StatusCode::OK)
}

/// DELETE /minio/v1/admin/removeuser?accessKey=X
pub async fn remove_user(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;
    let access_key = parameter(&all_query, "accessKey")?;

    let _guard = CHANGES.lock().await;
    if let Some(user) = state.user_meta.get_user(&access_key).await? {
        admin
            .check_user(&state, "admin:DeleteUser", &user.user_id)
            .await?;
    }
    keep_an_admin(&state, &access_key, None).await?;
    // Somebody who withdraws a key must not take a typing error for a success.
    if !state.user_meta.delete_user(&access_key).await? {
        return Err(no_such_key(&access_key));
    }
    tracing::info!(by = %admin.access_key, access_key = %access_key, "Access key removed");

    Ok(StatusCode::NO_CONTENT)
}

/// Disables all keys of a user at once. Whoever has got hold of one of them may
/// have created others, or changed their secrets.
async fn disable_user(
    state: &AppState,
    admin: &Admin,
    user_id: &str,
) -> Result<axum::response::Response, S3Error> {
    let _guard = CHANGES.lock().await;
    admin
        .check_user(state, "admin:DisableUser", user_id)
        .await?;
    let users = state.user_meta.list_users().await?;
    if !users.iter().any(|user| user.user_id == user_id) {
        return Err(no_such_user(format!(
            "No access key has the userId {user_id}"
        )));
    }
    // All administrators share this userId.
    if user_id == "admin" {
        return Err(no_admin_left());
    }
    let disabled = state.user_meta.disable_keys_of(user_id).await?;
    tracing::info!(by = %admin.access_key, %user_id, ?disabled, "All access keys of a user disabled");
    Ok(axum::Json(serde_json::json!({ "disabled": disabled })).into_response())
}

/// PUT /minio/v1/admin/setuserinfo?accessKey=X&status=enabled|disabled
/// PUT /minio/v1/admin/setuserinfo?userId=U&status=disabled
pub async fn set_user_status(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;
    let is_active = match parameter(&all_query, "status")?.as_str() {
        "enabled" => true,
        "disabled" => false,
        other => {
            return Err(invalid(format!(
                "Invalid status '{other}': must be 'enabled' or 'disabled'"
            )))
        }
    };
    if let Ok(user_id) = parameter(&all_query, "userId") {
        // Nobody can want to enable the keys of an attacker along with the others.
        if is_active || parameter(&all_query, "accessKey").is_ok() {
            return Err(invalid(
                "With a userId, the only status is disabled. Enable single keys by accessKey",
            ));
        }
        return disable_user(&state, &admin, &user_id).await;
    }
    let access_key = parameter(&all_query, "accessKey")?;

    let _guard = CHANGES.lock().await;
    let missing = || no_such_key(&access_key);
    let mut user = state
        .user_meta
        .get_user(&access_key)
        .await?
        .ok_or_else(missing)?;
    let action = if is_active {
        "admin:EnableUser"
    } else {
        "admin:DisableUser"
    };
    admin.check_user(&state, action, &user.user_id).await?;
    user.is_active = is_active;
    keep_an_admin(&state, &access_key, Some(&user)).await?;
    if !state
        .user_meta
        .set_user_active(&access_key, is_active)
        .await?
    {
        return Err(missing());
    }
    tracing::info!(by = %admin.access_key, access_key = %access_key, is_active, "Access key changed");

    Ok(StatusCode::OK.into_response())
}

/// What `listbuckets` reports about a bucket.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BucketInfo {
    owner: Option<String>,
    /// The owner has no access key any more, so the administrators own it.
    orphaned: bool,
    created_at: DateTime<Utc>,
}

fn bucket_arn(bucket: &str) -> String {
    format!("arn:aws:s3:::{bucket}")
}

/// GET /minio/v1/admin/listbuckets
///
/// `ListBuckets` only returns the buckets of the caller.
pub async fn list_buckets(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;

    let users = state.user_meta.list_users().await?;
    let known: HashSet<String> = users.into_iter().map(|user| user.user_id).collect();
    let buckets = state.bucket_meta.list_buckets().await?;
    let mut map = BTreeMap::new();
    for bucket in buckets {
        if !admin.may("admin:ListBuckets", &bucket_arn(&bucket.name))? {
            continue;
        }
        let info = BucketInfo {
            orphaned: !bucket.owner.as_ref().is_some_and(|id| known.contains(id)),
            owner: bucket.owner,
            created_at: bucket.created_at,
        };
        map.insert(bucket.name, info);
    }

    Ok(axum::Json(map))
}

/// PUT /minio/v1/admin/setbucketowner?bucket=B&userId=U
pub async fn set_bucket_owner(
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(all_query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin =
        require_some_admin(&state, method.as_str(), uri.path(), &all_query, &headers).await?;
    let bucket = parameter(&all_query, "bucket")?;
    let user_id = parameter(&all_query, "userId")?;

    if !admin.may("admin:SetBucketOwner", &bucket_arn(&bucket))? {
        return Err(denied(format!(
            "No permission for admin:SetBucketOwner on {bucket}"
        )));
    }

    // Not while the last key of the new owner is being removed.
    let _guard = CHANGES.lock().await;
    let users = state.user_meta.list_users().await?;
    if !users.iter().any(|user| user.user_id == user_id) {
        return Err(no_such_user(format!(
            "No access key has the userId {user_id}"
        )));
    }
    let former = state.bucket_meta.get_bucket_owner(&bucket).await?;
    if !state
        .bucket_meta
        .set_bucket_owner(&bucket, &user_id)
        .await?
    {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucket,
            "The specified bucket does not exist",
            StatusCode::NOT_FOUND,
        ));
    }
    state.reservations.forget_estimate(&user_id).await;
    tracing::info!(by = %admin.access_key, %bucket, ?former, owner = %user_id, "Bucket owner changed");

    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    // ── AddUserRequest deserialization ────────────────────────────────────────

    #[test]
    fn test_add_user_request_deserializes_camel_case() {
        let json = r#"{"secretKey":"s3cr3t","userId":"alice"}"#;
        let req: AddUserRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.secret_key, "s3cr3t");
        assert_eq!(req.user_id, "alice");
        assert!(req.read_only.is_none());
    }

    #[test]
    fn an_expiry_can_be_kept_set_and_removed() {
        let parse = |field: &str| {
            let json = format!(r#"{{"secretKey":"s","userId":"alice"{field}}}"#);
            serde_json::from_str::<AddUserRequest>(&json).map(|r| r.expires_at)
        };
        let time = "2030-01-01T00:00:00Z";
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(parse(r#","expiresAt":null"#).unwrap(), Some(None));
        let set = parse(&format!(r#","expiresAt":"{time}""#)).unwrap();
        assert_eq!(set, Some(Some(time.parse().unwrap())));
        assert!(parse(r#","expiresAt":"tomorrow""#).is_err());
        assert!(check_expiry(Some(Utc::now())).is_err() && check_expiry(None).is_ok());
    }

    #[test]
    fn a_misspelt_restriction_is_refused() {
        let parse = |field: &str| {
            let json = format!(r#"{{"secretKey":"s","userId":"alice","{field}":true}}"#);
            serde_json::from_str::<AddUserRequest>(&json)
        };
        assert_eq!(parse("readOnly").unwrap().read_only, Some(true));
        assert!(parse("readonly").is_err());
    }

    #[test]
    fn test_add_user_request_missing_secret_key_fails() {
        let json = r#"{"userId":"alice"}"#;
        assert!(serde_json::from_str::<AddUserRequest>(json).is_err());
    }

    #[test]
    fn test_add_user_request_missing_user_id_fails() {
        let json = r#"{"secretKey":"s3cr3t"}"#;
        assert!(serde_json::from_str::<AddUserRequest>(json).is_err());
    }

    #[test]
    fn names_and_secrets_are_checked() {
        for name in ["alice", "a", "AKIA123", "a.b+c=d@e_f-g"] {
            assert!(check_name("userId", name).is_ok(), "{name}");
        }
        let long = "a".repeat(129);
        for name in [
            "",
            " ",
            "a/b",
            "a,b",
            "x:user/admin",
            "a b",
            "*",
            "ä",
            "a\n",
            &long,
        ] {
            assert!(check_name("userId", name).is_err(), "{name}");
        }
        assert!(check_secret("12345678").is_ok() && check_secret("1234567").is_err());
    }

    #[test]
    fn the_last_administrator_cannot_go() {
        let user = |key: &str, id: &str, is_active, read_only| S3User {
            access_key: key.into(),
            secret_key: "secret".into(),
            user_id: id.into(),
            is_active,
            read_only,
            expires_at: None,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
            created_at: Utc::now(),
        };
        let admin = user("root", "admin", true, false);
        let useless = [
            user("off", "admin", false, false),
            user("ro", "admin", true, true),
            user("alice", "alice", true, false),
        ];
        let mut users = vec![admin.clone()];
        users.extend(useless.clone());
        assert!(!has_admin(&users, "root", None));
        for after in &useless {
            let mut after = after.clone();
            after.access_key = "root".into();
            assert!(!has_admin(&users, "root", Some(&after)));
        }
        assert!(has_admin(&users, "root", Some(&admin)));
        assert!(has_admin(&users, "alice", None));
        let mut temporary = user("root2", "admin", true, false);
        temporary.expires_at = Some(Utc::now() + chrono::Duration::days(1));
        users.push(temporary);
        assert!(!has_admin(&users, "root", None));
        users.push(user("root3", "admin", true, false));
        assert!(has_admin(&users, "root", None));
    }

    // ── UserInfo serialization ────────────────────────────────────────────────

    #[test]
    fn test_user_info_serializes_field_names() {
        let info = UserInfo {
            status: "enabled",
            read_only: false,
            user_id: "alice".into(),
            created_at: Utc::now(),
            expires_at: None,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert!(json.get("userId").is_some(), "expected userId");
        assert!(json.get("createdAt").is_some(), "expected createdAt");
        assert!(json.get("user_id").is_none(), "unexpected snake_case field");
        // The listing must never carry the secret, under either spelling.
        assert!(
            json.get("secretKey").is_none(),
            "listusers must not expose secretKey"
        );
        assert!(
            json.get("secret_key").is_none(),
            "listusers must not expose secret_key"
        );
    }

    #[test]
    fn test_user_info_status_enabled() {
        let info = UserInfo {
            status: "enabled",
            read_only: false,
            user_id: "u".into(),
            created_at: Utc::now(),
            expires_at: None,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["status"], "enabled");
    }

    #[test]
    fn test_user_info_status_disabled() {
        let info = UserInfo {
            status: "disabled",
            read_only: true,
            user_id: "u".into(),
            created_at: Utc::now(),
            expires_at: None,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["status"], "disabled");
    }
}
