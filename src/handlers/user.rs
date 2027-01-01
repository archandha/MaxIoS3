//! What users can do for themselves: list, create, renew and remove their own
//! access keys.
//!
//!   GET    /minio/v1/user/keys               — the caller's keys
//!   POST   /minio/v1/user/keys               — create another one
//!   PUT    /minio/v1/user/keys?accessKey=X   — change its secret
//!   DELETE /minio/v1/user/keys?accessKey=X   — remove it

use super::admin::{
    check_expiry, check_secret, hide_others, invalid, no_such_key, parameter, UserInfo, CHANGES,
};
use super::validate_auth;
use crate::auth::{context::RequestContext, identity::MANAGE_KEYS, policy::PolicyResult};
use crate::{AppState, Credentials, S3Error, S3ErrorCode, S3User};
use axum::{
    extract::{OriginalUri, Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Including the ones an administrator created.
const MAX_KEYS: usize = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NewKey {
    #[serde(default)]
    read_only: bool,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NewSecret {
    /// Left out, the server makes one up.
    secret_key: Option<String>,
}

/// The only answer that ever contains a secret, and only one the caller does
/// not know yet.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedKey {
    access_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_key: Option<String>,
    read_only: bool,
    expires_at: Option<DateTime<Utc>>,
}

fn denied(message: &str) -> S3Error {
    S3Error::new(S3ErrorCode::AccessDenied, message, StatusCode::FORBIDDEN)
}

/// Finds the key that signed a request.
async fn signer(state: &AppState, access_key: &str) -> Result<S3User, S3Error> {
    let user = state.user_meta.get_user(access_key).await?;
    let user = user.ok_or_else(|| denied("Invalid Access Key"))?;
    match user.refusal(Utc::now()) {
        Some(reason) => Err(denied(reason)),
        None => Ok(user),
    }
}

/// Finds it for a change. Whoever has a restricted key must not get rid of the
/// restriction by making another key.
async fn manager(state: &AppState, access_key: &str) -> Result<S3User, S3Error> {
    let user = signer(state, access_key).await?;
    may_manage(&user).map_err(denied)?;
    let result = super::policies_of(state, &user.user_id).await?.evaluate(
        &user.user_id,
        MANAGE_KEYS,
        &format!("arn:aws:iam:::user/{}", user.user_id),
        &RequestContext::current()?,
    );
    if result == PolicyResult::Deny {
        return Err(denied("A policy forbids this user to manage access keys"));
    }
    Ok(user)
}

fn may_manage(user: &S3User) -> Result<(), &'static str> {
    if user.read_only {
        return Err("This access key is read-only");
    }
    if user.expires_at.is_some() {
        return Err("A temporary access key cannot manage keys");
    }
    Ok(())
}

async fn read_json<T: DeserializeOwned>(
    body: axum::body::Body,
    signed_hash: &str,
) -> Result<T, S3Error> {
    let body = super::read_signed_body(body, 64 * 1024, signed_hash).await?;
    let text: &[u8] = if body.is_empty() { b"{}" } else { &body };
    serde_json::from_slice(text).map_err(|e| invalid(format!("Invalid JSON body: {e}")))
}

fn created(key: CreatedKey) -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], axum::Json(key))
}

/// The key a request is about, if it belongs to the caller. The keys of others
/// are answered like missing ones.
async fn own_key(state: &AppState, access_key: &str, caller: &S3User) -> Result<S3User, S3Error> {
    let key = state.user_meta.get_user(access_key).await?;
    key.filter(|key| key.user_id == caller.user_id)
        .ok_or_else(|| no_such_key(access_key))
}

pub async fn list_keys(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    const HASH: &str = "UNSIGNED-PAYLOAD";
    let (params, _) =
        validate_auth(&state, method.as_str(), uri.path(), &query, &headers, HASH).await?;
    let caller = signer(&state, &params.access_key).await?;
    let users = state.user_meta.list_users().await?;
    let mut keys: BTreeMap<String, UserInfo> = users
        .into_iter()
        .filter(|key| key.user_id == caller.user_id)
        .map(|key| (key.access_key.clone(), key.into()))
        .collect();
    hide_others(&mut keys);
    Ok(axum::Json(keys))
}

pub async fn create_key(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    const HASH: &str = "UNSIGNED-PAYLOAD";
    let (params, signed_hash) =
        validate_auth(&state, method.as_str(), uri.path(), &query, &headers, HASH).await?;
    manager(&state, &params.access_key).await?;
    let new: NewKey = read_json(body, &signed_hash).await?;
    check_expiry(new.expires_at)?;

    let _guard = CHANGES.lock().await;
    // The key may have been withdrawn while the body arrived.
    let caller = manager(&state, &params.access_key).await?;
    let users = state.user_meta.list_users().await?;
    let count = users.iter().filter(|key| key.user_id == caller.user_id);
    if count.count() >= MAX_KEYS {
        return Err(S3Error::new(
            S3ErrorCode::InvalidRequest,
            format!("A user can have {MAX_KEYS} access keys, remove one first"),
            StatusCode::CONFLICT,
        ));
    }
    let key = Credentials::generate("MX");
    state
        .user_meta
        .create_user(
            &key.access_key,
            &key.secret_key,
            &caller.user_id,
            new.read_only,
            new.expires_at,
            Some(&caller.access_key),
        )
        .await?;
    tracing::info!(
        by = %caller.access_key,
        access_key = %key.access_key,
        user_id = %caller.user_id,
        read_only = new.read_only,
        expires_at = ?new.expires_at,
        "Access key created by its user"
    );
    Ok(created(CreatedKey {
        access_key: key.access_key,
        secret_key: Some(key.secret_key),
        read_only: new.read_only,
        expires_at: new.expires_at,
    }))
}

pub async fn change_secret(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    const HASH: &str = "UNSIGNED-PAYLOAD";
    let (params, signed_hash) =
        validate_auth(&state, method.as_str(), uri.path(), &query, &headers, HASH).await?;
    manager(&state, &params.access_key).await?;
    let access_key = parameter(&query, "accessKey")?;
    let new: NewSecret = read_json(body, &signed_hash).await?;
    let generated = new.secret_key.is_none();
    let secret = match new.secret_key {
        Some(secret) => secret,
        None => Credentials::generate("").secret_key,
    };
    check_secret(&secret)?;

    let _guard = CHANGES.lock().await;
    let caller = manager(&state, &params.access_key).await?;
    let key = own_key(&state, &access_key, &caller).await?;
    state
        .user_meta
        .create_user(
            &key.access_key,
            &secret,
            &key.user_id,
            key.read_only,
            key.expires_at,
            (secret != key.secret_key).then_some(&caller.access_key),
        )
        .await?;
    tracing::info!(by = %caller.access_key, access_key = %key.access_key, "Secret changed by its user");
    Ok(created(CreatedKey {
        access_key: key.access_key,
        secret_key: generated.then_some(secret),
        read_only: key.read_only,
        expires_at: key.expires_at,
    }))
}

pub async fn remove_key(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    const HASH: &str = "UNSIGNED-PAYLOAD";
    let (params, _) =
        validate_auth(&state, method.as_str(), uri.path(), &query, &headers, HASH).await?;
    let access_key = parameter(&query, "accessKey")?;

    let _guard = CHANGES.lock().await;
    let caller = manager(&state, &params.access_key).await?;
    let key = own_key(&state, &access_key, &caller).await?;
    // So one key is always left: a user without any loses the buckets.
    if key.access_key == caller.access_key {
        return Err(S3Error::new(
            S3ErrorCode::InvalidRequest,
            "An access key cannot remove itself, use another one",
            StatusCode::CONFLICT,
        ));
    }
    state.user_meta.delete_user(&key.access_key).await?;
    tracing::info!(by = %caller.access_key, access_key = %key.access_key, "Access key removed by its user");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restricted_key_cannot_manage_keys() {
        let key = |read_only, expires_at| S3User {
            access_key: "k".into(),
            secret_key: "s".into(),
            user_id: "u".into(),
            is_active: true,
            read_only,
            expires_at,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
            created_at: Utc::now(),
        };
        let later = Some(Utc::now() + chrono::Duration::days(1));
        assert!(may_manage(&key(false, None)).is_ok());
        assert!(may_manage(&key(true, None)).is_err());
        assert!(may_manage(&key(false, later)).is_err());
    }

    #[test]
    fn a_misspelt_restriction_is_refused() {
        assert!(serde_json::from_str::<NewKey>("{}").is_ok());
        for wrong in [
            r#"{"readonly":true}"#,
            r#"{"expires":1}"#,
            r#"{"userId":"admin"}"#,
        ] {
            assert!(serde_json::from_str::<NewKey>(wrong).is_err(), "{wrong}");
        }
    }
}
