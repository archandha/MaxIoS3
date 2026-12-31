//! How much users store, and how much they can.
//!
//!   GET /minio/v1/admin/usage               — all users
//!   PUT /minio/v1/admin/setlimits?userId=U  — set the limits of a user
//!   GET /minio/v1/user/usage                — the caller

use super::access::check_users;
use super::admin::{invalid, parameter, require_admin, CHANGES};
use super::validate_auth;
use crate::metadata::access::{Limits, Usage};
use crate::{AppState, S3Error};
use axum::{
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Serialize, Default)]
struct UserUsage {
    #[serde(flatten)]
    usage: Usage,
    #[serde(flatten)]
    limits: Limits,
}

pub async fn all(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let mut map: BTreeMap<String, UserUsage> = BTreeMap::new();
    for user in state.user_meta.list_users().await? {
        map.entry(user.user_id).or_default();
    }
    for (user_id, limits) in state.access_meta.all_limits().await? {
        map.entry(user_id).or_default().limits = limits;
    }
    for (owner, usage) in state.access_meta.usage().await? {
        // Buckets without an owner belong to the administrators.
        let owner = owner.unwrap_or_else(|| "admin".to_string());
        let sum = &mut map.entry(owner).or_default().usage;
        sum.buckets += usage.buckets;
        sum.objects += usage.objects;
        sum.bytes += usage.bytes;
    }
    Ok(axum::Json(map))
}

pub async fn own(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    const HASH: &str = "UNSIGNED-PAYLOAD";
    let (params, _) =
        validate_auth(&state, method.as_str(), uri.path(), &query, &headers, HASH).await?;
    let user_id = super::Caller::load(&state, &params).await?.user_id;
    let usage = state.access_meta.usage().await?;
    let usage = usage
        .into_iter()
        .find(|(owner, _)| owner.as_ref() == Some(&user_id));
    Ok(axum::Json(UserUsage {
        usage: usage.map(|(_, usage)| usage).unwrap_or_default(),
        limits: state.access_meta.get_limits(&user_id).await?,
    }))
}

pub async fn set_limits(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    let admin = require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let user_id = parameter(&query, "userId")?;
    let body = super::read_signed_body(body, 64 * 1024, &admin.signed_hash).await?;
    let limits: Limits =
        serde_json::from_slice(&body).map_err(|e| invalid(format!("Invalid JSON body: {e}")))?;
    if [limits.max_bytes, limits.max_buckets]
        .iter()
        .flatten()
        .any(|limit| i64::try_from(*limit).is_err())
    {
        return Err(invalid("The limit is too large"));
    }

    let _guard = CHANGES.lock().await;
    check_users(&state, std::slice::from_ref(&user_id)).await?;
    state.access_meta.set_limits(&user_id, &limits).await?;
    // Without a limit, nothing was reserved.
    state.reservations.forget_estimate(&user_id).await;
    tracing::info!(by = %admin.access_key, %user_id, ?limits, "Limits set");
    Ok(StatusCode::OK)
}
