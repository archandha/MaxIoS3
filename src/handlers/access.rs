//! The policies of users and groups. Only administrators can use these: with
//! them, anybody could allow themselves everything.
//!
//!   GET    /minio/v1/admin/userpolicy?userId=U  — policy and groups of a user
//!   PUT    /minio/v1/admin/userpolicy?userId=U  — set the policy
//!   DELETE /minio/v1/admin/userpolicy?userId=U  — remove it
//!   GET    /minio/v1/admin/listgroups           — all groups
//!   PUT    /minio/v1/admin/setgroup?name=G      — create or replace a group
//!   DELETE /minio/v1/admin/removegroup?name=G   — remove a group

use super::admin::{check_name, invalid, no_such_user, parameter, require_admin, CHANGES};
use crate::{auth::identity, metadata::access::Group, AppState, S3Error, S3ErrorCode};
use axum::{
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

const MAX_BODY: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupRequest {
    members: Vec<String>,
    /// As it is, so that a name which is there twice is noticed.
    policy: Option<Box<RawValue>>,
}

#[derive(Serialize)]
struct GroupInfo {
    members: Vec<String>,
    policy: Option<Value>,
}

#[derive(Serialize)]
struct UserAccess {
    policy: Option<Value>,
    groups: Vec<String>,
}

fn check_policy(text: &str) -> Result<(), S3Error> {
    identity::validate(text, &super::checked_actions())
        .map_err(|why| S3Error::new(S3ErrorCode::MalformedPolicy, why, StatusCode::BAD_REQUEST))
}

fn as_json(policy: Option<String>) -> Result<Option<Value>, S3Error> {
    let policy = policy.map(|text| serde_json::from_str(&text)).transpose();
    policy.map_err(S3Error::internal)
}

/// Finds typing errors, and keeps administrators from locking each other out.
pub(super) async fn check_users(state: &AppState, user_ids: &[String]) -> Result<(), S3Error> {
    let users = state.user_meta.list_users().await?;
    let known: HashSet<String> = users.into_iter().map(|user| user.user_id).collect();
    for user_id in user_ids {
        if user_id == "admin" {
            return Err(invalid(
                "Policies and limits do not apply to administrators",
            ));
        }
        if !known.contains(user_id) {
            return Err(no_such_user(format!(
                "No access key has the userId {user_id}"
            )));
        }
    }
    Ok(())
}

pub async fn get_user_policy(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let user_id = parameter(&query, "userId")?;
    let policy = state.access_meta.get_user_policy(&user_id).await?;
    let groups = state.access_meta.list_groups().await?;
    let groups: Vec<String> = groups
        .into_iter()
        .filter(|group| group.members.contains(&user_id))
        .map(|group| group.name)
        .collect();
    // What was set stays when the last key is gone, and has to be visible.
    if policy.is_none() && groups.is_empty() && user_id != "admin" {
        check_users(&state, std::slice::from_ref(&user_id)).await?;
    }
    let policy = as_json(policy)?;
    Ok(axum::Json(UserAccess { policy, groups }))
}

pub async fn set_user_policy(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    let admin = require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let user_id = parameter(&query, "userId")?;
    let body = super::read_signed_body(body, MAX_BODY, &admin.signed_hash).await?;
    let policy = std::str::from_utf8(&body).map_err(|_| invalid("The policy is not UTF-8"))?;
    check_policy(policy)?;

    let _guard = CHANGES.lock().await;
    check_users(&state, std::slice::from_ref(&user_id)).await?;
    state
        .access_meta
        .set_user_policy(&user_id, Some(policy))
        .await?;
    tracing::info!(by = %admin.access_key, %user_id, "User policy set");
    Ok(StatusCode::OK)
}

pub async fn remove_user_policy(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin = require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let user_id = parameter(&query, "userId")?;

    let _guard = CHANGES.lock().await;
    if state.access_meta.get_user_policy(&user_id).await?.is_none() {
        return Err(S3Error::new(
            S3ErrorCode::NoSuchBucketPolicy,
            format!("The user {user_id} has no policy"),
            StatusCode::NOT_FOUND,
        ));
    }
    state.access_meta.set_user_policy(&user_id, None).await?;
    tracing::info!(by = %admin.access_key, %user_id, "User policy removed");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_groups(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let mut map = BTreeMap::new();
    for group in state.access_meta.list_groups().await? {
        let info = GroupInfo {
            members: group.members,
            policy: as_json(group.policy)?,
        };
        map.insert(group.name, info);
    }
    Ok(axum::Json(map))
}

pub async fn set_group(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, S3Error> {
    let admin = require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let name = parameter(&query, "name")?;
    check_name("name", &name)?;
    let body = super::read_signed_body(body, MAX_BODY, &admin.signed_hash).await?;
    let request: GroupRequest =
        serde_json::from_slice(&body).map_err(|e| invalid(format!("Invalid JSON body: {e}")))?;
    let policy = request.policy.map(|policy| policy.get().to_string());
    if let Some(policy) = &policy {
        check_policy(policy)?;
    }

    let _guard = CHANGES.lock().await;
    check_users(&state, &request.members).await?;
    let group = Group {
        name,
        policy,
        members: request.members,
    };
    state.access_meta.set_group(&group).await?;
    tracing::info!(by = %admin.access_key, group = %group.name, members = ?group.members, "Group set");
    Ok(StatusCode::OK)
}

pub async fn remove_group(
    method: Method,
    OriginalUri(uri): OriginalUri,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, S3Error> {
    let admin = require_admin(&state, method.as_str(), uri.path(), &query, &headers).await?;
    let name = parameter(&query, "name")?;

    let _guard = CHANGES.lock().await;
    if !state.access_meta.delete_group(&name).await? {
        return Err(no_such_user(format!("No group {name}")));
    }
    tracing::info!(by = %admin.access_key, group = %name, "Group removed");
    Ok(StatusCode::NO_CONTENT)
}
