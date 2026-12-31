//! Limits for the storage a user takes up and the number of their buckets.
//!
//! What counts is who owns a bucket, not who writes to it.

use crate::{AppState, KeyLocks, S3Error, S3ErrorCode};
use axum::http::StatusCode;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long an estimate is used. Another server may write to the same database.
const ESTIMATE_AGE: Duration = Duration::from_secs(60);

/// Room for uploads that are checked, but not in the database yet. Without it,
/// several of them could each find the last free space.
#[derive(Default)]
pub struct Reservations {
    /// One check at a time for each owner. Taken after the lock of an object,
    /// never before it, and only for the time of the check.
    checks: KeyLocks,
    pending: Mutex<HashMap<String, u64>>,
    /// What the buckets of an owner contain at most: a sum from the database
    /// and everything that was granted since. To add up the sizes of a million
    /// objects for each upload would take too long.
    estimates: Mutex<HashMap<String, (u64, Instant)>>,
}

impl Reservations {
    fn pending(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn estimates(&self) -> MutexGuard<'_, HashMap<String, (u64, Instant)>> {
        self.estimates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn estimate(&self, owner: &str) -> Option<u64> {
        let (bytes, since) = *self.estimates().get(owner)?;
        (since.elapsed() < ESTIMATE_AGE).then_some(bytes)
    }

    /// Call it after a change that gives an owner more without a reservation.
    pub async fn forget_estimate(&self, owner: &str) {
        let _check = self.checks.lock(owner, "").await;
        self.estimates().remove(owner);
    }
}

/// Keep it until the object or part is in the database.
#[must_use]
pub struct Room<'a>(Option<(&'a Reservations, String, u64)>);

impl Drop for Room<'_> {
    fn drop(&mut self) {
        let Some((reservations, owner, size)) = self.0.take() else {
            return;
        };
        let mut pending = reservations.pending();
        if let Some(sum) = pending.get_mut(&owner) {
            *sum = sum.saturating_sub(size);
            if *sum == 0 {
                pending.remove(&owner);
            }
        }
    }
}

fn exceeded(owner: &str, max: u64) -> S3Error {
    tracing::info!(%owner, max, "Storage limit reached");
    S3Error::new(
        S3ErrorCode::QuotaExceeded,
        "The owner of this bucket has reached the limit of their storage.",
        StatusCode::FORBIDDEN,
    )
}

/// Finds out early whether an object fits, before the client sends it all. Only
/// `room_for_object` makes sure.
pub async fn check_early(
    state: &AppState,
    bucket: &str,
    key: &str,
    size: Option<u64>,
) -> Result<(), S3Error> {
    let Some(size) = size else { return Ok(()) };
    let Some((owner, max)) = state.access_meta.storage_limit(bucket).await? else {
        return Ok(());
    };
    let current = state.bucket_meta.get_object(bucket, key).await?;
    let growth = size.saturating_sub(current.map_or(0, |object| object.size));
    let fits = |used: u64| used.saturating_add(growth) <= max;
    if growth == 0 || state.reservations.estimate(&owner).is_some_and(fits) {
        return Ok(());
    }
    let used = state.access_meta.used_bytes(&owner).await?;
    if used.saturating_add(growth) > max {
        return Err(exceeded(&owner, max));
    }
    Ok(())
}

/// Reserves the room for an object. The caller holds its lock, so that the one
/// it replaces stays what it is.
pub async fn room_for_object<'a>(
    state: &'a AppState,
    bucket: &str,
    key: &str,
    size: u64,
) -> Result<Room<'a>, S3Error> {
    let Some((owner, max)) = state.access_meta.storage_limit(bucket).await? else {
        return Ok(Room(None));
    };
    let current = state.bucket_meta.get_object(bucket, key).await?;
    let growth = size.saturating_sub(current.map_or(0, |object| object.size));
    reserve(state, owner, max, growth).await
}

/// Reserves the room for something new.
pub async fn room_for<'a>(
    state: &'a AppState,
    bucket: &str,
    size: u64,
) -> Result<Room<'a>, S3Error> {
    match state.access_meta.storage_limit(bucket).await? {
        Some((owner, max)) => reserve(state, owner, max, size).await,
        None => Ok(Room(None)),
    }
}

/// Reserves the room for a part that is about to arrive. It replaces an earlier
/// one of that number while it is written, so there is no way back later.
pub async fn room_for_part<'a>(
    state: &'a AppState,
    bucket: &str,
    size: Option<u64>,
) -> Result<Room<'a>, S3Error> {
    let Some((owner, max)) = state.access_meta.storage_limit(bucket).await? else {
        return Ok(Room(None));
    };
    let Some(size) = size else {
        return Err(S3Error::new(
            S3ErrorCode::MissingContentLength,
            "You must provide the Content-Length HTTP header.",
            StatusCode::LENGTH_REQUIRED,
        ));
    };
    reserve(state, owner, max, size).await
}

async fn reserve(
    state: &AppState,
    owner: String,
    max: u64,
    growth: u64,
) -> Result<Room<'_>, S3Error> {
    if growth == 0 {
        return Ok(Room(None));
    }
    let reservations = &state.reservations;
    let _check = reservations.checks.lock(&owner, "").await;
    let fits = |used: u64| used.saturating_add(growth) <= max;
    if !reservations.estimate(&owner).is_some_and(fits) {
        let now = Instant::now();
        // In this order: what is finished in between counts twice rather than
        // not at all.
        let pending = reservations.pending().get(&owner).copied().unwrap_or(0);
        let used = state.access_meta.used_bytes(&owner).await?;
        let used = used.saturating_add(pending);
        reservations.estimates().insert(owner.clone(), (used, now));
        if !fits(used) {
            return Err(exceeded(&owner, max));
        }
    }
    if let Some((used, _)) = reservations.estimates().get_mut(&owner) {
        *used = used.saturating_add(growth);
    }
    *reservations.pending().entry(owner.clone()).or_insert(0) += growth;
    Ok(Room(Some((reservations, owner, growth))))
}

/// Checks whether a user may have another bucket. Keep the guard until it is
/// created.
pub async fn room_for_bucket<'a>(
    state: &'a AppState,
    user_id: &str,
) -> Result<tokio::sync::MutexGuard<'a, ()>, S3Error> {
    let guard = state.reservations.checks.lock(user_id, "").await;
    if let Some(max) = state.access_meta.get_limits(user_id).await?.max_buckets {
        let buckets = state.bucket_meta.list_buckets().await?;
        let own = buckets
            .iter()
            .filter(|bucket| bucket.owner.as_deref() == Some(user_id));
        if own.count() as u64 >= max {
            return Err(S3Error::new(
                S3ErrorCode::TooManyBuckets,
                "You have attempted to create more buckets than allowed.",
                StatusCode::BAD_REQUEST,
            ));
        }
    }
    Ok(guard)
}

/// The size of a body, if the client has announced it.
pub fn announced_size(headers: &axum::http::HeaderMap, body: &axum::body::Body) -> Option<u64> {
    use axum::body::HttpBody;
    // With the chunked encoding of AWS, the body is larger than its content.
    match headers.get("x-amz-decoded-content-length") {
        Some(size) => size.to_str().ok()?.parse().ok(),
        None => body.size_hint().exact(),
    }
}
