//! Serialises changes to the same object within this server process.

use std::hash::{DefaultHasher, Hash, Hasher};
use tokio::sync::{Mutex, MutexGuard};

/// Enough that two unrelated keys rarely wait for each other.
const STRIPES: usize = 1024;

/// One lock per object key, drawn from a fixed set.
///
/// An object is a file plus a metadata row. Whoever changes both, or decides
/// on a write by looking at what is there, has to hold the lock from the first
/// step to the last: otherwise two `If-None-Match: *` requests both find
/// nothing and both succeed.
///
/// Hold it only for work on local data, never while a client is still sending,
/// and never take a second one: two keys may share a lock.
pub struct KeyLocks(Vec<Mutex<()>>);

impl Default for KeyLocks {
    fn default() -> Self {
        Self((0..STRIPES).map(|_| Mutex::new(())).collect())
    }
}

impl KeyLocks {
    pub async fn lock(&self, bucket: &str, key: &str) -> MutexGuard<'_, ()> {
        let mut hasher = DefaultHasher::new();
        (bucket, key).hash(&mut hasher);
        self.0[hasher.finish() as usize % STRIPES].lock().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_same_key_waits_until_the_lock_is_released() {
        let locks = KeyLocks::default();
        let guard = locks.lock("b", "k").await;
        let second = locks.lock("b", "k");
        tokio::pin!(second);
        assert!(futures::poll!(second.as_mut()).is_pending());
        drop(guard);
        assert!(futures::poll!(second.as_mut()).is_ready());
    }
}
