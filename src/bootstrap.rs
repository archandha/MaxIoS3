//! Makes sure there is an administrator who can sign in.
//!
//! The server used to create one with the example keys of the AWS
//! documentation, on every start, even after that account had been deleted.
//! Everybody knows those keys.

use crate::{Credentials, UserMetadataEngine};
use anyhow::Result;

/// The account earlier versions created, with a secret that is public.
const EXAMPLE: (&str, &str) = (
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
);

/// Prepares the administrator's account.
///
/// Configured credentials always work after a start, which also is the way to
/// change the secret or to get back in. Without any, the first start generates
/// some and returns them: they cannot be looked up later.
pub async fn ensure_admin(
    users: &dyn UserMetadataEngine,
    configured: Option<&Credentials>,
) -> Result<Option<Credentials>> {
    let configured_key = configured.map(|c| c.access_key.as_str());
    if let Some(user) = users.get_user(EXAMPLE.0).await? {
        if user.is_active && user.secret_key == EXAMPLE.1 && configured_key != Some(EXAMPLE.0) {
            tracing::warn!(
                access_key = EXAMPLE.0,
                "Disabling the former default account, its secret is public"
            );
            users.set_user_active(EXAMPLE.0, false).await?;
        }
    }

    if let Some(admin) = configured {
        if admin.secret_key == EXAMPLE.1 {
            tracing::warn!("The configured admin secret is public, use it for tests only");
        }
        if admin.secret_key.chars().count() < 8 {
            tracing::warn!("The configured admin secret is very short");
        }
        let current = users.get_user(&admin.access_key).await?;
        if !current.is_some_and(|u| {
            u.secret_key == admin.secret_key
                && u.user_id == "admin"
                && !u.read_only
                && u.expires_at.is_none()
        }) {
            users
                .create_user(
                    &admin.access_key,
                    &admin.secret_key,
                    "admin",
                    false,
                    None,
                    None,
                )
                .await?;
        }
        users.set_user_active(&admin.access_key, true).await?;
        return Ok(None);
    }

    let somebody = users.list_users().await?.iter().any(|u| {
        u.user_id == "admin" && !u.read_only && u.expires_at.is_none() && u.access_key != EXAMPLE.0
    });
    if somebody {
        return Ok(None);
    }
    let admin = Credentials::generate("ADMIN");
    users
        .create_user(
            &admin.access_key,
            &admin.secret_key,
            "admin",
            false,
            None,
            None,
        )
        .await?;
    Ok(Some(admin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteMetadata;

    async fn db() -> SqliteMetadata {
        SqliteMetadata::new("sqlite::memory:").await.unwrap()
    }

    fn credentials(access_key: &str, secret_key: &str) -> Credentials {
        Credentials {
            access_key: access_key.into(),
            secret_key: secret_key.into(),
        }
    }

    async fn may_sign_in(db: &SqliteMetadata, key: &str, secret: &str) -> bool {
        let user = db.get_user(key).await.unwrap();
        user.is_some_and(|u| u.is_active && u.secret_key == secret && u.user_id == "admin")
    }

    #[tokio::test]
    async fn the_first_start_generates_an_admin_and_later_ones_keep_it() {
        let db = db().await;
        let admin = ensure_admin(&db, None).await.unwrap().unwrap();
        assert!(may_sign_in(&db, &admin.access_key, &admin.secret_key).await);
        assert!(ensure_admin(&db, None).await.unwrap().is_none());
        assert_eq!(db.list_users().await.unwrap().len(), 1);
        assert_ne!(admin.secret_key, Credentials::generate("ADMIN").secret_key);
    }

    #[tokio::test]
    async fn configured_credentials_work_after_every_start() {
        let db = db().await;
        for secret in ["one", "two"] {
            let admin = credentials("root", secret);
            assert!(ensure_admin(&db, Some(&admin)).await.unwrap().is_none());
            assert!(may_sign_in(&db, "root", secret).await);
        }
        db.set_user_active("root", false).await.unwrap();
        ensure_admin(&db, Some(&credentials("root", "two")))
            .await
            .unwrap();
        assert!(may_sign_in(&db, "root", "two").await);
    }

    #[tokio::test]
    async fn the_well_known_account_is_disabled_and_replaced() {
        let db = db().await;
        db.create_user(EXAMPLE.0, EXAMPLE.1, "admin", false, None, None)
            .await
            .unwrap();
        assert!(ensure_admin(&db, None).await.unwrap().is_some());
        assert!(!may_sign_in(&db, EXAMPLE.0, EXAMPLE.1).await);

        // Asked for by name, for example by a test suite.
        let wanted = credentials(EXAMPLE.0, EXAMPLE.1);
        ensure_admin(&db, Some(&wanted)).await.unwrap();
        assert!(may_sign_in(&db, EXAMPLE.0, EXAMPLE.1).await);

        // With a secret of its own the account is as good as any.
        db.create_user(EXAMPLE.0, "changed", "admin", false, None, None)
            .await
            .unwrap();
        ensure_admin(&db, None).await.unwrap();
        assert!(may_sign_in(&db, EXAMPLE.0, "changed").await);
    }
}
