//! Library entry point for the MaxIOs3 project.
//! It defines the core modules and exports key types used throughout the application.
//! This file also contains the `AppState` struct, which is shared across all request handlers.

pub mod auth;
pub mod bootstrap;
pub mod checksum;
pub mod config;
pub mod error;
pub mod handlers;
pub mod key_locks;
pub mod limits;
pub mod metadata;
pub mod secrets;
pub mod select;
pub mod storage;

pub use auth::{SigV4Params, SignatureValidator};
pub use config::{Config, Credentials};
pub use error::{S3Error, S3ErrorCode};
pub use key_locks::KeyLocks;
pub use metadata::{
    AccessMetadataEngine, BucketMetadataEngine, MultipartMetadataEngine, MultipartPart,
    MultipartUpload, PostgresMetadata, S3BucketMetadata, S3ObjectMetadata, S3User, SqliteMetadata,
    UserMetadataEngine,
};
pub use secrets::{EncryptedUsers, MasterKey};
pub use storage::{FileSystemStorage, StorageEngine};

/// Global application state shared across all request handlers
pub struct AppState {
    pub storage: std::sync::Arc<dyn StorageEngine>,
    pub bucket_meta: std::sync::Arc<dyn BucketMetadataEngine>,
    pub multipart_meta: std::sync::Arc<dyn MultipartMetadataEngine>,
    pub user_meta: std::sync::Arc<dyn UserMetadataEngine>,
    pub access_meta: std::sync::Arc<dyn AccessMetadataEngine>,
    pub auth: SignatureValidator,
    pub key_locks: KeyLocks,
    pub reservations: limits::Reservations,
    pub last_used: metadata::user::LastUsed,
}
