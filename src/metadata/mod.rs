//! Metadata management for the MaxIOs3 server.
//! This module defines the core traits and data structures for managing bucket, object,
//! multipart upload, and user metadata. It provides a unified interface for
//! different metadata backends, with SQLite being the default implementation.

pub mod access;
pub mod bucket;
pub mod multipart;
pub mod postgres;
pub mod sqlite;
pub mod user;

pub use access::AccessMetadataEngine;
pub use bucket::{BucketMetadataEngine, S3BucketMetadata, S3ObjectMetadata};
pub use multipart::{MultipartMetadataEngine, MultipartPart, MultipartUpload};
pub use postgres::PostgresMetadata;
pub use sqlite::SqliteMetadata;
pub use user::{S3User, UserMetadataEngine};
