//! Physical storage abstraction for the MaxIOs3 server.
//! This file defines the `StorageEngine` trait and its `FileSystemStorage` implementation.
//! It handles the actual reading and writing of object data to the local filesystem,
//! including support for multipart uploads and checksum verification.

use crate::checksum::{Checksums, Digests, Wanted};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::body::Body;
use futures::StreamExt;
use md5::Md5;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

/// Returns true only when the checksum is an actual hex SHA256 that should be verified.
/// Sentinel values like UNSIGNED-PAYLOAD and STREAMING-AWS4-HMAC-SHA256-PAYLOAD are skipped.
pub(crate) fn is_real_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Rejects a bucket name that cannot be used as a single directory name.
///
/// S3 bucket names are already far more restrictive than this; the point here
/// is only that the name must not reach outside the storage root.
pub fn validate_bucket_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        return Err(anyhow!("Invalid bucket name: must be 1-63 characters"));
    }
    if name == "." || name == ".." {
        return Err(anyhow!(
            "Invalid bucket name: '{}' is a path component",
            name
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(anyhow!(
            "Invalid bucket name: must not contain a path separator or NUL"
        ));
    }
    Ok(())
}

/// Rejects an object key that cannot be stored.
///
/// A key is an opaque string, as in S3: `a/../b` or `/etc/passwd` are names like
/// any other. They never become part of a path, see [`FileSystemStorage`]. Only
/// a NUL byte is refused, which PostgreSQL cannot store.
pub fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty() {
        return Err(anyhow!("Invalid object key: must not be empty"));
    }
    if key.len() > 1024 {
        return Err(anyhow!("Invalid object key: must be at most 1024 bytes"));
    }
    if key.contains('\0') {
        return Err(anyhow!("Invalid object key: must not contain NUL"));
    }
    Ok(())
}

/// Data received for an object that is not visible under any key yet.
///
/// Nothing at the destination changes until it is committed. Dropped before
/// that, because a check failed or the client went away, it removes its file.
#[derive(Debug)]
pub struct StagedObject {
    path: std::path::PathBuf,
    pub size: u64,
    /// Used as the S3 ETag.
    pub md5: String,
}

impl Drop for StagedObject {
    fn drop(&mut self) {
        // After a commit there is nothing left under this name.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The StorageEngine trait defines how data is physically stored.
#[async_trait]
pub trait StorageEngine: Send + Sync {
    /// Creates a new bucket (directory).
    async fn create_bucket(&self, name: &str) -> Result<()>;

    /// Deletes a bucket and all its contents.
    async fn delete_bucket(&self, name: &str) -> Result<()>;

    /// Receives an object's data, verifying the SHA256 checksum on the fly.
    async fn stage(&self, body: Body, expected_checksum: &str) -> Result<StagedObject>;

    /// Makes staged data the content of an object, replacing any existing one
    /// in a single step.
    async fn commit(&self, staged: StagedObject, bucket: &str, key: &str) -> Result<()>;

    /// Stages and commits in one go. Returns (size, md5_hex).
    async fn put(
        &self,
        bucket: &str,
        key: &str,
        body: Body,
        expected_checksum: &str,
    ) -> Result<(u64, String)> {
        let staged = self.stage(body, expected_checksum).await?;
        let written = (staged.size, staged.md5.clone());
        self.commit(staged, bucket, key).await?;
        Ok(written)
    }

    /// Returns a stream to read the object efficiently (Streaming).
    async fn get(&self, bucket: &str, key: &str) -> Result<Body>;

    /// Streams a byte range of an object, inclusive of both bounds.
    ///
    /// Returns the body together with the exact number of bytes it will yield,
    /// so the caller can set Content-Length without reading the object first.
    /// The range is clamped to the object; `start` beyond the end is an error,
    /// which the caller turns into 416.
    async fn get_range(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<(Body, u64)>;

    /// The object's size on disk, without reading it.
    async fn size(&self, bucket: &str, key: &str) -> Result<u64>;

    /// Checks if an object exists.
    async fn exists(&self, bucket: &str, key: &str) -> Result<bool>;

    /// Deletes an object.
    async fn delete(&self, bucket: &str, key: &str) -> Result<()>;

    /// Streams data into a multipart part, verifying SHA256 checksum on the fly.
    /// Computes the `wanted` checksums as well and fails with
    /// [`ChecksumMismatch`](crate::checksum::ChecksumMismatch) if one differs
    /// from the value the client sent. A part that fails either check is not
    /// stored, and an earlier upload of the same part number stays in place.
    /// Returns (size, md5_hex, checksums) — md5_hex is stored as the part ETag.
    async fn put_part(
        &self,
        upload_id: &str,
        part_number: u32,
        body: Body,
        expected_checksum: &str,
        wanted: &[Wanted],
    ) -> Result<(u64, String, Checksums)>;

    /// Assembles the given parts of a multipart upload into a final object.
    /// The object only appears, or replaces an existing one, once all `wanted`
    /// checksums over the whole of it have been computed and matched.
    async fn assemble(
        &self,
        upload_id: &str,
        bucket: &str,
        key: &str,
        part_numbers: Vec<u32>,
        wanted: &[Wanted],
    ) -> Result<(u64, Checksums)>;

    /// Copies an object from source to destination, computing the `wanted`
    /// checksums over its content.
    async fn copy(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
        wanted: &[Wanted],
    ) -> Result<Checksums>;

    /// Writes bytes directly to an object. Returns (size, md5_hex).
    async fn put_bytes(
        &self,
        bucket: &str,
        key: &str,
        data: bytes::Bytes,
        expected_checksum: &str,
    ) -> Result<(u64, String)> {
        self.put(bucket, key, Body::from(data), expected_checksum)
            .await
    }

    /// Copies an existing object, or the inclusive byte range of it, into a
    /// multipart upload part. Fails if the source ends before the range does.
    /// Returns (size, md5_hex, checksums); md5_hex is the part ETag.
    async fn copy_to_part(
        &self,
        src_bucket: &str,
        src_key: &str,
        range: Option<(u64, u64)>,
        upload_id: &str,
        part_number: u32,
        wanted: &[Wanted],
    ) -> Result<(u64, String, Checksums)>;

    /// Cleans up temporary files after a multipart upload.
    async fn cleanup_multipart(&self, upload_id: &str) -> Result<()>;

    /// Removes staged data nobody has written to for at least `idle`. It is
    /// left behind when the server dies in the middle of an upload or a copy.
    /// Returns how many files were removed.
    async fn cleanup_staged(&self, idle: std::time::Duration) -> Result<usize>;
}

/// Version of the directory layout below the storage root.
const LAYOUT: &str = "2";

/// A filesystem implementation of the StorageEngine.
///
/// An object is the file `objects/<bucket>/ab/cd/abcd…`, named after the SHA-256
/// of its key. So any key will do, `a` and `a/b` do not get in each other's way,
/// and no directory gets too large. Only the metadata knows the keys.
pub struct FileSystemStorage {
    /// Contains a directory for each bucket and nothing else, so that no name
    /// of a bucket can mean something else.
    objects: std::path::PathBuf,
    temp: std::path::PathBuf,
}

impl FileSystemStorage {
    /// Opens the storage below `root`, which is created if necessary.
    pub fn open(root: &str) -> Result<Self> {
        let root = std::path::Path::new(root);
        std::fs::create_dir_all(root)
            .with_context(|| format!("Cannot create the storage root {}", root.display()))?;
        check_layout(root)?;
        let (objects, temp) = (root.join("objects"), root.join(".temp"));
        std::fs::create_dir_all(&objects)?;
        std::fs::create_dir_all(&temp)?;
        Ok(Self { objects, temp })
    }

    /// Maps an upload id onto its directory below the temp root.
    ///
    /// The id comes straight out of the query string. Joined unchecked, `../..`
    /// or an absolute path leaves the temp root -- and cleanup_multipart hands
    /// the result to remove_dir_all, so an abort request could delete any
    /// directory the server may write to. An empty id is refused as well: it
    /// names the temp root itself, and with it every upload in progress.
    fn upload_dir(&self, upload_id: &str) -> Result<std::path::PathBuf> {
        if upload_id.is_empty()
            || !upload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(anyhow!("Invalid upload id: {:?}", upload_id));
        }
        Ok(self.temp.join(upload_id))
    }

    fn bucket_dir(&self, bucket: &str) -> Result<std::path::PathBuf> {
        validate_bucket_name(bucket)?;
        Ok(self.objects.join(bucket))
    }

    /// Maps a bucket and key onto the path of the object.
    ///
    /// Every filesystem operation on an object goes through here. The key only
    /// goes into the hash, so nothing in it can lead anywhere else.
    fn get_path(&self, bucket: &str, key: &str) -> Result<std::path::PathBuf> {
        validate_object_key(key)?;
        let name = hex::encode(Sha256::digest(key.as_bytes()));
        let mut path = self.bucket_dir(bucket)?;
        path.extend([&name[..2], &name[2..4], &name]);
        Ok(path)
    }

    /// Moves a finished file to the place of an object, replacing any existing
    /// one in a single step.
    async fn place(&self, file: &std::path::Path, bucket: &str, key: &str) -> Result<()> {
        let path = self.get_path(bucket, key)?;
        match tokio::fs::rename(file, &path).await {
            // Usually the directory is there already.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                Ok(tokio::fs::rename(file, &path).await?)
            }
            result => Ok(result?),
        }
    }
}

/// Makes sure that the files below `root` are where this version looks for them.
/// Otherwise all objects would be listed, but none of them found.
fn check_layout(root: &std::path::Path) -> Result<()> {
    let marker = root.join("layout");
    match std::fs::read_to_string(&marker) {
        Ok(version) if version.trim() == LAYOUT => return Ok(()),
        Ok(version) => bail!(
            "The storage root {} has the layout {:?}, this version needs {LAYOUT:?}",
            root.display(),
            version.trim()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Cannot read {}", marker.display())),
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        // The root may be a file system of its own, or contain the database.
        let name = entry.file_name();
        if entry.file_type()?.is_dir() && name != ".temp" && name != "lost+found" {
            bail!(
                "The storage root {} contains {name:?}, which comes from an earlier version \
                 or another program. Objects are stored differently now: start with an empty \
                 STORAGE_ROOT and a new database, see doc/configuration.md",
                root.display()
            );
        }
    }
    std::fs::write(&marker, format!("{LAYOUT}\n"))
        .with_context(|| format!("Cannot write {}", marker.display()))
}

#[async_trait]
impl StorageEngine for FileSystemStorage {
    async fn create_bucket(&self, name: &str) -> Result<()> {
        tokio::fs::create_dir_all(self.bucket_dir(name)?).await?;
        Ok(())
    }

    async fn delete_bucket(&self, name: &str) -> Result<()> {
        let bucket_path = self.bucket_dir(name)?;
        if bucket_path.exists() {
            tokio::fs::remove_dir_all(bucket_path).await?;
        }
        Ok(())
    }

    async fn stage(&self, body: Body, expected_checksum: &str) -> Result<StagedObject> {
        // Owns the file from here on: every early return below removes it, and
        // so does the caller's request being cancelled.
        let mut staged = StagedObject {
            path: self.temp.join(format!("put-{}", uuid::Uuid::new_v4())),
            size: 0,
            md5: String::new(),
        };
        let mut file = tokio::fs::File::create(&staged.path).await?;
        let mut stream = body.into_data_stream();
        let mut sha256 = Sha256::new();
        let mut md5 = Md5::new();

        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| anyhow!("Stream error: {}", e))?;
            file.write_all(&chunk).await?;
            sha256.update(&chunk);
            md5.update(&chunk);
            staged.size += chunk.len() as u64;
        }
        file.flush().await?;

        let calculated_sha256 = hex::encode(sha256.finalize());
        if is_real_sha256(expected_checksum) && calculated_sha256 != expected_checksum {
            return Err(anyhow!(
                "Checksum mismatch: expected {}, got {}",
                expected_checksum,
                calculated_sha256
            ));
        }
        staged.md5 = hex::encode(md5.finalize());
        Ok(staged)
    }

    async fn commit(&self, staged: StagedObject, bucket: &str, key: &str) -> Result<()> {
        self.place(&staged.path, bucket, key).await
    }

    async fn get(&self, bucket: &str, key: &str) -> Result<Body> {
        let file_path = self.get_path(bucket, key)?;
        let file = tokio::fs::File::open(file_path).await?;
        let stream = ReaderStream::new(file);
        Ok(Body::from_stream(stream))
    }

    async fn get_range(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<(Body, u64)> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};

        let file_path = self.get_path(bucket, key)?;
        let mut file = tokio::fs::File::open(&file_path).await?;
        let total = file.metadata().await?.len();

        if start >= total {
            return Err(anyhow!(
                "Range start {} is at or past the end of a {} byte object",
                start,
                total
            ));
        }

        // Clamp the upper bound: a client may ask for more than exists, which
        // S3 answers with what there is rather than an error.
        let end = end_inclusive.min(total.saturating_sub(1));
        let length = end - start + 1;

        file.seek(std::io::SeekFrom::Start(start)).await?;
        let stream = ReaderStream::new(file.take(length));
        Ok((Body::from_stream(stream), length))
    }

    async fn size(&self, bucket: &str, key: &str) -> Result<u64> {
        let file_path = self.get_path(bucket, key)?;
        Ok(tokio::fs::metadata(file_path).await?.len())
    }

    async fn exists(&self, bucket: &str, key: &str) -> Result<bool> {
        let file_path = self.get_path(bucket, key)?;
        Ok(tokio::fs::metadata(file_path).await.is_ok())
    }

    async fn delete(&self, bucket: &str, key: &str) -> Result<()> {
        let file_path = self.get_path(bucket, key)?;
        if file_path.exists() {
            tokio::fs::remove_file(file_path).await?;
        }
        Ok(())
    }

    async fn put_part(
        &self,
        upload_id: &str,
        part_number: u32,
        body: Body,
        expected_checksum: &str,
        wanted: &[Wanted],
    ) -> Result<(u64, String, Checksums)> {
        let upload_path = self.upload_dir(upload_id)?;
        tokio::fs::create_dir_all(&upload_path).await?;
        let part_path = upload_path.join(part_number.to_string());
        // Written aside and renamed once it has been checked: a retry that
        // arrives damaged must not take the good part down with it.
        let tmp_path = upload_path.join(format!("{}.{}", part_number, uuid::Uuid::new_v4()));

        let result = async {
            let mut file = tokio::fs::File::create(&tmp_path).await?;
            let mut stream = body.into_data_stream();
            let mut total_size = 0u64;
            let mut sha256 = Sha256::new();
            let mut md5 = Md5::new();
            let mut digests = Digests::new(wanted);

            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| anyhow!("Stream error: {}", e))?;
                file.write_all(&chunk).await?;
                sha256.update(&chunk);
                md5.update(&chunk);
                digests.update(&chunk);
                total_size += chunk.len() as u64;
            }
            // tokio writes in the background: without a flush the last write
            // can fail, or still be running, after write_all has returned.
            file.flush().await?;

            let calculated_sha256 = hex::encode(sha256.finalize());
            if is_real_sha256(expected_checksum) && calculated_sha256 != expected_checksum {
                return Err(anyhow!(
                    "Checksum mismatch for part {}: expected {}, got {}",
                    part_number,
                    expected_checksum,
                    calculated_sha256
                ));
            }
            let checksums = digests.finish()?;
            tokio::fs::rename(&tmp_path, &part_path).await?;
            Ok((total_size, hex::encode(md5.finalize()), checksums))
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        result
    }

    async fn assemble(
        &self,
        upload_id: &str,
        bucket: &str,
        key: &str,
        part_numbers: Vec<u32>,
        wanted: &[Wanted],
    ) -> Result<(u64, Checksums)> {
        let upload_path = self.upload_dir(upload_id)?;

        // Sort part numbers to ensure they are merged in the correct order
        let mut sorted_parts = part_numbers;
        sorted_parts.sort_unstable();

        // Assembled aside, so that a checksum that does not match leaves an
        // existing object under this key as it was.
        let tmp_path = upload_path.join(format!("assembled.{}", uuid::Uuid::new_v4()));
        let result = async {
            let mut file = tokio::fs::File::create(&tmp_path).await?;
            let mut digests = Digests::new(wanted);
            let mut total_size = 0u64;
            let mut buf = vec![0u8; 256 * 1024];
            for part_number in sorted_parts {
                let part_path = upload_path.join(part_number.to_string());
                let mut part_file = tokio::fs::File::open(&part_path).await?;
                loop {
                    let n = tokio::io::AsyncReadExt::read(&mut part_file, &mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    file.write_all(&buf[..n]).await?;
                    digests.update(&buf[..n]);
                    total_size += n as u64;
                }
            }
            file.flush().await?;
            let checksums = digests.finish()?;

            self.place(&tmp_path, bucket, key).await?;
            Ok((total_size, checksums))
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        result
    }

    async fn copy(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
        wanted: &[Wanted],
    ) -> Result<Checksums> {
        let src_path = self.get_path(src_bucket, src_key)?;

        // Copy to a temporary file and rename it into place. fs::copy truncates
        // the destination before it reads the source, so copying an object onto
        // itself -- how S3 clients change metadata -- left it empty. The rename
        // also keeps an existing destination intact when the copy fails.
        let tmp_path = self.temp.join(format!("copy-{}", uuid::Uuid::new_v4()));
        let result = async {
            tokio::fs::copy(&src_path, &tmp_path).await?;
            let mut digests = Digests::new(wanted);
            if !wanted.is_empty() {
                let mut file = tokio::fs::File::open(&tmp_path).await?;
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = tokio::io::AsyncReadExt::read(&mut file, &mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    digests.update(&buf[..n]);
                }
            }
            let checksums = digests.finish()?;
            self.place(&tmp_path, dst_bucket, dst_key).await?;
            Ok(checksums)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        result
    }

    async fn copy_to_part(
        &self,
        src_bucket: &str,
        src_key: &str,
        range: Option<(u64, u64)>,
        upload_id: &str,
        part_number: u32,
        wanted: &[Wanted],
    ) -> Result<(u64, String, Checksums)> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};

        let src_path = self.get_path(src_bucket, src_key)?;
        let mut src_file = tokio::fs::File::open(&src_path).await?;
        let size = src_file.metadata().await?.len();
        let (first, length) = match range {
            Some((first, last)) if first <= last && last < size => (first, last - first + 1),
            Some(_) => return Err(anyhow!("Copy range exceeds the source object")),
            None => (0, size),
        };
        src_file.seek(std::io::SeekFrom::Start(first)).await?;
        let body = Body::from_stream(ReaderStream::new(src_file.take(length)));
        self.put_part(upload_id, part_number, body, "UNSIGNED-PAYLOAD", wanted)
            .await
    }

    async fn cleanup_multipart(&self, upload_id: &str) -> Result<()> {
        let upload_path = self.upload_dir(upload_id)?;
        if upload_path.exists() {
            tokio::fs::remove_dir_all(upload_path).await?;
        }
        Ok(())
    }

    async fn cleanup_staged(&self, idle: std::time::Duration) -> Result<usize> {
        let mut removed = 0;
        let mut entries = tokio::fs::read_dir(&self.temp).await?;
        while let Some(entry) = entries.next_entry().await? {
            // Everything else in here belongs to a multipart upload.
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("put-") && !name.starts_with("copy-") {
                continue;
            }
            // An upload may well finish while this runs, and its file be gone.
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            let unused = meta.modified()?.elapsed().unwrap_or_default();
            if meta.is_file()
                && unused >= idle
                && tokio::fs::remove_file(entry.path()).await.is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use sha2::{Digest, Sha256};

    fn make_storage() -> (FileSystemStorage, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = FileSystemStorage::open(dir.path().to_str().unwrap()).unwrap();
        (storage, dir)
    }

    // ── is_real_sha256 ────────────────────────────────────────────────────────

    #[test]
    fn test_is_real_sha256_valid() {
        let hash = "a".repeat(64);
        assert!(is_real_sha256(&hash));
    }

    #[test]
    fn test_is_real_sha256_uppercase_valid() {
        let hash = "A".repeat(64);
        assert!(is_real_sha256(&hash));
    }

    #[test]
    fn test_is_real_sha256_sentinel_unsigned() {
        assert!(!is_real_sha256("UNSIGNED-PAYLOAD"));
    }

    #[test]
    fn test_is_real_sha256_sentinel_streaming() {
        assert!(!is_real_sha256("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"));
    }

    #[test]
    fn test_is_real_sha256_too_short() {
        let hash = "a".repeat(63);
        assert!(!is_real_sha256(&hash));
    }

    #[test]
    fn test_is_real_sha256_non_hex_char() {
        let mut hash = "a".repeat(63);
        hash.push('g'); // 'g' is not a hex digit
        assert!(!is_real_sha256(&hash));
    }

    // ── Staged writes ─────────────────────────────────────────────────────────

    fn staged_files(storage: &FileSystemStorage) -> usize {
        std::fs::read_dir(&storage.temp).unwrap().count()
    }

    #[tokio::test]
    async fn a_failed_upload_leaves_the_object_alone_and_nothing_behind() {
        let (storage, _dir) = make_storage();
        seeded(&storage, "original").await;

        let broken = futures::stream::iter([
            Ok(bytes::Bytes::from("half")),
            Err(std::io::Error::other("client went away")),
        ]);
        assert!(storage
            .stage(Body::from_stream(broken), "UNSIGNED-PAYLOAD")
            .await
            .is_err());
        assert!(storage
            .stage(Body::from("replacement"), &"0".repeat(64))
            .await
            .is_err());
        // Received in full, then refused by the caller.
        let staged = storage
            .stage(Body::from("replacement"), "UNSIGNED-PAYLOAD")
            .await
            .unwrap();
        assert_eq!(staged_files(&storage), 1);
        drop(staged);

        let body = storage.get("bkt", "obj").await.unwrap();
        assert_eq!(read_body(body).await, b"original");
        assert_eq!(staged_files(&storage), 0);
    }

    // ── Range reads ───────────────────────────────────────────────────────────

    async fn seeded(storage: &FileSystemStorage, body: &str) {
        storage.create_bucket("bkt").await.unwrap();
        storage
            .put_bytes(
                "bkt",
                "obj",
                bytes::Bytes::from(body.to_owned()),
                "UNSIGNED-PAYLOAD",
            )
            .await
            .unwrap();
    }

    async fn read_body(body: Body) -> Vec<u8> {
        axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn test_get_range_returns_the_requested_slice() {
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;

        let (body, len) = storage.get_range("bkt", "obj", 2, 5).await.unwrap();
        assert_eq!(len, 4);
        assert_eq!(read_body(body).await, b"2345");
    }

    #[tokio::test]
    async fn test_get_range_first_and_last_byte() {
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;

        let (body, len) = storage.get_range("bkt", "obj", 0, 0).await.unwrap();
        assert_eq!(len, 1);
        assert_eq!(read_body(body).await, b"0");

        let (body, len) = storage.get_range("bkt", "obj", 9, 9).await.unwrap();
        assert_eq!(len, 1);
        assert_eq!(read_body(body).await, b"9");
    }

    #[tokio::test]
    async fn test_get_range_end_past_eof_is_clamped() {
        // S3 serves what exists rather than failing, so asking for more than
        // the object holds must return the tail, with the honest length.
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;

        let (body, len) = storage.get_range("bkt", "obj", 7, 999).await.unwrap();
        assert_eq!(len, 3);
        assert_eq!(read_body(body).await, b"789");
    }

    #[tokio::test]
    async fn test_get_range_whole_object() {
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;

        let (body, len) = storage.get_range("bkt", "obj", 0, 9).await.unwrap();
        assert_eq!(len, 10);
        assert_eq!(read_body(body).await, b"0123456789");
    }

    #[tokio::test]
    async fn test_get_range_start_past_eof_is_error_not_panic() {
        // The handler turns this into 416. Previously the handler clamped only
        // the upper bound and then sliced start..=end, which panicked on the
        // reversed range.
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;

        assert!(storage.get_range("bkt", "obj", 10, 20).await.is_err());
        assert!(storage.get_range("bkt", "obj", 999, 1999).await.is_err());
    }

    #[tokio::test]
    async fn test_size_reports_byte_length() {
        let (storage, _dir) = make_storage();
        seeded(&storage, "0123456789").await;
        assert_eq!(storage.size("bkt", "obj").await.unwrap(), 10);
        assert!(storage.size("bkt", "missing").await.is_err());
    }

    // ── Keys and paths ────────────────────────────────────────────────────────

    /// All files below a directory, relative to it.
    fn files(dir: &std::path::Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut open = vec![dir.to_path_buf()];
        while let Some(next) = open.pop() {
            for entry in std::fs::read_dir(next).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else {
                    let path = path.strip_prefix(dir).unwrap();
                    found.push(path.to_str().unwrap().to_string());
                }
            }
        }
        found.sort();
        found
    }

    #[tokio::test]
    async fn any_key_is_stored_below_the_bucket() {
        let outer = tempfile::TempDir::new().unwrap();
        let root = outer.path().join("a/b");
        let storage = FileSystemStorage::open(root.to_str().unwrap()).unwrap();
        let long = "x".repeat(1024);
        let keys = [
            "a",
            "a/",
            "a/b",
            "a//b",
            "A",
            "..",
            ".",
            "/",
            "//",
            "../../escaped",
            "a/../b",
            "/etc/passwd",
            "/tmp/maxios3-should-not-exist",
            "a\\b",
            "$folder$",
            "a/$folder$",
            "ü",
            "\n",
            "-rf *",
            &long,
        ];
        for key in keys {
            let data = bytes::Bytes::from(format!("content of {key}"));
            let put = storage.put_bytes("bkt", key, data, "UNSIGNED-PAYLOAD");
            put.await.unwrap();
        }
        for key in keys {
            let body = storage.get("bkt", key).await.unwrap();
            assert_eq!(
                read_body(body).await,
                format!("content of {key}").as_bytes()
            );
        }
        let found = files(outer.path());
        assert_eq!(found.len(), keys.len() + 1, "{found:?}");
        for file in &found {
            let name = file.strip_prefix("a/b/objects/bkt/");
            let hashed = name.is_some_and(|name| {
                let hash = &name[6..];
                hash.len() == 64 && name[..6] == format!("{}/{}/", &hash[..2], &hash[2..4])
            });
            assert!(hashed || file == "a/b/layout", "{file}");
        }
        for key in keys {
            storage.delete("bkt", key).await.unwrap();
            assert!(!storage.exists("bkt", key).await.unwrap());
        }
        assert_eq!(files(outer.path()), ["a/b/layout"]);
    }

    #[test]
    fn the_place_of_an_object_does_not_change() {
        // Changing it makes all stored objects unreachable and needs another
        // LAYOUT.
        let (storage, dir) = make_storage();
        let path = storage.get_path("bkt", "hello").unwrap();
        let expected = "objects/bkt/2c/f2/\
            2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(path, dir.path().join(expected));
        assert_eq!(LAYOUT, "2");
    }

    #[test]
    fn keys_that_cannot_be_stored_are_refused() {
        for key in ["", "a\0b", &"x".repeat(1025)] {
            assert!(validate_object_key(key).is_err());
        }
    }

    #[tokio::test]
    async fn the_name_of_a_bucket_means_nothing_else() {
        let (storage, _dir) = make_storage();
        let staged = storage.stage(Body::from("x"), "UNSIGNED-PAYLOAD").await;
        for name in [".temp", "objects", "layout"] {
            storage.create_bucket(name).await.unwrap();
            storage.delete_bucket(name).await.unwrap();
        }
        storage.commit(staged.unwrap(), "bkt", "k").await.unwrap();
    }

    #[test]
    fn another_layout_is_not_touched() {
        let open = |dir: &tempfile::TempDir| FileSystemStorage::open(dir.path().to_str().unwrap());
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".temp")).unwrap();
        std::fs::create_dir_all(dir.path().join("lost+found")).unwrap();
        std::fs::write(dir.path().join("metadata.db"), "").unwrap();
        assert!(open(&dir).is_ok());
        assert!(open(&dir).is_ok(), "a second time");
        std::fs::write(dir.path().join("layout"), "3").unwrap();
        assert!(open(&dir).is_err());

        let old = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(old.path().join("bucket")).unwrap();
        assert!(open(&old).is_err());
        assert_eq!(std::fs::read_dir(old.path()).unwrap().count(), 1);
    }

    #[test]
    fn test_bucket_name_traversal_is_rejected() {
        assert!(validate_bucket_name("..").is_err());
        assert!(validate_bucket_name(".").is_err());
        assert!(validate_bucket_name("a/b").is_err());
        assert!(validate_bucket_name("").is_err());
        assert!(validate_bucket_name("ok-bucket").is_ok());
    }

    #[tokio::test]
    async fn a_bucket_cannot_lead_out_of_the_storage_root() {
        let (storage, _dir) = make_storage();
        let data = bytes::Bytes::from("x");
        for bucket in ["..", "../x", "/tmp"] {
            let put = storage.put_bytes(bucket, "k", data.clone(), "UNSIGNED-PAYLOAD");
            assert!(put.await.is_err());
            assert!(storage.get(bucket, "k").await.is_err());
            assert!(storage.delete_bucket(bucket).await.is_err());
        }
    }

    // ── FileSystemStorage ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_put_bytes_and_exists_roundtrip() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let data = bytes::Bytes::from("hello storage");
        let sha = hex::encode(Sha256::digest(&data));
        storage
            .put_bytes("bkt", "key.txt", data.clone(), &sha)
            .await
            .unwrap();

        assert!(storage.exists("bkt", "key.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_put_bytes_bad_checksum_returns_error() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let data = bytes::Bytes::from("hello");
        let wrong_sha = "a".repeat(64);
        assert!(storage
            .put_bytes("bkt", "key.txt", data, &wrong_sha)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_put_checksum_mismatch_cleans_up_file() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let data = Body::from("hello");
        let wrong_sha = "a".repeat(64);
        assert!(storage
            .put("bkt", "key.txt", data, &wrong_sha)
            .await
            .is_err());
        // The partial file must have been cleaned up.
        assert!(!storage.exists("bkt", "key.txt").await.unwrap());
    }

    #[tokio::test]
    async fn test_put_and_get_roundtrip() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let payload = b"roundtrip data";
        let sha = hex::encode(Sha256::digest(payload));
        storage
            .put("bkt", "obj", Body::from(payload.as_ref()), &sha)
            .await
            .unwrap();

        let body = storage.get("bkt", "obj").await.unwrap();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(bytes.as_ref(), payload);
    }

    #[tokio::test]
    async fn test_delete_removes_object() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let data = bytes::Bytes::from("bye");
        let sha = hex::encode(Sha256::digest(&data));
        storage
            .put_bytes("bkt", "gone.txt", data, &sha)
            .await
            .unwrap();
        assert!(storage.exists("bkt", "gone.txt").await.unwrap());

        storage.delete("bkt", "gone.txt").await.unwrap();
        assert!(!storage.exists("bkt", "gone.txt").await.unwrap());
    }

    async fn read_object(storage: &FileSystemStorage, key: &str) -> Vec<u8> {
        let body = storage.get("bucket", key).await.unwrap();
        axum::body::to_bytes(body, usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn copying_an_object_onto_itself_keeps_its_content() {
        let (storage, dir) = make_storage();
        storage
            .put("bucket", "k", Body::from("payload"), "UNSIGNED-PAYLOAD")
            .await
            .unwrap();
        storage
            .copy("bucket", "k", "bucket", "k", &[])
            .await
            .unwrap();
        assert_eq!(read_object(&storage, "k").await, b"payload");
        let leftovers = std::fs::read_dir(dir.path().join(".temp")).unwrap().count();
        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn a_failed_copy_leaves_the_destination_alone() {
        let (storage, _dir) = make_storage();
        storage
            .put("bucket", "dst", Body::from("payload"), "UNSIGNED-PAYLOAD")
            .await
            .unwrap();
        assert!(storage
            .copy("bucket", "missing", "bucket", "dst", &[])
            .await
            .is_err());
        assert_eq!(read_object(&storage, "dst").await, b"payload");
    }

    #[tokio::test]
    async fn test_assemble_multipart_concatenates_in_order() {
        let (storage, _dir) = make_storage();
        storage.create_bucket("bkt").await.unwrap();

        let upload_id = "test-upload-001";
        storage
            .put_part(upload_id, 1, Body::from("part1"), "UNSIGNED-PAYLOAD", &[])
            .await
            .unwrap();
        storage
            .put_part(upload_id, 2, Body::from("part2"), "UNSIGNED-PAYLOAD", &[])
            .await
            .unwrap();
        storage
            .put_part(upload_id, 3, Body::from("part3"), "UNSIGNED-PAYLOAD", &[])
            .await
            .unwrap();

        // Pass parts out of order to verify assembly sorts them.
        storage
            .assemble(upload_id, "bkt", "assembled", vec![3, 1, 2], &[])
            .await
            .unwrap();

        let body = storage.get("bkt", "assembled").await.unwrap();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"part1part2part3");
    }

    #[tokio::test]
    async fn only_abandoned_staged_files_are_cleaned_up() {
        let (storage, dir) = make_storage();
        let temp = dir.path().join(".temp");
        let day = std::time::Duration::from_secs(86_400);
        for (name, age) in [
            ("put-old", day * 2),
            ("copy-old", day * 2),
            ("put-new", day / 2),
        ] {
            let file = std::fs::File::create(temp.join(name)).unwrap();
            file.set_modified(std::time::SystemTime::now() - age)
                .unwrap();
        }
        std::fs::create_dir(temp.join("some-upload")).unwrap();

        assert_eq!(storage.cleanup_staged(day).await.unwrap(), 2);
        assert!(temp.join("put-new").exists());
        assert!(temp.join("some-upload").exists());
    }

    #[tokio::test]
    async fn test_cleanup_multipart_removes_temp_dir() {
        let (storage, dir) = make_storage();
        let upload_id = "cleanup-me";
        storage
            .put_part(upload_id, 1, Body::from("data"), "UNSIGNED-PAYLOAD", &[])
            .await
            .unwrap();

        let temp_path = dir.path().join(".temp").join(upload_id);
        assert!(temp_path.exists());

        storage.cleanup_multipart(upload_id).await.unwrap();
        assert!(!temp_path.exists());
    }

    #[tokio::test]
    async fn upload_ids_that_leave_the_temp_root_are_refused() {
        let (storage, dir) = make_storage();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"x").unwrap();

        let absolute = outside.to_str().unwrap().to_string();
        for id in [
            "",
            ".",
            "..",
            "../..",
            "../outside",
            "a/b",
            "a\\b",
            &absolute,
        ] {
            assert!(
                storage.cleanup_multipart(id).await.is_err(),
                "cleanup accepted {id:?}"
            );
            assert!(
                storage
                    .put_part(id, 1, Body::from("x"), "UNSIGNED-PAYLOAD", &[])
                    .await
                    .is_err(),
                "put_part accepted {id:?}"
            );
            assert!(storage.assemble(id, "b", "k", vec![1], &[]).await.is_err());
        }
        assert!(outside.join("keep").exists());
        assert!(!outside.join("1").exists());
    }

    // ── checksums while writing ───────────────────────────────────────────────

    const HELLO_CRC32: &str = "DUoRhQ==";

    #[tokio::test]
    async fn a_damaged_part_is_refused_and_the_good_one_survives() {
        let (storage, dir) = make_storage();
        let good = [("crc32", Some(HELLO_CRC32.to_string()))];
        let (_, _, sums) = storage
            .put_part(
                "up",
                1,
                Body::from("hello world"),
                "UNSIGNED-PAYLOAD",
                &good,
            )
            .await
            .unwrap();
        assert_eq!(sums["x-amz-checksum-crc32"], HELLO_CRC32);

        let err = storage
            .put_part(
                "up",
                1,
                Body::from("hellO world"),
                "UNSIGNED-PAYLOAD",
                &good,
            )
            .await
            .unwrap_err();
        assert!(err.is::<crate::checksum::ChecksumMismatch>(), "{err:?}");

        let part_dir = dir.path().join(".temp/up");
        assert_eq!(std::fs::read(part_dir.join("1")).unwrap(), b"hello world");
        assert_eq!(std::fs::read_dir(part_dir).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_failed_assembly_keeps_the_existing_object() {
        let (storage, _dir) = make_storage();
        storage
            .put("bucket", "k", Body::from("old"), "UNSIGNED-PAYLOAD")
            .await
            .unwrap();
        for (n, data) in [(1, "hello "), (2, "world")] {
            storage
                .put_part("up", n, Body::from(data), "UNSIGNED-PAYLOAD", &[])
                .await
                .unwrap();
        }
        let assemble = |expected: &str| {
            let wanted = [("crc32", Some(expected.to_string()))];
            let storage = &storage;
            async move {
                storage
                    .assemble("up", "bucket", "k", vec![1, 2], &wanted)
                    .await
            }
        };
        assert!(assemble("AAAAAA==").await.is_err());
        assert_eq!(read_object(&storage, "k").await, b"old");

        // The parts are still there, so the client can complete again.
        assert_eq!(assemble(HELLO_CRC32).await.unwrap().0, 11);
        assert_eq!(read_object(&storage, "k").await, b"hello world");
    }

    #[tokio::test]
    async fn copying_a_range_into_a_part_copies_exactly_that_range() {
        let (storage, dir) = make_storage();
        storage
            .put("bucket", "k", Body::from("0123456789"), "UNSIGNED-PAYLOAD")
            .await
            .unwrap();
        let part = dir.path().join(".temp/up/1");
        for (range, expected) in [
            (Some((2, 4)), "234"),
            (Some((9, 9)), "9"),
            (None, "0123456789"),
        ] {
            let (size, md5, _) = storage
                .copy_to_part("bucket", "k", range, "up", 1, &[])
                .await
                .unwrap();
            assert_eq!(size, expected.len() as u64);
            assert_eq!(md5, hex::encode(Md5::digest(expected)));
            assert_eq!(std::fs::read(&part).unwrap(), expected.as_bytes());
        }
        assert!(storage
            .copy_to_part("bucket", "k", Some((5, 10)), "up", 1, &[])
            .await
            .is_err());
        assert_eq!(std::fs::read(&part).unwrap(), b"0123456789");
    }
}
