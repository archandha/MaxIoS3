# Road map

This document tracks planned improvements, known limitations, and intentional
non-goals for MaxIOs3.

## Currently Implemented

The following S3 operations are fully working and pass the MinIO Mint
integration test suite:

### Bucket operations

- `ListBuckets`
- `CreateBucket` / `DeleteBucket` (with `BucketNotEmpty` guard)
- `HeadBucket`
- `GetBucketLocation`
- `GetBucketPolicy` / `PutBucketPolicy` / `DeleteBucketPolicy`
- `GetBucketCors` / `PutBucketCors` / `DeleteBucketCors` — the rules are applied to preflight and all other requests
- `GetBucketEncryption` / `PutBucketEncryption` / `DeleteBucketEncryption`
- `GetBucketLifecycleConfiguration` / `PutBucketLifecycleConfiguration` / `DeleteBucketLifecycleConfiguration`
- `ListMultipartUploads`
- Bucket config sub-resources stored and returned verbatim: `acl`, `tagging`,
  `website`, `logging`, `replication`, `notification`, `accelerate`,
  `requestPayment`, `intelligent-tiering`, `inventory`, `metrics`,
  `ownershipControls`, `publicAccessBlock`

### Object operations

- `GetObject` / `HeadObject` — including byte-range requests (both `bytes=start-end` and suffix `bytes=-N`)
- `PutObject` — including `x-amz-copy-source` (CopyObject), streaming SigV4, chunked encoding, and additional checksum verification (CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256, SHA-512, MD5, XXHASH64/3/128)
- `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` and `If-Range` on `GetObject` / `HeadObject`
- `If-Match` / `If-None-Match` on `PutObject`, `CopyObject` and `CompleteMultipartUpload`
- `DeleteObject` — including conditional delete via `If-Match`
- `DeleteObjects` (multi-delete) — the bucket policy is checked for each key, refusals are reported per key
- `GetObjectTagging` / `PutObjectTagging` / `DeleteObjectTagging` — with validation (max 10 tags, no duplicates, key/value length limits)
- `GetObjectAttributes` — returns ETag, ObjectSize, StorageClass, Checksum, ObjectParts
- `SelectObjectContent` — basic CSV input with `SELECT *` / `SELECT col1, col2` and `WHERE col = 'val'`; supports `FileHeaderInfo` USE / IGNORE / NONE

### Multipart upload

- `CreateMultipartUpload`
- `UploadPart` — including streaming SigV4 and chunked encoding
- `UploadPartCopy` — copies an existing object, or a byte range of it, into a multipart part
- `CompleteMultipartUpload` — enforces 5 MB minimum part size (except last), computes multipart ETag, verifies the part list and composes or computes the object checksum
- `AbortMultipartUpload`
- `ListParts`

### Presigned requests

- Presigned GET and PUT (query-string authentication)
- Presigned POST: form uploads authorised by a signed policy document (SigV4 and SigV2), including `${filename}`, `content-length-range`, `success_action_status` and `success_action_redirect`. The `tagging` field is not supported

### Authentication & authorization

- AWS Signature Version 4 (SigV4) — header and query-string variants
- Signed requests are accepted for 15 minutes, presigned URLs until they expire (at most seven days); `x-amz-*` headers must be part of the signature
- Bucket policies — Allow/Deny by action, resource ARN pattern, and principal. A user is named by the `userId`: `arn:aws:iam:::user/<userId>`. `Condition`, `NotAction` and the like are not supported and refused
- Read-only access keys — see the [admin API](admin-api.md#add-or-replace-a-user)
- Public buckets — a policy with the principal `*` allows `GetObject` and `ListBucket` without a signature, see [s3-compatibility.md](s3-compatibility.md)
- Bucket settings (policy, CORS, lifecycle, encryption, tags and so on) — for the owner, and for others only if the policy allows the action, such as `s3:PutBucketCORS`. The owner can always read, replace and delete the policy

### Admin API — user management

A minimal JSON REST API at `/minio/v1/admin/` allows user accounts to be created
and managed over HTTP without direct database access. See
[doc/admin-api.md](admin-api.md) for the full reference.

- `GET    /minio/v1/admin/listusers` — list all users
- `PUT    /minio/v1/admin/adduser?accessKey=X` — create or replace a user
- `DELETE /minio/v1/admin/removeuser?accessKey=X` — delete a user
- `PUT    /minio/v1/admin/setuserinfo?accessKey=X&status=enabled|disabled` — enable or disable a user

### MinIO compatibility extensions

- Health endpoints: `GET /minio/health/live`, `GET /minio/health/ready`
- Prometheus metrics stubs: `/minio/v2/metrics/{cluster,node,bucket,resource}`
- Force-delete header: `x-minio-force-delete: true` on `DELETE /{bucket}` or `DELETE /{bucket}/{prefix}`
  deletes all matching objects recursively, or none if the bucket policy protects one of them
- Snowball auto-extract: `x-amz-meta-snowball-auto-extract: true` on `PUT` unpacks a tar archive (plain, gzip or Snappy) into individual objects

### Metadata backends

- **SQLite** — default, zero-dependency; schema created on first run; suitable
  for single-node and development setups. Note: writes are serialized through a
  single connection, limiting throughput under heavy concurrent PUT load, and
  SQLite cannot be shared across multiple nodes.
- **PostgreSQL** — production backend with concurrent writes and connection
  pooling; selected automatically when `DATABASE_URL` starts with `postgres://`
  or `postgresql://`; schema created on first run.

---

## Near-Term Improvements

These are concrete, bounded tasks that would meaningfully increase compatibility
or operational usability:

### S3 Select — extended SQL support

The current CSV S3 Select implementation handles simple `SELECT` and `WHERE` equality filters. Missing:

- Aggregate functions (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`)
- `LIMIT` clause
- JSON input format
- Custom quote and escape characters in CSV
- Proper `NULL` handling

This would allow the `s3select` Mint suite to pass.

### Bucket versioning

Currently the server returns `NotImplemented` for `PutBucketVersioning`, which
causes the SDKs to skip all versioning tests gracefully. A real implementation
would require storing multiple versions of each object key and returning the
correct `x-amz-version-id` headers.

### Object locking (WORM)

`PutObjectLockConfiguration` is accepted and stored but has no enforcement.
Implementing it requires checking retention dates and legal holds before
allowing deletes or overwrites.

### User management API

~~Adding a minimal `/minio/v1/admin/` API (user add/list/remove, policy attach)~~
**Implemented.** See [doc/admin-api.md](admin-api.md) and the *Currently Implemented* section above.

Remaining gaps for full `mc admin` compatibility:
- Policy attach/detach (`/minio/v1/admin/set-policy`)
- Service account management (access-key pairs scoped to a parent user)

### ETag for CopyObject

When copying an object, the destination ETag should reflect the copied content.
Currently it inherits the source ETag, which is correct for single-part objects
but may differ for objects that were originally uploaded via multipart.

---

## Medium-Term Ideas

These require more design work but address real operational gaps:

### OIDC / STS federated authentication

For Kubernetes and cloud-native environments, the right authentication model is
OIDC federation via the S3 STS API (`AssumeRoleWithWebIdentity`). The flow:

1. A workload authenticates with an OIDC provider (Keycloak, Dex, a Kubernetes
   service account token issuer, etc.) and receives a JWT.
2. The workload calls `STS AssumeRoleWithWebIdentity` with that JWT.
3. MaxIOS3 validates the JWT against the provider's JWKS endpoint, extracts
   claims, and maps them to a local role or policy.
4. MaxIOS3 returns short-lived `AccessKeyId` / `SecretAccessKey` /
   `SessionToken` credentials.
5. The workload uses those temporary credentials for normal S3 operations.

All major S3 SDKs (aws-sdk-go, boto3, aws-sdk-java, s3fs-fuse, etc.) support
this flow natively. MinIO implements it. It is the standard path for pod-level
storage access in Kubernetes without distributing long-lived secrets.

PAM-based authentication is explicitly not planned: it couples authentication to
the host OS, breaks in container environments, and does not map cleanly to the
access-key / secret-key model.

This feature builds on the user management API (see near-term section) and
requires a roles/policies model to map OIDC claims to access permissions.

### Object lifecycle enforcement

The lifecycle XML is stored and returned correctly but expiration rules are not
evaluated. A background task could delete objects that have passed their
configured expiration date.

### Multi-node / clustered storage backend with intelligent sharding

The `StorageEngine` and metadata traits are designed to be pluggable. A
multi-node deployment could use consistent hashing to assign objects to nodes,
with any node able to handle any request by either issuing a 307 redirect to the
owning node (transparent to all S3 clients) or proxying the request internally.

Key design areas:

- Cluster membership and hash-ring management (gossip or etcd-backed)
- A `ShardedStorageEngine` that routes or proxies based on `hash(bucket/key)`
- PostgreSQL (or a distributed KV store such as TiKV) as the shared metadata
  layer — a prerequisite for any multi-node setup
- Fan-out `ListObjects` that merges results across shards
- Cross-shard `CopyObject` via a saga / two-phase approach
- Multipart uploads pinned to a single node for the lifetime of the upload

Shared-filesystem approaches (NFS, SMB) are explicitly not the target here;
the goal is an architecture where each node owns local storage for its shard.

### Content-addressable object storage

Store object data under the SHA-256 content hash rather than the bucket/key
path. The canonical key mapping lives in metadata. This enables transparent
deduplication at the storage layer — identical content uploaded to different
keys (or different buckets) is stored once. The SHA-256 is already computed on
every `PutObject`, so the storage-layer change is primarily a path-layout
decision.

### Prometheus metrics with real data

The metrics endpoints currently return placeholder values. Wiring them to actual
counters (request rates, storage used, error counts) would make the server
observable in production.

### Audit logging

Per-request structured logs that record who accessed what, suitable for
compliance use cases.

### Decouple the on-disk layout from S3 key names

Objects are currently stored as files whose path mirrors the S3 key. That is
pleasant to debug but ties the storage layout to a namespace it does not fit:

- S3 keys are flat strings and may contain `.`, `..` or a leading `/`, none of
  which can be a filesystem path component. maxios3 therefore rejects such keys
  with `InvalidKey` — a deliberate, documented deviation from S3 (see
  "Known limitations" below).
- A key may be 1024 bytes with no separator, while a single path component is
  capped at 255 bytes by the filesystem.
- Case-insensitive filesystems alias `Foo` and `foo` onto one object.
- A flat prefix with many objects produces a directory with a correspondingly
  huge entry list, which degrades lookups on ext4 and XFS.

The intended fix is to address blobs by a hash of the key rather than by the key
itself, with the hash fanned out over nested directories (`ab/cd/abcdef…`) so no
single directory grows without bound — the approach Ceph took for its object
store. The metadata database already holds the authoritative key, so it can also
carry the key-to-hash mapping, which keeps the store debuggable: an operator can
still answer "which object is this file?" with a query.

This removes every restriction above at once and makes the key namespace fully
S3-faithful. It is a storage-format change and needs a migration path for
existing data, so it is its own piece of work rather than a patch.

### Replace chrono

RUSTSEC-2026-0543 marks `chrono` as unmaintained. It is an informational
advisory, not a vulnerability, and the CI audit ignores it explicitly rather
than silently.

Replacing it means touching every timestamp in the metadata layer, both SQL
backends and the S3 date formats in responses, so it is its own piece of work.
`jiff` and `time` are the suggested replacements. Worth doing before the crate
turns into an actual advisory.

---

## Known limitations

### Object keys are restricted

Keys that cannot be mapped safely onto a filesystem path are rejected with
HTTP 400 `InvalidKey`:

- a `.` or `..` path component
- a leading `/` (an absolute path)
- a backslash or a NUL byte

Real S3 treats keys as opaque strings and accepts all of these. In practice no
common client produces them. The restriction disappears once the storage layout
is hash-based, as described above.

### Bucket ownership is coarse

A bucket belongs to the user (`userId`) who created it, whichever access key was
used. Without a bucket policy nobody else has access. Two gaps remain:

- Ownership cannot be transferred, and there is no API to read or change it.
- Buckets without a recorded owner, and those whose owner has no access key
  left, fall to the administrators (`userId` `admin`). A new user with the same
  `userId` gets them back.

`ListBuckets` returns the caller's own buckets. The `Owner` element in
`ListObjects` responses is still the hardcoded `admin`. Objects have no owner
of their own at all; the bucket's owner is the only ownership the server tracks.

## Bucket sub-resource GET returns 404 where S3 returns a default

`GET /bucket?<sub-resource>` answers 404 with a sub-resource-specific error code
when nothing has been stored. That is correct for `cors`, `tagging`, `website`,
`replication`, `encryption`, `publicAccessBlock`, `ownershipControls` and
`lifecycle`, and `missing_config_error` in `src/error.rs` holds that table.

For the remaining sub-resources — `acl`, `logging`, `accelerate`,
`requestPayment`, `intelligent-tiering`, `inventory`, `metrics` — real S3 answers
200 with a default document instead: an unset ACL still has an owner, an unset
`requestPayment` is still `BucketOwner`. MaxIOs3 returns the historical
`NoSuchLifecycleConfiguration` fallback for all of them. Clients that ask for a
bucket's ACL therefore see an error where S3 gives them an answer. Fixing this
means writing the default document per sub-resource, not another error code.

## minio-java cannot sign repeated query parameters against this server

MinIO's Mint suite reports one `minio-java` failure that is not a bug here:
`listenBucketNotification()` sends `events` twice and gets back
`SignatureDoesNotMatch`.

AWS SigV4 requires the canonical query string to be sorted by parameter name
and, where names repeat, by value. MaxIOs3 does that. minio-java does not: it
builds a multimap with sorted keys and insertion-ordered values, and its own
source explains why --

    // Building a multimap which only order keys, ordering values is not
    // performed until MinIO server supports it.

So minio-java signs `events=…Created…&events=…Accessed…` in request order while
every spec-compliant server canonicalises to `Accessed` first. Real AWS S3
rejects that signature too; MinIO server accepts it because it shares the
deviation.

Verified by signing the same request both ways against a running server: sorted
values are accepted (the request then fails on its merits, with
`NotImplemented`, since bucket notifications are not supported), insertion order
is rejected. Changing the header set makes no difference.

The decision is to stay spec-compliant. Accepting a second canonicalisation in
the authentication path to satisfy one client is not worth it, and the choice is
locked down by `canonical_query_sorts_repeated_values_per_spec` in
`src/auth/tests/sigv4.rs` so the sort is not quietly dropped later. Count this
Mint failure as a known, deliberate deviation.

Were bucket notifications ever implemented, this would need revisiting: a
compatibility fallback restricted to requests that actually repeat a parameter
is the obvious shape.

## S3 Select ignores most of the serialization options

One behaviour that is deliberate rather than missing -- CSV whitespace is not
trimmed -- is written up in `s3-compatibility.md`, because it changes what a
`WHERE` clause matches.

Quoted CSV is now parsed and written correctly, with `"` as the quote character
and `""` as the escape, which is the default and what every ordinary client
sends. Everything else in `CSVInputSerialization` and `CSVOutputSerialization`
is still ignored:

- `QuoteCharacter` and `QuoteEscapeCharacter` are fixed at `"`. A request
  asking for `'` or a UTF-8 quote character is accepted and then quietly
  handled as if it had asked for `"`. An invalid quote character, such as a
  two-character string, should be rejected with an error and is not.
- `QuoteFields` is always `ASNEEDED`; `ALWAYS` is not implemented.
- `Comments` and `AllowQuotedRecordDelimiter` are not read. Quoted record
  delimiters are in fact always honoured, which is the `TRUE` behaviour.
- `JSONOutputSerialization` is not implemented: output is always CSV, whatever
  the request asks for.

Mint's `s3select` suite tests exactly these, so it stops at its first case and
reports a single failure for the whole suite. Closing that gap is a feature,
not a parser fix: the request XML has to be read for these fields first, since
`select_object_content` does not currently parse them at all.

The SQL side is narrow too -- `parse_where_conditions` understands only
equality against a literal -- but that is a separate piece of work.

---

## Non-Goals

The following are deliberately out of scope for MaxIOs3:

- **S3 versioning with full delete-marker semantics** — the complexity is high
  relative to the use cases MaxIOs3 targets
- **Multi-region replication** — MaxIOs3 is a single-site server
- **IAM-compatible policy evaluation** — bucket policies cover the common cases;
  full IAM with roles, groups, and session tokens is not planned
- **The MinIO admin API in full** — only the subset needed for basic `mc` and
  tooling compatibility is considered
- **S3 Glacier / storage tiering** — storage class values are stored and
  returned but no actual tiering is performed
