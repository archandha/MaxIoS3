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
- `SelectObjectContent` — CSV input, CSV and JSON output, `WHERE` conditions and `LIMIT`, see [s3-compatibility.md](s3-compatibility.md)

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
- Bucket policies — Allow/Deny by action, resource ARN pattern, and principal. A user is named by the `userId`: `arn:aws:iam:::user/<userId>`. A `Condition` can ask for the address, the connection, the time and more, see [s3-compatibility.md](s3-compatibility.md). `NotAction`, variables and the like are not supported and refused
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
- `GET    /minio/v1/admin/listbuckets` — list all buckets and their owners
- `PUT    /minio/v1/admin/setbucketowner?bucket=B&userId=U` — hand a bucket over
- `GET`, `POST`, `PUT`, `DELETE /minio/v1/user/keys` — users manage their own keys
- `/minio/v1/admin/userpolicy`, `listgroups`, `setgroup`, `removegroup` — policies of users and groups, also for a part of the administration
- `GET    /minio/v1/admin/usage`, `PUT /minio/v1/admin/setlimits?userId=U` — storage and buckets of the users, and limits for them
- `PUT    /minio/v1/admin/setuserinfo?accessKey=X&status=enabled|disabled` — enable or disable a user

### MinIO compatibility extensions

- Health endpoints: `GET /minio/health/live`, `GET /minio/health/ready`
- Prometheus metrics stubs: `/minio/v2/metrics/{cluster,node,bucket,resource}`
- Force-delete header: `x-minio-force-delete: true` on `DELETE /{bucket}` or `DELETE /{bucket}/{prefix}`
  deletes all matching objects recursively, or none if the bucket policy protects one of them. A slash in
  front of the prefix is ignored, unless there are only objects whose keys start with it. If there are both,
  nothing is deleted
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

Conditions, `LIMIT` and the CSV options are implemented, everything else is
refused. Missing:

- JSON input, which most of Mint's `s3select` suite uses
- Aggregate functions (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`) and arithmetic
- String and date functions
- Compressed input
- Working on a stream: object and result are held in memory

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

Remaining gaps:

- `mc admin` uses an encrypted protocol of its own, which is not supported.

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

### Performance

Measured on 2027-01-02 with release builds on a laptop (Intel i7-8565U without SHA
instructions, NVMe, ext4), client and server on the same machine. The figures are
good for comparing, not as a promise. In the order of benefit:

| Step | Before | With the change |
| ---- | ------ | --------------- |
| SQLite in WAL mode: small uploads, 8 connections | 80/s, and some fail with 500 `database is locked` | see below |
| `TCP_NODELAY`: small downloads, per request | 42 ms | 1.5 ms (8 connections) |
| Read files in pieces of 256 KiB instead of 4 KiB: large downloads | 0.21 GB/s | 3.0 GB/s |
| No SHA-256 for uploads that do not send one: large uploads | 0.12 GB/s | 0.47 GB/s |
| SHA-256 from `aws-lc-rs` for those that do | 0.12 GB/s | 0.20 GB/s |

- **Listing** loads all objects of the bucket for every page: 0.2 s with 20,000
  objects, whether 10 or 1000 are asked for. The database should return the page.
- A small request costs the server about 1 ms of processor time. Where it goes has
  not been examined.

#### Uploads that survive a power failure

An upload is confirmed before its file is synced to disk. After a power failure,
the database can know an object whose file is empty or missing. A crash of the
server alone does no harm. Small uploads per second with SQLite in WAL mode:

| What is on disk when the upload is confirmed | 1 connection | 8 | 32 |
| -------------------------------------------- | -----------: | -: | -: |
| Nothing for certain (`synchronous=NORMAL`) | 900 | 2500 | 2800 |
| The entry in the database, not the file | 200 | 210 | 235 |
| The file and its directory, not the entry | 117 | 475 | 1350 |
| Both | 82 | 130 | 200, some fail with `database is locked` |

For large uploads, the difference is within the variation of the measurement.

S3 promises that a confirmed object is stored, so both should be on disk by
default. Syncing files works in parallel, but SQLite syncs every entry on its
own, and the connections block each other. A single writer that commits the
entries of all waiting uploads together should get close to the third row and
remove the lock errors. That is not measured yet, and neither is PostgreSQL.

#### Directory layout

Within the server, files named after keys and files named after hashes perform the
same. Without it, with 1,000,000 objects and 400 MB of memory, so that the
directories do not fit into the cache:

| Layout | Random reads | Directories | For a bucket with 2000 objects |
| ------ | -----------: | ----------: | -----------------------------: |
| Named after the key, one directory | 4346/s | 33 MiB | 0.1 MiB |
| Hash, one level `ab/` | 2319/s | 103 MiB | 1.0 MiB |
| Hash, two levels `ab/cd/` (current) | 1068/s | 257 MiB | 8.7 MiB |

One level is better up to at least this size. Changing it needs a new layout
version, so the sooner the better.

#### Zero-copy transfers

Downloads go from the file through a buffer of the server to the socket. With
`sendfile`, the kernel does this alone, and the network card can fetch the data
from the page cache itself. A minimal test server with `sendfile` reached 7 GB/s
instead of 3 with a seventh of the processor time (0.07 instead of 0.49 s/GB).

- hyper has no way to hand over a file, so this needs a path of its own around it
  for large, unencrypted downloads. It pays off from about 25 Gbit/s; below that,
  the larger buffer is enough.
- With TLS, `sendfile` needs kernel TLS (`ktls`), and network cards with TLS
  offload can then encrypt as well. Today: 0.7 GB/s at 1.4 s/GB in user space.
- Uploads cannot bypass the server: the ETag is the MD5 of the content, and the
  checksums have to be verified. Copies inside the server could use
  `copy_file_range` if no new checksum is wanted.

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

Keys are opaque strings as in S3, up to 1024 bytes. Only a NUL byte is refused
with HTTP 400 `InvalidKey`, because PostgreSQL cannot store it.

Keys with a `.` or `..` component or with several slashes in a row work, but many
HTTP clients and proxies rewrite such paths before they send them. The signature
does not match then.

### Bucket ownership is coarse

A bucket belongs to the user (`userId`) who created it, whichever access key was
used. Without a bucket policy nobody else has access. An administrator can hand a
bucket over with the [admin API](admin-api.md#change-the-owner-of-a-bucket).

- Buckets without a recorded owner, and those whose owner has no access key
  left, fall to the administrators (`userId` `admin`). A new user with the same
  `userId` gets them back.
- Objects have no owner of their own. Listings name the owner of the bucket, and
  leave it out for requests without a signature: S3 would show it, but there it
  is not the name of a user.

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

---

## Non-Goals

The following are deliberately out of scope for MaxIOs3:

- **S3 versioning with full delete-marker semantics** — the complexity is high
  relative to the use cases MaxIOs3 targets
- **Multi-region replication** — MaxIOs3 is a single-site server
- **Full IAM** — policies of buckets, users and groups cover the common cases;
  roles, managed policies and permission boundaries are not planned
- **The MinIO admin API in full** — only the subset needed for basic `mc` and
  tooling compatibility is considered
- **S3 Glacier / storage tiering** — storage class values are stored and
  returned but no actual tiering is performed
