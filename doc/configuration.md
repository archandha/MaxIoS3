# Configuration

MaxIOs3 is configured entirely through environment variables. A `.env` file in
the working directory is loaded automatically on startup.

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `PORT` | TCP port to listen on | `3000` |
| `HOST` | Bind address | `0.0.0.0` |
| `STORAGE_ROOT` | Directory where object data is stored | `./data` |
| `DATABASE_URL` | Metadata backend connection string (see [Database](#database)) | `sqlite:metadata.db` |
| `LOG_LEVEL` | Tracing log level (`error`, `warn`, `info`, `debug`, `trace`) | `info` |
| `TLS_CERT` | Path to PEM-encoded TLS certificate | *(unset — HTTP)* |
| `TLS_KEY` | Path to PEM-encoded TLS private key | *(unset — HTTP)* |
| `ADMIN_ACCESS_KEY` | Access key of the administrator (see [Administrator](#administrator)) | *(unset — generated)* |
| `ADMIN_SECRET_KEY` | Secret key of the administrator | *(unset — generated)* |

### SQLite (default)

```bash
STORAGE_ROOT=./data \
DATABASE_URL=sqlite:./metadata.db \
LOG_LEVEL=warn \
./target/debug/maxios3
```

### PostgreSQL

```bash
STORAGE_ROOT=./data \
DATABASE_URL=postgres://maxios3:secret@localhost/maxios3db \
LOG_LEVEL=warn \
./target/debug/maxios3
```

### HTTPS

Set both `TLS_CERT` and `TLS_KEY` to enable HTTPS. If either is absent the
server falls back to plain HTTP.

```bash
TLS_CERT=/etc/ssl/certs/server.pem \
TLS_KEY=/etc/ssl/private/server.key \
./target/debug/maxios3
```

## Database

MaxIOs3 supports two metadata backends. The backend is selected automatically
from the `DATABASE_URL` scheme — no other configuration is required.

| URL scheme                          | Backend    | When to use                                                       |
|-------------------------------------|------------|-------------------------------------------------------------------|
| `sqlite:…`                          | SQLite     | Development, single-node deployments, zero external dependencies  |
| `postgres://…` or `postgresql://…`  | PostgreSQL | Production, concurrent PUT workloads, future multi-node setups    |

The schema is created automatically on first startup — no manual migration step
is needed for either backend.

### SQLite limitations

SQLite serializes all writes through a single connection. Under concurrent PUT
load this limits metadata throughput. It also cannot be shared across multiple
MaxIOs3 nodes, so SQLite is not suitable for clustered deployments.

### Schema

Both backends share the same logical schema:

| Table | Contents |
|-------|----------|
| `buckets` | Bucket names, creation timestamps |
| `objects` | Object keys, sizes, content types, checksums, storage class, and arbitrary metadata JSON |
| `multipart_uploads` | Active upload sessions (bucket, key, upload ID, metadata) |
| `multipart_parts` | Individual parts for each upload session (part number, size, MD5 checksum, `x-amz-checksum-*` values) |
| `users` | Access key, secret key, and role for each user |
| `bucket_policies` | Per-bucket JSON access control policies |
| `bucket_lifecycle` | Per-bucket lifecycle XML |
| `bucket_versioning` | Per-bucket versioning status |
| `bucket_object_lock` | Per-bucket object lock configuration XML |
| `bucket_configs` | Generic sub-resource blobs (CORS, encryption, ACL, tagging, etc.) |

## Storage Layout

Object data is stored as plain files under `STORAGE_ROOT`:

```
data/
  <bucket-name>/
    <object-key>           # regular objects
    some/prefix/<key>      # keys with slashes become directory paths
  .temp/
    <upload-id>/
      1                    # part files during multipart upload
      2
      ...
```

Temporary part files are removed automatically after `CompleteMultipartUpload`
or `AbortMultipartUpload`. The background garbage collector also cleans up
uploads that have been open for more than 24 hours.

## Administrator

An administrator is a user with the user id `admin`, who may call the
[admin API](admin-api.md) to manage the others.

**With `ADMIN_ACCESS_KEY` and `ADMIN_SECRET_KEY` set**, every start makes sure
that this account exists, is enabled and has this secret. That is also how to
change the secret, or how to get back in after losing it. Setting only one of
the two is an error, and the server does not start.

**Without them**, the first start generates an administrator and prints the
credentials to standard output. They are shown only once. Later starts leave
the existing administrators alone.

Earlier versions created an account with the example keys of the AWS
documentation (`AKIAIOSFODNN7EXAMPLE`). Those are public, so the server disables
that account at startup, unless it has got another secret or is configured as
the administrator, which only makes sense for tests.
