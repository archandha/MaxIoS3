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
| `MASTER_KEY` | Encrypts the secret keys in the database (see [Master key](#master-key)) | *(unset — plain text)* |
| `MASTER_KEY_PREVIOUS` | The former master key, while changing it | *(unset)* |
| `TRUSTED_PROXIES` | Addresses of reverse proxies (see [Reverse proxy](#reverse-proxy)) | *(unset — none)* |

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

### Reverse proxy

Bucket policies can ask for the address of the client and for HTTPS. Behind a
proxy, the server learns both from the headers `X-Forwarded-For` and
`X-Forwarded-Proto`. Because every client can send these, only those from the
addresses in `TRUSTED_PROXIES` count:

```bash
TRUSTED_PROXIES=10.0.0.5,192.168.7.0/24 ./target/debug/maxios3
```

The proxy has to append the address of its client to `X-Forwarded-For` and to
replace `X-Forwarded-Proto`. For nginx:

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
```

Do not list networks with ordinary clients: whoever is in there can claim any
address.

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
  layout                   # version of this layout, currently 2
  objects/
    <bucket-name>/
      2c/f2/2cf24dba…      # an object, named after the SHA-256 of its key
  .temp/
    <upload-id>/
      1                    # part files during multipart upload
      2
      ...
```

A key never becomes a path, so it may contain anything, and the objects spread
evenly over the directories however they are named.

**Only the database knows which key a file belongs to.** Without it, the contents
are still there, but nobody can tell what they are, see
[Backup and restore](#backup-and-restore). To find the file of an object:

```bash
printf %s 'photos/cat.jpg' | sha256sum
```

The other way round, with PostgreSQL:

```sql
SELECT bucket, key FROM objects
WHERE encode(sha256(convert_to(key, 'UTF8')), 'hex') = '2cf24dba…';
```

and with SQLite:

```bash
python3 - metadata.db 2cf24dba… <<'EOF'
import hashlib, sqlite3, sys
for bucket, key in sqlite3.connect(sys.argv[1]).execute("SELECT bucket, key FROM objects"):
    if hashlib.sha256(key.encode()).hexdigest() == sys.argv[2]:
        print(bucket, key)
EOF
```

### Data of earlier versions

Up to January 2027, files were named after the keys. The server refuses to start
with such a `STORAGE_ROOT`, and there is no conversion. To keep the data, run the
former version alongside the new one, each with its own `STORAGE_ROOT`, database
and port, and copy the buckets with an S3 client, for example with `aws s3 sync`
by way of a local directory. Users, policies and the settings of the buckets have
to be set up again.

Temporary part files are removed automatically after `CompleteMultipartUpload`
or `AbortMultipartUpload`. The background garbage collector also cleans up
uploads that have been open for more than 24 hours.

## Backup and restore

A backup needs all three of these. One without the others is of little use:

| What | Without it |
| ---- | ---------- |
| The metadata database | The files have no names. A hash cannot be turned back into a key, only known keys can be tried. Users, policies, content types and all settings are lost as well |
| `STORAGE_ROOT` with `objects/` and the file `layout` | The objects are listed, but have no content |
| `MASTER_KEY`, if it is set | The secret keys in the database cannot be read, and the server does not start. Keep it in another place than the backup |

`.temp/` only contains unfinished uploads and can be left out.

### Backup

Database and files have to be from the same moment. The safe way is to stop the
server, copy both and start it again, or to take one snapshot of a file system
that contains both.

If the server has to keep running, **save the database first and the files
afterwards**:

```bash
# SQLite. Do not copy the file of a running server with cp.
python3 -c 'import sqlite3, sys
sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))' metadata.db backup/metadata.db
# PostgreSQL
pg_dump "$DATABASE_URL" > backup/metadata.sql

rsync -a --delete --exclude=/.temp ./data/ backup/data/
```

In this order, an object that is uploaded in between is missing in the backup, but
its file does no harm. An object that is deleted in between is listed without
content, and one that is replaced has the new content with the former ETag and
size. In the other order, every new object would be listed without content.

### Restore

Stop the server, put back the database and the files, and start it with the same
`MASTER_KEY`. Afterwards, check that they fit together. This lists the objects
whose file is missing or has another size:

```bash
python3 - metadata.db ./data <<'EOF'
import hashlib, os, sqlite3, sys
database, root = sys.argv[1:]
for bucket, key, size in sqlite3.connect(database).execute("SELECT bucket, key, size FROM objects"):
    name = hashlib.sha256(key.encode()).hexdigest()
    path = os.path.join(root, "objects", bucket, name[:2], name[2:4], name)
    if not os.path.exists(path):
        print("missing:", bucket, key)
    elif os.path.getsize(path) != size:
        print("other size:", bucket, key)
EOF
```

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

## Master key

SigV4 needs the secret keys themselves, not just a hash. Without `MASTER_KEY`
they are stored in plain text, and the server warns about it at startup. With
it they are encrypted (AES-256-GCM), so a copy of the database alone is not
enough to sign requests.

```bash
MASTER_KEY=$(openssl rand -hex 32)
```

- **Turning it on:** set the key and restart. Secrets already stored are
  encrypted at startup. Backups made before still contain them in plain text,
  and PostgreSQL may keep old row versions until `VACUUM FULL users`, so change
  secrets that matter.
- **Changing it:** set the new key as `MASTER_KEY` and the old one as
  `MASTER_KEY_PREVIOUS`, restart, then remove `MASTER_KEY_PREVIOUS`.
- **Losing it:** the secrets cannot be recovered, and the server does not start
  with a missing or wrong key. Empty the `users` table and create the users
  again with the same user ids. Buckets and objects are not affected.

The key protects the database, not the server: whoever can read the
configuration or the memory of the server has the secrets, too. Keep the key
apart from the backups of the database.
