# MaxIOs3

A lightweight, S3-compatible object storage server built with Rust, Axum, and SQLite or PostgreSQL.

## Overview

MaxIOs3 implements a broad subset of the Amazon S3 API, allowing applications
to store and retrieve objects using any standard S3 client. It is designed for
simplicity and compatibility: a single process, a pluggable metadata backend
(SQLite for zero-dependency setups, PostgreSQL for production), and the local
file system for object data.

## Features

- **Broad S3 API coverage** — bucket and object CRUD, multipart uploads,
  CopyObject, UploadPartCopy, DeleteObjects, pre-signed URLs (GET/PUT/POST),
  conditional GET and DELETE, byte-range GET, object tagging, bucket CORS /
  life cycle / encryption / policy, GetObjectAttributes, S3 Select (CSV)
- **SigV4 authentication** — AWS Signature Version 4 request signing
- **Bucket policies** — JSON-based access control (Allow/Deny by action,
  resource, and principal)
- **Additional checksum algorithms** — CRC32, CRC32C, CRC64NVME, SHA-1,
  SHA-256, SHA-512, MD5 and XXHASH64/3/128 alongside the standard MD5 ETag
- **Multipart upload garbage collection** — background task cleans up stale
  uploads after 24 hours
- **TLS/HTTPS** — optional, via PEM certificate and key
- **Pluggable metadata backend** — SQLite (zero-dependency, default) or
  PostgreSQL (production, concurrent writes); selected automatically from the
  `DATABASE_URL` scheme, schema created on first run
- **File system storage** — objects stored as plain files under `STORAGE_ROOT`, named after
  a hash of their key. Only the database knows the names, so
  [back up both together](doc/configuration.md#backup-and-restore)
- **MinIO compatibility extensions** — health/readiness endpoints, Prometheus
  metrics stubs, `x-minio-force-delete` header, pre-signed POST policies

## Quick Start

### Prerequisites

- Rust (latest stable)

### Running

```bash
cargo build

# SQLite (default, zero-dependency)
STORAGE_ROOT=./data DATABASE_URL=sqlite:./metadata.db ./target/debug/maxios3

# PostgreSQL
STORAGE_ROOT=./data DATABASE_URL=postgres://user:pass@localhost/maxios3db ./target/debug/maxios3
```

The server starts on `http://0.0.0.0:3000` by default. The first start creates an
administrator and prints the credentials once. To choose them yourself, set
`ADMIN_ACCESS_KEY` and `ADMIN_SECRET_KEY` (see [Configuration](doc/configuration.md#administrator)).

### HTTPS

```bash
TLS_CERT=cert.pem TLS_KEY=key.pem ./target/debug/maxios3
```

When both variables are set the server switches to HTTPS automatically.

## Documentation

- [Configuration](doc/configuration.md) — environment variables, database schema, administrator
- [Unit Testing](doc/TESTING.md) — running `cargo test`, writing new tests
- [Integration Testing with Mint](doc/Other_testing.md) — S3 compatibility test suite results
- [Deliberate deviations from S3](doc/s3-compatibility.md) — intentional
  behaviour that will surprise someone testing against real S3
- [Road map](doc/roadmap.md) — planned features and known limitations

## S3 Compatibility

MaxIOs3 is tested against [MinIO Mint](https://github.com/minio/mint), which
drives the server with the AWS and MinIO clients. The full run passes 580 tests
and fails 9; none of the AWS SDK or CLI suites reports a failure. See
[doc/Other_testing.md](doc/Other_testing.md) for the results of each suite and
the reason for every failure, and
[doc/s3-compatibility.md](doc/s3-compatibility.md) for deliberate deviations.

## License & Disclaimer
This project is licensed under the GNU Affero General Public License v3.0 (AGPLv3). See the 
[LICENSE](LICENSE.md) file in the root directory for more details.

*Development Transparency:* This project was developed, structured, and tested with the assistance 
of generative AI models (Google Gemini, Anthropic Claude). While the code has been thoroughly 
reviewed and tested by the author, no guarantee of absolute error-free operation is provided.

Disclaimer / Haftungsausschluss (Germany / § 521 BGB): The software is provided "as is", without 
warranty of any kind, express or implied. Use of the software is at your own risk. As this software 
is provided free of charge, the author's liability under German law is limited to intent and 
gross negligence (Vorsatz und grobe Fahrlässigkeit) according to § 521 BGB.

DE: Die Software wird "wie besehen" (as-is) und ohne jegliche ausdrückliche oder stillschweigende 
Gewährleistung zur Verfügung gestellt. Da diese Software kostenlos zur Verfügung gestellt wird, 
ist die Haftung des Autors nach deutschem Recht auf Vorsatz und grobe Fahrlässigkeit beschränkt (§ 521 BGB). 
Für Datenverluste, Betriebsunterbrechungen oder andere Schäden, die durch die Nutzung dieser Software entstehen, 
wird – soweit gesetzlich zulässig – keine Haftung übernommen. Bitte teste die Software ausgiebig, 
bevor du ihr kritische Daten anvertraust.
