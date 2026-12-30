# Other Testing Measures

## MinIO Mint Integration Test Suite

[MinIO Mint](https://github.com/minio/mint) is an official S3 compatibility test suite maintained by MinIO. It runs a battery of functional tests against an S3-compatible endpoint using multiple client SDKs simultaneously, making it the most comprehensive third-party compatibility benchmark available.

### Setup

The project uses a local Docker image built from the mint repository (`mein-mint`). A helper script wraps the Docker invocation:

```bash
./run-mint-test.sh <suite-name>
```

The script passes the server endpoint, credentials, and a log volume mount to the container. Test results are written to `/tmp/mint/<suite-name>/log.json` in JSON Lines format, one entry per test function.

To build the local mint image:

```bash
# Clone https://github.com/minio/mint and run docker build -t mein-mint .
# (or pull minio/mint:edge and tag it)
```

### Available Suites

Mint ships with the following test suites, each exercising the server through a different S3 client library:

| Suite | Client Library |
|-------|---------------|
| `awscli` | AWS CLI v2 |
| `aws-sdk-go-v2` | AWS SDK for Go v2 |
| `aws-sdk-java-v2` | AWS SDK for Java v2 |
| `aws-sdk-php` | AWS SDK for PHP |
| `aws-sdk-ruby` | AWS SDK for Ruby |
| `minio-go` | MinIO Go client |
| `minio-java` | MinIO Java client |
| `minio-js` | MinIO JavaScript client |
| `minio-py` | MinIO Python client |
| `mc` | MinIO Client (`mc`) CLI |
| `s3cmd` | s3cmd CLI |
| `healthcheck` | MinIO health and metrics endpoints |
| `versioning` | S3 bucket versioning API |
| `s3select` | S3 Select (SQL queries on objects) |

### Current Results (as of 2026-12-29)

A full run (`MINT_MODE=full`): 591 passed, 8 failed, 68 skipped. Only compare
runs of the same mode, `core` contains far fewer tests.

| Suite | Passed | Failed | Skipped | Notes |
|-------|-------:|-------:|--------:|-------|
| `aws-sdk-go-v2` | 24 | 0 | 0 | |
| `aws-sdk-java-v2` | – | – | – | The suite ends without recording a single result, so it says nothing |
| `aws-sdk-php` | 13 | 0 | 0 | |
| `aws-sdk-ruby` | 13 | 0 | 0 | |
| `awscli` | 18 | 0 | 0 | |
| `healthcheck` | 6 | 0 | 0 | |
| `mc` | 28 | 1 | 0 | |
| `minio-go` | 123 | 3 | 27 | |
| `minio-java` | 86 | 3 | 23 | |
| `minio-js` | 247 | 0 | 0 | |
| `minio-py` | 14 | 1 | 0 | |
| `s3cmd` | 8 | 0 | 0 | |
| `s3select` | 11 | 0 | 0 | Only the two tests of the CSV options count: the others print their failures as passed, and most of them need JSON input, which is not supported |
| `versioning` | 0 | 0 | 18 | Bucket versioning is not implemented |

### The remaining failures

| Test | Reason |
|------|--------|
| `mc` `test_admin_users` | Needs MinIO's own admin API, which is not part of S3 and a non-goal |
| `minio-go` `CopyObjectWithChecksums` (2) | The checksum the test expects does not belong to the random data in the image |
| `minio-go` `SetBucketCors` | The first nine cases pass, then the test writes an object without a signature. That is refused on purpose, see [s3-compatibility.md](s3-compatibility.md) |
| `minio-java` `listenBucketNotification` | Signs repeated query parameters against the specification, see [s3-compatibility.md](s3-compatibility.md) |
| `minio-java` `putObject` | Uses the storage class `INVALID`, which is refused with `InvalidArgument` |
| `minio-java` `putObjectFanOut` | MinIO extension, not implemented |
| `minio-py` `test_negative_put_object_with_path_segment` | Expects another error than `InvalidKey` for a key with a leading `/` |

