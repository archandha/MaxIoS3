# Deliberate deviations from S3

Behaviour that is intentional but will surprise someone testing MaxIOs3 against
a real S3 implementation, or against an older build of this server. Each entry
says what changed, why, and how to tell it apart from a bug.

For gaps that are simply unimplemented, see `roadmap.md`.

---

## S3 Select does not trim whitespace in CSV fields

Whitespace around a CSV value is part of that value. Given

```csv
name,count
 alice,1
alice,2
```

the first record's `name` is `" alice"`, with the leading space, not `"alice"`.
It follows that

```sql
SELECT count FROM S3Object WHERE name = 'alice'
```

returns `2` only -- one record, not two. Matching the other one means asking for
the space: `WHERE name = ' alice'`.

The same value is written back out unchanged, so a `SELECT *` over a file whose
columns are padded for readability returns the padding too.

### Why

Until December 2026 every field was trimmed after splitting. That looked
convenient and was wrong in a way that lost data: the trim ran on quoted fields
as well, so `"ac, abs, moon"` came back as `ac,abs,moon` -- the spaces gone and
the quoting destroyed. The trim could not be kept for unquoted fields alone
without inventing a rule S3 does not have, so it went entirely.

RFC 4180 and S3 Select both treat whitespace as data. A client that wants it
gone has to quote its fields, or to write them without the padding: `TRIM()` is
not implemented.

### Telling it apart from a bug

A `WHERE` clause that matched before this change and does not now, against a CSV
with spaces after its delimiters, is this behaviour and not a regression. A
quick check:

```sql
SELECT * FROM S3Object WHERE col = ' value'
```

If adding the leading space makes the row appear, the value really does carry
it. If neither form matches, something else is wrong.

The behaviour is pinned by `quotes_and_escapes_are_read` in
`src/select/tests.rs`.

---

## A missing bucket sub-resource answers 404, not a default document

`GET /bucket?acl`, `?logging`, `?accelerate`, `?requestPayment`,
`?intelligent-tiering`, `?inventory` and `?metrics` return
`NoSuchLifecycleConfiguration` when nothing has been stored. Real S3 answers
200 with a default document instead -- an unset ACL still has an owner, an unset
`requestPayment` is still `BucketOwner`.

The sub-resources that do have their own code -- `cors`, `tagging`, `website`,
`replication`, `encryption`, `publicAccessBlock`, `ownershipControls`,
`lifecycle` -- answer correctly. See `missing_config_error` in `src/error.rs`.

---

## Unsupported sub-resources answer 501 NotImplemented

Object ACLs, retention, legal holds and torrents are not implemented. Requests
for them, such as `PUT /bucket/key?acl`, get `501 NotImplemented`.

`PUT` and `DELETE` also refuse any query parameter without a value that the
server does not know, because that is what a sub-resource looks like. Real S3
ignores unknown parameters. The difference is deliberate: until December 2026
such requests were carried out on the object itself, so `PUT ?acl` replaced its
content with the ACL document and `DELETE ?tagging` deleted it, and both
reported success. See `reject_sub_resource_strictly` in `src/handlers/mod.rs`.

---

## minio-java cannot sign repeated query parameters

MinIO's Mint suite reports `listenBucketNotification()` failing with
`SignatureDoesNotMatch`. That is minio-java deviating from AWS SigV4, not a bug
here: it does not sort repeated query parameter values, and says so in its own
source. Real AWS S3 rejects the same signature. Full reasoning in
`roadmap.md`.

Count this Mint failure as expected.

---

## S3 Select supports a part of the SQL

What is not supported is refused with an error, so that no query returns wrong
rows unnoticed. Supported are:

- `SELECT *`, or a list of columns, literals and conditions, with `AS` names.
  Columns are found by their name in the header or as `_1`, `_2` and so on.
- `WHERE` with `=`, `<>`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`,
  `BETWEEN`, `IN`, `LIKE` with `ESCAPE`, `IS NULL` and parentheses
- `CAST` to `INT`, `FLOAT`, `DECIMAL`, `NUMERIC`, `STRING` and `BOOL`
- `LIMIT`
- All options for reading and writing CSV, and JSON as output

Not supported are JSON, Parquet and compressed input, `ScanRange`, arithmetic,
aggregates such as `COUNT` and functions such as `TRIM`.

A field of a CSV file is a text. Compared with a number, it is read as a
number: `n > 5` finds `10`, but `n > '5'` compares the characters and does not.
Two columns are two texts as well, so that numbers in them need a `CAST`:
`CAST(a AS FLOAT) > CAST(b AS FLOAT)`. An empty field cannot be cast. A
field that is no number is neither greater nor less than one. An empty field is
an empty text and not `NULL`; `NULL` are only the fields a short row lacks.

The default record delimiter is `\n`. A file with Windows line ends needs
`RecordDelimiter` `\r\n`, or the last field of each row ends with `\r`.

## Checksums are not returned on a ranged GET

A stored `x-amz-checksum-*` value covers the whole object. A ranged `GET`
returns part of it, so the header is left off that response, exactly as S3
does.

This matters because a client that receives the header checks the bytes it got
against it. Sent with a partial body, the whole-object checksum never matches,
and the client rejects a range it read perfectly well. The AWS CLI fails such a
read with

```
Expected checksum 4BkqeRjBx3E= did not match calculated checksum: M3eFcAZSQlc=
```

A read with `partNumber` is different: it returns exactly the bytes of one part,
so the response carries that part's checksum. An arbitrary `Range` never does,
even if it happens to match a part. A client that needs the checksum should read
the whole object or a whole part.

## Conditional writes

`If-Match` and `If-None-Match` are honoured by `PutObject`, `CopyObject` and
`CompleteMultipartUpload`, and `If-Match` by `DeleteObject`. Check and write are
one atomic step, so of several concurrent `If-None-Match: *` requests exactly
one succeeds. That holds within one server process: two servers sharing the
same storage and database do not see each other's locks.

`If-None-Match` also accepts an ETag, where S3 only allows `*`.

## Multipart checksums

The algorithm and type named at `CreateMultipartUpload` apply to the whole
upload. A part sent without that checksum is not refused, as S3 does; the server
computes the value itself. A checksum the client does send is always verified.

- `COMPOSITE` is the default, `FULL_OBJECT` is available for the CRCs and is the
  only type for CRC64NVME, as in S3.
- An unknown algorithm is refused with `InvalidArgument` at
  `CreateMultipartUpload`.
- `CopyObject` stores a full-object checksum in place of a composite one, since
  the copy has no parts. The ETag is still taken over from the source.

## Checksum algorithms

All algorithms S3 defines are verified, stored and returned: CRC32, CRC32C,
CRC64NVME, SHA1, SHA256, SHA512, MD5, XXHASH64, XXHASH3 and XXHASH128. A body
that does not match its checksum is rejected rather than stored.

## `GetBucketLocation` works for every user

S3 refuses it without a permission. Here any authenticated user gets the
location of any bucket, unless the bucket policy denies `s3:GetBucketLocation`.
Clients ask for it first, even if they may only use some of the objects, and the
answer is the same for all buckets.

## Without a signature, only reading

A bucket policy that allows something to the principal `*` applies to requests
without a signature as well, but only for `s3:GetObject` (reading an object) and
`s3:ListBucket` (listing). Writing, deleting and everything else always needs a
user, even if the policy allows `s3:*` to everybody. S3 would accept such
requests.

```json
{"Version": "2012-10-17", "Statement": [{
  "Effect": "Allow", "Principal": "*",
  "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/public/*"}]}
```

- `*` includes every user of the server, and those may do all the policy says,
  including writing.
- `RestrictPublicBuckets` in the `publicAccessBlock` of the bucket turns off
  access without a signature. `BlockPublicPolicy` refuses new policies for `*`.
  The two settings for ACLs have no effect, because there are no ACLs. Unlike in
  S3, both also apply if a `Condition` limits the policy to certain addresses.
- A missing bucket is answered with `AccessDenied` instead of `NoSuchBucket`, so
  that names cannot be guessed.

## Conditions in bucket policies

This allows everybody in a network to read, and nobody to use HTTP:

```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Principal": "*",
   "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*",
   "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}},
  {"Effect": "Deny", "Principal": "*",
   "Action": "s3:*", "Resource": ["arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket/*"],
   "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
```

| Key | Operators |
|-----|-----------|
| `aws:SourceIp` | `IpAddress`, `NotIpAddress` |
| `aws:SecureTransport` | `Bool` |
| `aws:CurrentTime` | `DateEquals`, `DateNotEquals`, `DateLessThan`, `DateLessThanEquals`, `DateGreaterThan`, `DateGreaterThanEquals` |
| `aws:username` (the `userId`), `aws:UserAgent`, `aws:Referer`, `s3:prefix`, `s3:delimiter` | `StringEquals`, `StringLike`, `StringEqualsIgnoreCase` and their `Not` forms |

`Null` works for all keys, and so does `IfExists` after the other operators. As
in S3, all conditions of a statement have to be met, and one of several values
is enough. If a request says nothing about a key, only the `Not` forms are met.

- Behind a reverse proxy, the address and the connection are those of the proxy,
  unless `TRUSTED_PROXIES` names it, see [configuration.md](configuration.md).
- `aws:UserAgent` and `aws:Referer` are whatever the client claims. They protect
  nothing.
- `s3:prefix` and `s3:delimiter` only exist for `s3:ListBucket`. Listing versions
  and uploads does not support a delimiter and counts as a request without one.
- A `Deny` applies to the owner as well. The policy itself always remains
  accessible to them.

## Policies that are not fully supported are refused

`PutBucketPolicy` answers `MalformedPolicy` for other conditions, for variables
such as `${aws:username}`, and for `NotPrincipal`, `NotAction` and `NotResource`.
Ignoring them would allow more than the policy says. Versions before December
2026 did drop a `Condition` silently: check old policies with `GetBucketPolicy`,
and set them again.
