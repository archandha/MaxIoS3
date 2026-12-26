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
gone can `TRIM()` in the query or quote its fields.

### Telling it apart from a bug

A `WHERE` clause that matched before this change and does not now, against a CSV
with spaces after its delimiters, is this behaviour and not a regression. A
quick check:

```sql
SELECT * FROM S3Object WHERE col = ' value'
```

If adding the leading space makes the row appear, the value really does carry
it. If neither form matches, something else is wrong.

The behaviour is pinned by `unquoted_whitespace_is_kept` and
`unquoted_whitespace_counts_in_a_where_clause` in `src/handlers/multipart.rs`.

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

## minio-java cannot sign repeated query parameters

MinIO's Mint suite reports `listenBucketNotification()` failing with
`SignatureDoesNotMatch`. That is minio-java deviating from AWS SigV4, not a bug
here: it does not sort repeated query parameter values, and says so in its own
source. Real AWS S3 rejects the same signature. Full reasoning in
`roadmap.md`.

Count this Mint failure as expected.

---

## S3 Select ignores most serialization options

`QuoteCharacter`, `QuoteEscapeCharacter`, `QuoteFields`, `Comments`,
`AllowQuotedRecordDelimiter` and `JSONOutputSerialization` are accepted and then
ignored; the quote character is always `"` and the output is always CSV. Mint's
`s3select` suite tests exactly these and therefore fails. See `roadmap.md`.
