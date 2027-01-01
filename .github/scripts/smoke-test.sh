#!/usr/bin/env bash
#
# End-to-end smoke test: drives a running maxios3 instance with the AWS CLI.
#
# Covers the paths unit tests cannot reach — SigV4 request signing, multipart
# upload assembly, byte-range GET and pre-signed URLs — plus the negative case
# that a wrong secret key is actually rejected.
#
# Expects a server on $ENDPOINT and AWS_* credentials in the environment.

set -euo pipefail

ENDPOINT="${ENDPOINT:-http://127.0.0.1:3000}"
BUCKET="smoke-$$"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

s3() { aws --endpoint-url "$ENDPOINT" --no-cli-pager "$@"; }

# --no-progress keeps the per-chunk upload bar out of the CI log.
cp_quiet() { s3 s3 cp --no-progress "$@"; }

# Listings go to a file before they are searched, never straight into a pipe.
# Under `set -o pipefail`, `aws ... | grep -q X` fails whenever grep finds its
# match and exits before aws has finished writing: aws then dies of SIGPIPE
# (exit 141) and pipefail reports the whole pipeline as failed, even though the
# match succeeded. That made this script fail at random.

step() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m  %s\n' "$1"; }
fail() { printf '    \033[31mFAIL\033[0m %s\n' "$1" >&2; exit 1; }

step "CreateBucket / ListBuckets"
s3 s3 mb "s3://$BUCKET"
s3 s3 ls > "$WORK/buckets.txt"
grep -q "$BUCKET" "$WORK/buckets.txt" || fail "new bucket missing from ListBuckets"
ok "bucket $BUCKET created and listed"

step "PutObject / GetObject round trip"
echo "hello maxios3" > "$WORK/small.txt"
cp_quiet "$WORK/small.txt" "s3://$BUCKET/small.txt"
cp_quiet "s3://$BUCKET/small.txt" "$WORK/small.out"
cmp -s "$WORK/small.txt" "$WORK/small.out" || fail "small object differs after round trip"
ok "small object round trip is byte-identical"

step "Stored size matches the source (aws-chunked framing must be decoded)"
# A server that fails to recognise the chunked framing writes the chunk headers
# and trailer to disk along with the payload. The round trip above then returns
# those bytes and every status code still says success, so check the size the
# server reports against the file we sent. Modern AWS SDKs compute a checksum by
# default and therefore frame even a tiny body this way.
src_size="$(wc -c < "$WORK/small.txt")"
got_size="$(s3 s3api head-object --bucket "$BUCKET" --key small.txt --query ContentLength --output text)"
[ "$got_size" = "$src_size" ] || \
    fail "stored size is $got_size, expected $src_size — chunked framing stored verbatim?"
ok "stored size is $src_size bytes, as sent"

step "Upload with an explicit trailing checksum"
# Pins the behaviour regardless of what the installed CLI does by default.
AWS_REQUEST_CHECKSUM_CALCULATION=when_supported \
    s3 s3api put-object --bucket "$BUCKET" --key checksummed.txt \
        --body "$WORK/small.txt" --checksum-algorithm CRC32 >/dev/null
s3 s3api get-object --bucket "$BUCKET" --key checksummed.txt "$WORK/checksummed.out" >/dev/null
cmp -s "$WORK/small.txt" "$WORK/checksummed.out" \
    || fail "object uploaded with a trailing CRC32 differs after round trip"
ok "trailing-checksum upload round trips intact"

step "Copying an object onto itself keeps its content"
# The S3 idiom for changing metadata. It used to truncate the object to zero
# bytes and answer 200, while HEAD went on reporting the old size.
s3 s3api copy-object --bucket "$BUCKET" --key small.txt \
    --copy-source "$BUCKET/small.txt" --metadata-directive REPLACE >/dev/null
s3 s3api get-object --bucket "$BUCKET" --key small.txt "$WORK/selfcopy.out" >/dev/null
cmp -s "$WORK/small.txt" "$WORK/selfcopy.out" || fail "self-copy changed the object's content"
ok "self-copy leaves the content intact"

step "CopyObject replaces metadata and tags when told to"
# Both directives used to be ignored: 200, and the old values stayed.
s3 s3api copy-object --bucket "$BUCKET" --key small.txt --copy-source "$BUCKET/small.txt" \
    --metadata-directive REPLACE --metadata colour=blue --content-type text/x-one \
    --tagging-directive REPLACE --tagging "stage=one" >/dev/null
s3 s3api copy-object --bucket "$BUCKET" --key small.txt --copy-source "$BUCKET/small.txt" \
    --metadata-directive REPLACE --metadata shape=round --content-type text/x-two >/dev/null
got="$(s3 s3api head-object --bucket "$BUCKET" --key small.txt \
    --query "join('/',[ContentType,to_string(Metadata.shape),to_string(Metadata.colour)])" --output text)"
[ "$got" = "text/x-two/round/null" ] || fail "metadata after REPLACE: $got"
got="$(s3 s3api get-object-tagging --bucket "$BUCKET" --key small.txt --query 'TagSet[0].Value' --output text)"
[ "$got" = "one" ] || fail "tags must survive replacing the metadata, got: $got"
ok "metadata and tags are replaced independently"

step "Headers outside ASCII are signed, stored and returned"
# They counted as empty: the signature failed, or the value was lost. A copy
# source counted as missing, and the request emptied the target instead.
# The aws-cli refuses to send such values, hence the hand-made signature.
python3 - "$ENDPOINT" "$BUCKET" <<'PY' || fail "headers outside ASCII"
import datetime, hashlib, hmac, http.client, os, sys, urllib.parse
host = urllib.parse.urlsplit(sys.argv[1]).netloc
region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
def call(method, path, headers={}, body=b"", charset="utf-8"):
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {"host": host, "x-amz-content-sha256": "UNSIGNED-PAYLOAD", "x-amz-date": date, **headers}
    names = sorted(headers)
    canonical = "\n".join([method, path, ""] + [n + ":" + headers[n] for n in names]
                          + ["", ";".join(names), "UNSIGNED-PAYLOAD"])
    scope = [date[:8], region, "s3", "aws4_request"]
    text = "\n".join(["AWS4-HMAC-SHA256", date, "/".join(scope), hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + os.environ["AWS_SECRET_ACCESS_KEY"]).encode()
    for part in scope + [text]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        os.environ["AWS_ACCESS_KEY_ID"], "/".join(scope), ";".join(names), key.hex())
    c = http.client.HTTPConnection(host, timeout=30)
    c.request(method, path, body, {k: v.encode(charset) for k, v in headers.items()})
    r = c.getresponse()
    return r.status, r, r.read()
def check(what, got, want):
    if got != want:
        sys.exit("    %s: expected %r, got %r" % (what, want, got))
b = "/" + sys.argv[2]
check("UTF-8 metadata", call("PUT", b + "/enc/%C3%BC", {"x-amz-meta-a": "商品　x", "content-disposition": "inline; filename=ü"}, b"text")[0], 200)
r = call("HEAD", b + "/enc/%C3%BC")[1]
check("returned metadata", r.getheader("x-amz-meta-a"), "=?UTF-8?B?5ZWG5ZOB44CAeA==?=")
check("returned disposition", r.getheader("content-disposition").encode("latin-1").decode(), "inline; filename=ü")
check("Latin-1 metadata", call("PUT", b + "/enc/l", {"x-amz-meta-a": "Olá"}, b"old", "latin-1")[0], 200)
check("returned Latin-1", call("HEAD", b + "/enc/l")[1].getheader("x-amz-meta-a"), "=?UTF-8?B?T2zDoQ==?=")
check("copy", call("PUT", b + "/enc/l", {"x-amz-copy-source": b + "/enc/ü"})[0], 200)
check("copied content", call("GET", b + "/enc/l")[2], b"text")
PY
s3 s3 rm "s3://$BUCKET/enc/" --recursive >/dev/null
ok "metadata and copy sources keep every character"

step "Requests for a sub-resource never touch the object itself"
# Unknown sub-resources used to fall through to the plain operation: deleting
# the tags deleted the object, setting an ACL overwrote its content.
s3 s3api put-object-tagging --bucket "$BUCKET" --key small.txt --tagging 'TagSet=[{Key=a,Value=b}]'
s3 s3api delete-object-tagging --bucket "$BUCKET" --key small.txt
got="$(s3 s3api get-object-tagging --bucket "$BUCKET" --key small.txt --query 'length(TagSet)' --output text)" \
    || fail "the object is gone after deleting its tags"
[ "$got" = "0" ] || fail "$got tags left after deleting them"
for how in "put-object-acl --acl private" "put-object-retention --retention Mode=GOVERNANCE,RetainUntilDate=2030-01-01"; do
    # shellcheck disable=SC2086
    if s3 s3api $how --bucket "$BUCKET" --key small.txt > "$WORK/sub.txt" 2>&1; then
        fail "${how%% *} is not supported but reported success"
    fi
    grep -q NotImplemented "$WORK/sub.txt" || fail "expected NotImplemented, got: $(cat "$WORK/sub.txt")"
done
s3 s3api get-object --bucket "$BUCKET" --key small.txt "$WORK/sub.out" >/dev/null
cmp -s "$WORK/small.txt" "$WORK/sub.out" || fail "a sub-resource request changed the object"
ok "tags can be deleted, unsupported sub-resources are refused, the object is intact"

step "Multipart upload (16 MiB forces a real MPU)"
head -c 16777216 /dev/urandom > "$WORK/big.bin"
cp_quiet "$WORK/big.bin" "s3://$BUCKET/big.bin" --expected-size 16777216
cp_quiet "s3://$BUCKET/big.bin" "$WORK/big.out"
cmp -s "$WORK/big.bin" "$WORK/big.out" || fail "multipart object differs after round trip"
ok "16 MiB multipart object reassembled correctly"

step "HeadObject reports the right size"
size="$(s3 s3api head-object --bucket "$BUCKET" --key big.bin --query ContentLength --output text)"
[ "$size" = "16777216" ] || fail "HeadObject size is $size, expected 16777216"
ok "HeadObject size matches"

step "Byte-range GET"
s3 s3api get-object --bucket "$BUCKET" --key small.txt --range "bytes=0-4" "$WORK/range.out" >/dev/null
[ "$(cat "$WORK/range.out")" = "hello" ] || fail "range GET returned '$(cat "$WORK/range.out")', expected 'hello'"
ok "range request returns the requested slice"

step "Pre-signed GET URL"
url="$(s3 s3 presign "s3://$BUCKET/small.txt")"
code="$(curl -s -o "$WORK/presign.out" -w '%{http_code}' "$url")"
[ "$code" = "200" ] || fail "pre-signed GET returned HTTP $code"
cmp -s "$WORK/small.txt" "$WORK/presign.out" || fail "pre-signed GET body differs"
ok "pre-signed URL serves the object"

step "ListObjects"
# Uses `s3 ls` rather than `s3api list-objects-v2`: some aws-cli builds crash
# rendering that subcommand's help string, which has nothing to do with the
# server. Both hit the same ListObjectsV2 endpoint.
s3 s3 ls "s3://$BUCKET/" > "$WORK/objects.txt"
grep -q small.txt "$WORK/objects.txt" || fail "small.txt missing from the object listing"
ok "objects are listed"

step "Paginated ListObjects terminates and is complete"
# A truncated listing has to carry a resume key. Without one the client asks
# for the same page for ever: this used to hang any listing past MaxKeys.
# --page-size forces several round trips over a handful of objects, and the
# timeout turns a loop into a failure instead of a stuck job.
PAGE_BUCKET="$BUCKET-pages"
s3 s3 mb "s3://$PAGE_BUCKET" >/dev/null
for i in 1 2 3 4 5 6 7; do
	printf 'x' | cp_quiet - "s3://$PAGE_BUCKET/key-$i.txt" >/dev/null
done

for api in list-objects-v2 list-objects; do
	if ! timeout 60 aws --endpoint-url "$ENDPOINT" --no-cli-pager s3api "$api" \
		--bucket "$PAGE_BUCKET" --page-size 2 \
		--query 'Contents[].Key' --output text > "$WORK/paged.txt" 2>/dev/null; then
		fail "$api did not finish paging in 60s -- truncated listing with no resume key?"
	fi
	tr '\t' '\n' < "$WORK/paged.txt" | grep -c . > "$WORK/paged-count.txt"
	count=$(cat "$WORK/paged-count.txt")
	[ "$count" -eq 7 ] || fail "$api returned $count keys over several pages, expected 7"
	tr '\t' '\n' < "$WORK/paged.txt" | sort -u | grep -c . > "$WORK/paged-uniq.txt"
	[ "$(cat "$WORK/paged-uniq.txt")" -eq 7 ] || fail "$api repeated a key across pages"
	ok "$api paged through 7 keys in pages of 2, each exactly once"
done

s3 s3 rm "s3://$PAGE_BUCKET" --recursive >/dev/null
s3 s3 rb "s3://$PAGE_BUCKET" >/dev/null

step "Listings report real keys and storage classes"
# Listings always said STANDARD, and the MinIO extension metadata=true sent
# URL-encoded keys without saying so. The version and upload listings put keys
# into the XML unescaped, so one "&" made the whole listing unreadable.
LS_BUCKET="$BUCKET-ls"
LS_KEY='dir/a&b c.txt'
s3 s3 mb "s3://$LS_BUCKET" >/dev/null
s3 s3api put-object --bucket "$LS_BUCKET" --key "$LS_KEY" --body "$WORK/small.txt" \
	--storage-class REDUCED_REDUNDANCY >/dev/null
LS_UPLOAD="$(s3 s3api create-multipart-upload --bucket "$LS_BUCKET" --key "$LS_KEY" \
	--storage-class REDUCED_REDUNDANCY --query UploadId --output text)"
for list in "list-objects Contents" "list-objects-v2 Contents" "list-object-versions Versions"; do
	got="$(s3 s3api "${list% *}" --bucket "$LS_BUCKET" --query "${list#* }[0].[Key,StorageClass]" --output text)"
	[ "$got" = "$LS_KEY	REDUCED_REDUNDANCY" ] || fail "${list% *} reported: $got"
done
got="$(s3 s3api list-multipart-uploads --bucket "$LS_BUCKET" --query "Uploads[0].[Key,StorageClass]" --output text)"
[ "$got" = "$LS_KEY	REDUCED_REDUNDANCY" ] || fail "list-multipart-uploads reported: $got"
curl -s --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
	-H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
	"$ENDPOINT/$LS_BUCKET?encoding-type=url&list-type=2&metadata=true" > "$WORK/ls.xml"
grep -q '<EncodingType>url</EncodingType>' "$WORK/ls.xml" || fail "encoded keys without EncodingType"
grep -q '<StorageClass>REDUCED_REDUNDANCY<' "$WORK/ls.xml" || fail "wrong storage class with metadata=true"
s3 s3api abort-multipart-upload --bucket "$LS_BUCKET" --key "$LS_KEY" --upload-id "$LS_UPLOAD"
s3 s3 rm "s3://$LS_BUCKET" --recursive >/dev/null
s3 s3 rb "s3://$LS_BUCKET" >/dev/null
ok "every listing returns the key and storage class as uploaded"

step "Object checksums are stored and returned"
# The server used to take an x-amz-checksum-* value, drop it, and answer every
# later read with nothing -- and a trailing checksum was never even read off
# the wire, so a corrupt upload was accepted with 200. Both are checked here.
# Its own bucket, so the objects do not outlive the step.
CK_BUCKET="$BUCKET-ck"
s3 s3 mb "s3://$CK_BUCKET" >/dev/null
for algo in CRC32 CRC32C CRC64NVME SHA1 SHA256; do
	printf 'checksum payload' | cp_quiet - "s3://$CK_BUCKET/ck-$algo.txt" \
		--checksum-algorithm "$algo" >/dev/null
	s3 s3api head-object --bucket "$CK_BUCKET" --key "ck-$algo.txt" > "$WORK/ck.json"
	grep -q "Checksum$algo" "$WORK/ck.json" \
		|| fail "$algo was accepted on upload but HEAD returned no checksum"
done
ok "all five checksum algorithms survive a round trip"

s3 s3api get-object-attributes --bucket "$CK_BUCKET" --key "ck-SHA256.txt" \
	--object-attributes Checksum > "$WORK/ck-attrs.json"
grep -q "ChecksumSHA256" "$WORK/ck-attrs.json" \
	|| fail "GetObjectAttributes returned no checksum"
ok "GetObjectAttributes reports the checksum"

# A ranged read returns part of the body, so the whole-object checksum must be
# left off: sent anyway, the client compares it against the bytes it got and
# rejects a range it read perfectly well.
s3 s3api get-object --bucket "$CK_BUCKET" --key ck-SHA256.txt \
	--range "bytes=0-3" "$WORK/ck-range.out" > "$WORK/ck-range.json"
grep -q "Checksum" "$WORK/ck-range.json" \
	&& fail "a ranged GET returned a whole-object checksum"
ok "a ranged GET omits the whole-object checksum"

# A value that does not match the body must be refused, not stored.
printf 'checksum payload' > "$WORK/ck-body.txt"
if s3 s3api put-object --bucket "$CK_BUCKET" --key ck-bad.txt \
	--body "$WORK/ck-body.txt" \
	--checksum-sha256 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" >/dev/null 2>&1; then
	fail "an upload whose checksum did not match the body was ACCEPTED"
fi
ok "a checksum that does not match the body is rejected"

# Older AWS CLIs do not know the XXHASH family, so these go through curl. The
# expected values come from the Go implementations.
PAYLOAD_HASH=UNSIGNED-PAYLOAD
ck_curl() {
	curl -s --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" \
		--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
		-H "x-amz-content-sha256: $PAYLOAD_HASH" "$@"
}
for sum in xxhash64=mNplTh6zfZw= xxhash3=uSgPcgDSzQs= xxhash128=EB8RKZLxBX68KcWIA0S5Bw==; do
	algo="${sum%%=*}"
	url="$ENDPOINT/$CK_BUCKET/ck-$algo.txt"
	code="$(ck_curl -o /dev/null -w '%{http_code}' -T "$WORK/ck-body.txt" \
		-H "x-amz-checksum-$algo: ${sum#*=}" "$url")"
	[ "$code" = 200 ] || fail "a correct $algo checksum was refused: $code"
	ck_curl -I -H "x-amz-checksum-mode: ENABLED" "$url" > "$WORK/ck-head.txt"
	grep -qiF "x-amz-checksum-$algo: ${sum#*=}" "$WORK/ck-head.txt" \
		|| fail "HEAD did not return the $algo checksum"
	code="$(ck_curl -o "$WORK/bad.txt" -w '%{http_code}' -T "$WORK/ck-body.txt" \
		-H "x-amz-checksum-$algo: AAAAAAAAAAA=" "$url")"
	{ [ "$code" = 400 ] && grep -q BadDigest "$WORK/bad.txt"; } || fail "a wrong $algo checksum gave $code"
done
ok "XXHASH64, XXHASH3 and XXHASH128 are verified and returned"

step "Conditional writes, and refused uploads leave the object alone"
# If-Match and If-None-Match were ignored on writes. And PutObject wrote over
# the object before it had checked anything, so a refused upload destroyed it.
url="$ENDPOINT/$CK_BUCKET/cond.txt"
put_status() { ck_curl -o "$WORK/put.txt" -w '%{http_code}' -T "$1" "${@:2}" "$url"; }
printf 'original' > "$WORK/orig.txt"
printf 'replacement' > "$WORK/repl.txt"
want_status() { [ "$2" = "$3" ] || fail "$1: expected $2, got $3"; }
want_status "If-Match on a missing object" 404 "$(put_status "$WORK/orig.txt" -H 'If-Match: "abc"')"
want_status "If-None-Match on a missing object" 200 "$(put_status "$WORK/orig.txt" -H 'If-None-Match: *')"
want_status "If-None-Match on an existing object" 412 "$(put_status "$WORK/repl.txt" -H 'If-None-Match: *')"
want_status "If-Match with a stale ETag" 412 "$(put_status "$WORK/repl.txt" -H 'If-Match: "abc"')"
want_status "wrong Content-MD5" 400 "$(put_status "$WORK/repl.txt" -H 'Content-MD5: AAAAAAAAAAAAAAAAAAAAAA==')"
want_status "invalid storage class" 400 "$(put_status "$WORK/repl.txt" -H 'x-amz-storage-class: NOPE')"
PAYLOAD_HASH="$(printf '0%.0s' $(seq 64))"
want_status "wrong SHA256" 400 "$(put_status "$WORK/repl.txt")"
PAYLOAD_HASH=UNSIGNED-PAYLOAD
[ "$(ck_curl "$url")" = "original" ] || fail "a refused upload changed the object"
etag="$(openssl dgst -md5 "$WORK/orig.txt" | sed 's/.* //')"
want_status "If-Match with the current ETag" 200 "$(put_status "$WORK/repl.txt" -H "If-Match: \"$etag\"")"
[ "$(ck_curl "$url")" = "replacement" ] || fail "a permitted conditional upload was not stored"
ok "conditions are honoured and refused uploads change nothing"

# The object now holds "replacement". Reads ignored conditions as well, so
# every cache fetched everything again.
etag="$(openssl dgst -md5 "$WORK/repl.txt" | sed 's/.* //')"
get_status() { ck_curl -o "$WORK/put.txt" -w '%{http_code}' "$@" "$url"; }
modified="$(ck_curl -I "$url" | tr -d '\r' | sed -n 's/^last-modified: //Ip')"
for head in "" -I; do
	# shellcheck disable=SC2086
	want_status "read $head If-None-Match current" 304 "$(get_status $head -H "If-None-Match: \"$etag\"")"
	# shellcheck disable=SC2086
	want_status "read $head If-None-Match stale" 200 "$(get_status $head -H 'If-None-Match: "abc"')"
	# shellcheck disable=SC2086
	want_status "read $head If-Match stale" 412 "$(get_status $head -H 'If-Match: "abc"')"
	# shellcheck disable=SC2086
	want_status "read $head If-Modified-Since" 304 "$(get_status $head -H "If-Modified-Since: $modified")"
done
ck_curl -I -H "If-None-Match: \"$etag\"" "$url" > "$WORK/304.txt"
if grep -qi '^content-length: 0' "$WORK/304.txt"; then fail "a 304 claims that the object is empty"; fi
want_status "If-Range current" 206 "$(get_status -H 'Range: bytes=0-3' -H "If-Range: \"$etag\"")"
want_status "If-Range stale" 200 "$(get_status -H 'Range: bytes=0-3' -H 'If-Range: "abc"')"
[ "$(cat "$WORK/put.txt")" = "replacement" ] || fail "a stale If-Range must return the whole object"
ok "conditional GET and HEAD answer 304, 412 and 206 as they should"

step "Multipart checksums are verified, composed and returned"
# UploadPart used to discard every checksum, so a part damaged on the way was
# accepted with 200. Expected values are computed here, not taken from the
# server: a composite is the hash over the raw digests of the parts.
head -c 5242880 "$WORK/big.bin" > "$WORK/p1"
tail -c 1000 "$WORK/big.bin" > "$WORK/p2"
cat "$WORK/p1" "$WORK/p2" > "$WORK/p12"
sha_b64() { openssl dgst -sha256 -binary "$1" | base64; }
SUM1="$(sha_b64 "$WORK/p1")"
SUM2="$(sha_b64 "$WORK/p2")"
{ openssl dgst -sha256 -binary "$WORK/p1"; openssl dgst -sha256 -binary "$WORK/p2"; } > "$WORK/digests"
COMPOSITE="$(sha_b64 "$WORK/digests")"
WHOLE="$(sha_b64 "$WORK/p12")"

mpu() { local op="$1"; shift; s3 s3api "$op" --bucket "$CK_BUCKET" --key mpu.bin "$@"; }
MPU_ID="$(mpu create-multipart-upload --checksum-algorithm SHA256 --query UploadId --output text)"
mpu upload-part --upload-id "$MPU_ID" --part-number 1 --body "$WORK/p1" --checksum-sha256 "$SUM1" > "$WORK/up1.json"
grep -qF "$SUM1" "$WORK/up1.json" || fail "UploadPart did not return the part's checksum"

# Damaged retry of part 1: refused, and the good part has to survive it.
if mpu upload-part --upload-id "$MPU_ID" --part-number 1 --body "$WORK/p2" \
	--checksum-sha256 "$SUM1" > "$WORK/bad.txt" 2>&1; then
	fail "a part whose checksum did not match its body was ACCEPTED"
fi
grep -q BadDigest "$WORK/bad.txt" || fail "expected BadDigest, got: $(cat "$WORK/bad.txt")"
ok "a damaged part is rejected"

ETAG1="$(mpu list-parts --upload-id "$MPU_ID" --query 'Parts[0].ETag' --output text)"
ETAG2="$(mpu upload-part --upload-id "$MPU_ID" --part-number 2 --body "$WORK/p2" \
	--checksum-sha256 "$SUM2" --query ETag --output text)"
# Uploaded, but not listed at completion: must not end up in the object.
mpu upload-part --upload-id "$MPU_ID" --part-number 3 --body "$WORK/small.txt" --checksum-algorithm SHA256 >/dev/null
PARTS="Parts=[{PartNumber=1,ETag=$ETAG1,ChecksumSHA256=$SUM1},{PartNumber=2,ETag=$ETAG2,ChecksumSHA256=$SUM2}]"

if mpu complete-multipart-upload --upload-id "$MPU_ID" --multipart-upload "$PARTS" \
	--checksum-sha256 "$WHOLE" > "$WORK/bad.txt" 2>&1; then
	fail "completion with a wrong object checksum was ACCEPTED"
fi
grep -q BadDigest "$WORK/bad.txt" || fail "expected BadDigest, got: $(cat "$WORK/bad.txt")"
ok "a wrong object checksum is rejected at completion"

expect() {
	local what="$1" want="$2" got="$3"
	[ "$got" = "$want" ] || fail "$what: expected $want, got $got"
}
expect "CompleteMultipartUpload" "$COMPOSITE-2" "$(mpu complete-multipart-upload --upload-id "$MPU_ID" \
	--multipart-upload "$PARTS" --query ChecksumSHA256 --output text)"
expect "HeadObject" "$COMPOSITE-2/COMPOSITE" "$(mpu head-object --checksum-mode ENABLED \
	--query "join('/',[ChecksumSHA256,ChecksumType])" --output text)"
expect "GetObjectAttributes" "$COMPOSITE/$SUM2" "$(mpu get-object-attributes \
	--object-attributes Checksum ObjectParts \
	--query "join('/',[Checksum.ChecksumSHA256,ObjectParts.Parts[1].ChecksumSHA256])" --output text)"
# The count was sent under a name no client looks for, and paging was ignored.
expect "GetObjectAttributes, first page" "2/1/true" "$(mpu get-object-attributes \
	--object-attributes ObjectParts --max-parts 1 --query "join('/',[to_string(ObjectParts.TotalPartsCount),to_string(length(ObjectParts.Parts)),to_string(ObjectParts.IsTruncated)])" --output text)"
mpu get-object --checksum-mode ENABLED "$WORK/mpu.out" >/dev/null
cmp -s "$WORK/p12" "$WORK/mpu.out" || fail "the object is not made of exactly the listed parts"
expect "GetObject of part 2" "$SUM2" "$(mpu get-object --part-number 2 --checksum-mode ENABLED \
	"$WORK/part2.out" --query ChecksumSHA256 --output text)"
cmp -s "$WORK/p2" "$WORK/part2.out" || fail "partNumber=2 did not return the second part"
s3 s3api copy-object --bucket "$CK_BUCKET" --key mpu-copy.bin --copy-source "$CK_BUCKET/mpu.bin" >/dev/null
expect "HeadObject of a copy" "$WHOLE/FULL_OBJECT" "$(s3 s3api head-object --bucket "$CK_BUCKET" \
	--key mpu-copy.bin --checksum-mode ENABLED --query "join('/',[ChecksumSHA256,ChecksumType])" --output text)"
ok "composite, per-part and full-object checksums are all correct"

s3 s3 rm "s3://$CK_BUCKET" --recursive >/dev/null
s3 s3 rb "s3://$CK_BUCKET" >/dev/null

step "Snowball uploads unpack an archive"
SB_BUCKET="$BUCKET-sb"
s3 s3 mb "s3://$SB_BUCKET" >/dev/null
mkdir -p "$WORK/sb/dir"
echo one > "$WORK/sb/one.txt"
echo two > "$WORK/sb/dir/two.txt"
tar -C "$WORK/sb" -czf "$WORK/sb.tgz" one.txt dir/two.txt
# The ETag was missing, and a broken archive was an internal error.
got="$(s3 s3api put-object --bucket "$SB_BUCKET" --key sb.tar --body "$WORK/sb.tgz" \
	--metadata snowball-auto-extract=true --query ETag --output text)"
[ "$got" = "\"$(openssl dgst -md5 "$WORK/sb.tgz" | sed 's/.* //')\"" ] || fail "ETag of the archive: $got"
got="$(s3 s3api list-objects-v2 --bucket "$SB_BUCKET" --query "join(',',Contents[].Key)" --output text)"
[ "$got" = "dir/two.txt,one.txt" ] || fail "unpacked objects: $got"
if s3 s3api put-object --bucket "$SB_BUCKET" --key sb.tar --body "$WORK/big.bin" \
	--metadata snowball-auto-extract=true > "$WORK/sb.txt" 2>&1; then
	fail "something that is no archive was ACCEPTED"
fi
grep -q InvalidRequest "$WORK/sb.txt" || fail "expected InvalidRequest, got: $(cat "$WORK/sb.txt")"
s3 s3 rm "s3://$SB_BUCKET" --recursive >/dev/null
s3 s3 rb "s3://$SB_BUCKET" >/dev/null
ok "the archive becomes individual objects, a broken one is refused"

step "Form uploads need a signed policy"
# PostObject checked nothing at all: anybody could write to any bucket.
echo secret > "$WORK/form.txt"
form_post() { curl -s -o "$WORK/form.out" -w '%{http_code}' "$@" "$ENDPOINT/$BUCKET"; }
want_status "anonymous form upload" 403 \
	"$(form_post --form-string key=small.txt -F "file=@$WORK/form.txt")"
# Prints the policy, credential, date and signature for keys below form/.
sign_policy() {
	python3 - "$BUCKET" "$1" <<-'PY'
	import base64, datetime, hashlib, hmac, json, os, sys
	now = datetime.datetime.now(datetime.timezone.utc)
	date, region = now.strftime("%Y%m%dT%H%M%SZ"), os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
	scope = [date[:8], region, "s3", "aws4_request"]
	credential = "/".join([os.environ["AWS_ACCESS_KEY_ID"]] + scope)
	expires = (now + datetime.timedelta(seconds=int(sys.argv[2]))).strftime("%Y-%m-%dT%H:%M:%SZ")
	policy = base64.b64encode(json.dumps({"expiration": expires, "conditions": [
	    {"bucket": sys.argv[1]}, ["starts-with", "$key", "form/"], ["content-length-range", 1, 100],
	    {"x-amz-algorithm": "AWS4-HMAC-SHA256"}, {"x-amz-credential": credential}, {"x-amz-date": date},
	]}).encode())
	key = ("AWS4" + os.environ["AWS_SECRET_ACCESS_KEY"]).encode()
	for part in scope + [policy.decode()]:
	    key = hmac.new(key, part.encode(), hashlib.sha256).digest()
	print(policy.decode(), credential, date, key.hex())
	PY
}
signed_post() {
	local policy credential date signature
	read -r policy credential date signature <<< "$1"
	form_post --form-string "policy=$policy" --form-string "x-amz-credential=$credential" \
		--form-string "x-amz-date=$date" --form-string "x-amz-algorithm=AWS4-HMAC-SHA256" \
		--form-string "x-amz-signature=$signature" "${@:2}"
}
signed="$(sign_policy 300)"
want_status "signed form upload" 204 "$(signed_post "$signed" -F 'key=form/${filename}' -F "file=@$WORK/form.txt")"
[ "$(s3 s3 cp "s3://$BUCKET/form/form.txt" -)" = "secret" ] || fail "the form upload was not stored"
want_status "key outside the policy" 403 "$(signed_post "$signed" -F key=small.txt -F "file=@$WORK/form.txt")"
want_status "field not in the policy" 403 \
	"$(signed_post "$signed" -F key=form/x -F Content-Type=text/html -F "file=@$WORK/form.txt")"
want_status "file too large" 400 "$(signed_post "$signed" -F key=form/x -F "file=@$WORK/p2")"
want_status "changed signature" 403 "$(signed_post "${signed}0" -F key=form/x -F "file=@$WORK/form.txt")"
want_status "expired policy" 403 "$(signed_post "$(sign_policy -5)" -F key=form/x -F "file=@$WORK/form.txt")"
s3 s3 cp "s3://$BUCKET/small.txt" "$WORK/small.now" --no-progress >/dev/null
cmp -s "$WORK/small.txt" "$WORK/small.now" || fail "a refused form upload changed an object"
s3 s3 rm "s3://$BUCKET/form/form.txt" >/dev/null
ok "forms are accepted only as far as their signed policy allows"

step "Upload ids are confined to their own upload"
# The id used to be joined onto the temp directory unchecked: `../x` wrote
# outside it, and aborting such an id deleted whatever directory it named.
# ListParts, reached through GET, checked no signature at all.
MP_BUCKET="$BUCKET-mpid"
s3 s3 mb "s3://$MP_BUCKET" >/dev/null
UPLOAD_ID="$(s3 s3api create-multipart-upload --bucket "$MP_BUCKET" --key a.bin \
	--query UploadId --output text)"

expect_no_such_upload() {
	local what="$1"
	shift
	if s3 s3api "$@" --bucket "$MP_BUCKET" > "$WORK/mpid.txt" 2>&1; then
		fail "$what was ACCEPTED"
	fi
	grep -q NoSuchUpload "$WORK/mpid.txt" \
		|| fail "$what: expected NoSuchUpload, got: $(cat "$WORK/mpid.txt")"
}
expect_no_such_upload "UploadPart with a traversing id" \
	upload-part --key a.bin --part-number 1 --upload-id "../escape-probe" --body "$WORK/small.txt"
expect_no_such_upload "UploadPart under another key's id" \
	upload-part --key b.bin --part-number 1 --upload-id "$UPLOAD_ID" --body "$WORK/small.txt"
expect_no_such_upload "AbortMultipartUpload under another key's id" \
	abort-multipart-upload --key b.bin --upload-id "$UPLOAD_ID"
ok "foreign and traversing upload ids are refused"
s3 s3api abort-multipart-upload --bucket "$MP_BUCKET" --key a.bin --upload-id "no-such-upload" \
	|| fail "aborting an unknown upload must succeed, clients repeat the request"
ok "aborting an unknown upload is a no-op"

s3 s3api list-parts --bucket "$MP_BUCKET" --key a.bin --upload-id "$UPLOAD_ID" >/dev/null \
	|| fail "a signed ListParts was refused"
if s3 s3api list-parts --bucket "$MP_BUCKET" --key a.bin --upload-id "$UPLOAD_ID" \
	--no-sign-request >/dev/null 2>&1; then
	fail "an unsigned ListParts was ACCEPTED"
fi
ok "ListParts requires a signature"

s3 s3api abort-multipart-upload --bucket "$MP_BUCKET" --key a.bin --upload-id "$UPLOAD_ID"

# The prefix went into a LIKE pattern, where _ stands for any character.
for k in p_1 pa1 P_1; do s3 s3api create-multipart-upload --bucket "$MP_BUCKET" --key "$k" >/dev/null; done
got="$(s3 s3api list-multipart-uploads --bucket "$MP_BUCKET" --prefix p_ --query 'Uploads[].Key' --output text)"
[ "$got" = "p_1" ] || fail "uploads with the prefix p_ should be p_1, got: $got"
ok "uploads are listed by their exact prefix"
s3 s3api list-multipart-uploads --bucket "$MP_BUCKET" --query 'Uploads[].[Key,UploadId]' --output text |
	while read -r k id; do s3 s3api abort-multipart-upload --bucket "$MP_BUCKET" --key "$k" --upload-id "$id"; done
s3 s3 rb "s3://$MP_BUCKET" >/dev/null

step "UploadPartCopy honours the range and the source's policy"
# The range used to be ignored: every part became a copy of the whole source,
# and the assembled object was larger than asked for, with status 200.
CP_BUCKET="$BUCKET-cp"
s3 s3 mb "s3://$CP_BUCKET" >/dev/null
cpart() { s3 s3api upload-part-copy --bucket "$CP_BUCKET" --key joined.bin --upload-id "$CP_ID" \
	--copy-source "$BUCKET/big.bin" "$@"; }
CP_ID="$(s3 s3api create-multipart-upload --bucket "$CP_BUCKET" --key joined.bin --query UploadId --output text)"
CP1="$(cpart --part-number 1 --copy-source-range bytes=1000-5243879 --query CopyPartResult.ETag --output text)"
CP2="$(cpart --part-number 2 --copy-source-range bytes=16777116-16777215 --query CopyPartResult.ETag --output text)"
if cpart --part-number 3 --copy-source-range bytes=0-16777216 > "$WORK/cp.txt" 2>&1; then
	fail "a copy range past the end of the source was ACCEPTED"
fi
grep -q InvalidArgument "$WORK/cp.txt" || fail "expected InvalidArgument, got: $(cat "$WORK/cp.txt")"
if cpart --part-number 3 --copy-source-if-match '"0"' > "$WORK/cp.txt" 2>&1; then
	fail "UploadPartCopy ignored a condition that does not hold"
fi
s3 s3api complete-multipart-upload --bucket "$CP_BUCKET" --key joined.bin --upload-id "$CP_ID" \
	--multipart-upload "Parts=[{PartNumber=1,ETag=$CP1},{PartNumber=2,ETag=$CP2}]" >/dev/null
s3 s3api get-object --bucket "$CP_BUCKET" --key joined.bin "$WORK/joined.out" >/dev/null
{ tail -c +1001 "$WORK/big.bin" | head -c 5242880 || true; tail -c 100 "$WORK/big.bin"; } > "$WORK/joined.want"
cmp -s "$WORK/joined.want" "$WORK/joined.out" || fail "the object is not made of the requested ranges"
ok "parts contain exactly the requested ranges"

# Permission on the destination is not permission to read the source.
s3 s3api put-object --bucket "$CP_BUCKET" --key secret.txt --body "$WORK/small.txt" >/dev/null
s3 s3api put-bucket-policy --bucket "$CP_BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{
	\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",
	\"Resource\":\"arn:aws:s3:::$CP_BUCKET/secret.txt\"}]}"
CP_ID="$(s3 s3api create-multipart-upload --bucket "$BUCKET" --key stolen.txt --query UploadId --output text)"
for how in copy-object "upload-part-copy --part-number 1 --upload-id $CP_ID"; do
	# shellcheck disable=SC2086
	if s3 s3api $how --bucket "$BUCKET" --key stolen.txt \
		--copy-source "$CP_BUCKET/secret.txt" > "$WORK/cp.txt" 2>&1; then
		fail "${how%% *} copied an object its caller may not read"
	fi
	grep -q AccessDenied "$WORK/cp.txt" || fail "expected AccessDenied, got: $(cat "$WORK/cp.txt")"
done
ok "copying needs read access to the source"
s3 s3api abort-multipart-upload --bucket "$BUCKET" --key stolen.txt --upload-id "$CP_ID"
s3 s3api delete-bucket-policy --bucket "$CP_BUCKET"
s3 s3 rm "s3://$CP_BUCKET" --recursive >/dev/null
s3 s3 rb "s3://$CP_BUCKET" >/dev/null

step "Deleting many objects respects the policy of each"
# Both ways of doing it looked at the bucket or the prefix only, and removed
# objects that the policy protects.
for k in a keep/b; do s3 s3api put-object --bucket "$BUCKET" --key "tree/$k" --body "$WORK/small.txt" >/dev/null; done
s3 s3api put-object --bucket "$BUCKET" --key tree-2 --body "$WORK/small.txt" >/dev/null
s3 s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{
	\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:DeleteObject\",
	\"Resource\":\"arn:aws:s3:::$BUCKET/tree/keep/*\"}]}"
force_delete() {
	curl -s -o /dev/null -w '%{http_code}' -X DELETE \
		--aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
		-H "x-amz-content-sha256: UNSIGNED-PAYLOAD" -H "x-minio-force-delete: true" "$ENDPOINT/$BUCKET/$1"
}
tree() { s3 s3api list-objects-v2 --bucket "$BUCKET" --prefix tree --query 'Contents[].Key' --output text | tr '\t' ' '; }
want_status "force delete of a protected object" 403 "$(force_delete tree)"
[ "$(tree)" = "tree-2 tree/a tree/keep/b" ] || fail "a refused force delete removed something: $(tree)"
[ "$(s3 s3api delete-objects --bucket "$BUCKET" --delete 'Objects=[{Key=tree/a},{Key=tree/keep/b}]' \
	--query '[Deleted[].Key, Errors[].[Key,Code]]' --output text | tr '\n\t' '  ')" = "tree/a tree/keep/b AccessDenied " ] ||
	fail "DeleteObjects did not report the protected object"
[ "$(tree)" = "tree-2 tree/keep/b" ] || fail "DeleteObjects left the wrong objects: $(tree)"
s3 s3api delete-bucket-policy --bucket "$BUCKET"
want_status "force delete" 204 "$(force_delete /tree)"
[ "$(tree)" = "tree-2" ] || fail "force delete left the wrong objects: $(tree)"
s3 s3api delete-object --bucket "$BUCKET" --key tree-2
ok "protected objects stay, and the caller is told"

step "A wrong secret key is rejected"
if AWS_SECRET_ACCESS_KEY="definitely-the-wrong-key" \
   aws --endpoint-url "$ENDPOINT" s3 ls "s3://$BUCKET/" >/dev/null 2>&1; then
    fail "request with a wrong secret key was ACCEPTED — signature check is broken"
fi
ok "bad signature is refused"

step "Bucket settings belong to the owner"
# Any user could read and change them, a Deny in the policy made no difference,
# and any user could put a policy on somebody else's bucket.
OTHER="smoke-other-$$"
admin() {
	curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" \
		--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
		-X "$1" "${@:3}" "$ENDPOINT/minio/v1/admin/$2?accessKey=$OTHER"
}
want_status "adding a second user" 200 "$(admin PUT adduser -d '{"secretKey":"smoke-other-secret","userId":"other"}')"
other() { AWS_ACCESS_KEY_ID="$OTHER" AWS_SECRET_ACCESS_KEY=smoke-other-secret s3 s3api "$@" --bucket "$BUCKET"; }
refused() {
	if "$@" > "$WORK/settings.txt" 2>&1; then fail "accepted: $*"; fi
	grep -q AccessDenied "$WORK/settings.txt" || fail "expected AccessDenied from $*, got: $(cat "$WORK/settings.txt")"
}
cors='{"CORSRules":[{"AllowedMethods":["GET"],"AllowedOrigins":["*"]}]}'
settings_policy() {
	s3 s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{
		\"Effect\":\"$1\",\"Principal\":\"*\",\"Action\":\"$2\",\"Resource\":\"arn:aws:s3:::$BUCKET\"}]}"
}
s3 s3api put-bucket-cors --bucket "$BUCKET" --cors-configuration "$cors"
refused other get-bucket-cors
refused other put-bucket-cors --cors-configuration "$cors"
refused other delete-bucket-cors
refused other get-bucket-policy
refused other put-bucket-policy --policy '{"Version":"2012-10-17","Statement":[]}'
other get-bucket-location >/dev/null || fail "GetBucketLocation is not a setting, clients need it"
settings_policy Allow s3:GetBucketCORS
other get-bucket-cors >/dev/null || fail "the policy allows reading the CORS rules"
refused other delete-bucket-cors
ok "others get what the policy allows, and nothing else"
settings_policy Deny 's3:*'
refused s3 s3api delete-bucket-cors --bucket "$BUCKET"
refused s3 s3api list-object-versions --bucket "$BUCKET"
s3 s3api delete-bucket-policy --bucket "$BUCKET" || fail "the owner is locked out of the policy"
s3 s3api delete-bucket-cors --bucket "$BUCKET"
ok "a Deny binds the owner too, except for the policy itself"

# Without a policy, any user could read, change and delete everything.
echo private > "$WORK/private.txt"
s3 s3 cp --quiet "$WORK/private.txt" "s3://$BUCKET/private.txt"
refused other list-objects-v2
refused other get-object --key private.txt "$WORK/stolen.txt"
refused other put-object --key private.txt --body "$WORK/private.txt"
refused other delete-object --key private.txt
refused other delete-bucket
if other create-bucket > "$WORK/settings.txt" 2>&1; then fail "created a bucket that belongs to somebody else"; fi
grep -q BucketAlreadyExists "$WORK/settings.txt" || fail "expected BucketAlreadyExists: $(cat "$WORK/settings.txt")"
OWN="$BUCKET-other"
own() { AWS_ACCESS_KEY_ID="$OTHER" AWS_SECRET_ACCESS_KEY=smoke-other-secret s3 "$@"; }
own s3 mb "s3://$OWN" >/dev/null
[ "$(own s3api list-buckets --query 'Buckets[].Name' --output text)" = "$OWN" ] || fail "ListBuckets shows more than the caller's own buckets"
refused own s3api copy-object --bucket "$OWN" --key stolen --copy-source "$BUCKET/private.txt"
refused s3 s3api list-objects-v2 --bucket "$OWN"
s3 s3 rm --quiet "s3://$BUCKET/private.txt"
ok "without a policy a bucket is for its owner only"

# Ownership belongs to the user, so it survives a change of keys.
FIRST=$OTHER; OTHER="$FIRST-new"
want_status "adding a second key" 200 "$(admin PUT adduser -d '{"secretKey":"smoke-other-secret","userId":"other"}')"
own s3api list-objects-v2 --bucket "$OWN" >/dev/null || fail "a new key of the owner has no access"
# The same goes for what a policy says about the user.
s3 s3 cp --quiet "$WORK/private.txt" "s3://$BUCKET/shared/a.txt"
s3 s3 cp --quiet "$WORK/private.txt" "s3://$BUCKET/shared/secret.txt"
s3 s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[
	{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam:::user/other\"},\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$BUCKET/shared/*\"},
	{\"Effect\":\"Deny\",\"Principal\":{\"AWS\":[\"arn:aws:iam:::user/other\"]},\"Action\":\"s3:*\",\"Resource\":\"arn:aws:s3:::$BUCKET/shared/secret.txt\"}]}"
for OTHER in "$FIRST" "$FIRST-new"; do
	other get-object --key shared/a.txt "$WORK/shared.txt" >/dev/null || fail "$OTHER lacks what the policy allows the user"
	refused other get-object --key shared/secret.txt "$WORK/shared.txt"
done
s3 s3api delete-bucket-policy --bucket "$BUCKET"
s3 s3 rm --quiet --recursive "s3://$BUCKET/shared/"
want_status "removing the second key" 204 "$(admin DELETE removeuser)"
OTHER=$FIRST
want_status "removing the second user" 204 "$(admin DELETE removeuser)"
s3 s3 rb "s3://$OWN" >/dev/null || fail "nobody can remove the bucket of a deleted user"
ok "a new key keeps buckets and policies, the buckets of a deleted user fall to the administrator"

step "Read-only access keys"
OTHER="smoke-ro-$$"
OWNER_ID="$(curl -s --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
	-H "x-amz-content-sha256: UNSIGNED-PAYLOAD" "$ENDPOINT/minio/v1/admin/listusers" |
	python3 -c 'import json, os, sys; print(json.load(sys.stdin)[os.environ["AWS_ACCESS_KEY_ID"]]["userId"])')"
want_status "a misspelt restriction" 400 "$(admin PUT adduser -d "{\"secretKey\":\"smoke-ro-secret\",\"userId\":\"$OWNER_ID\",\"readonly\":true}")"
want_status "adding a read-only key" 200 "$(admin PUT adduser -d "{\"secretKey\":\"first-secret\",\"userId\":\"$OWNER_ID\",\"readOnly\":true}")"
want_status "changing its secret" 200 "$(admin PUT adduser -d "{\"secretKey\":\"smoke-ro-secret\",\"userId\":\"$OWNER_ID\"}")"
ro() { AWS_ACCESS_KEY_ID="$OTHER" AWS_SECRET_ACCESS_KEY=smoke-ro-secret s3 "$@"; }
printf 'a,b\n1,2\n' > "$WORK/ro.csv"
s3 s3 cp --quiet "$WORK/ro.csv" "s3://$BUCKET/ro.csv"
ro s3 cp --quiet "s3://$BUCKET/ro.csv" "$WORK/ro.out" && cmp -s "$WORK/ro.csv" "$WORK/ro.out" || fail "a read-only key cannot read"
ro s3api list-objects-v2 --bucket "$BUCKET" >/dev/null || fail "a read-only key cannot list"
select_csv() {
	"$1" s3api select-object-content --bucket "$BUCKET" --key ro.csv --expression 'SELECT * FROM S3Object' --expression-type SQL \
		--input-serialization '{"CSV":{}}' --output-serialization '{"CSV":{}}' "$WORK/ro.out"
}
select_csv ro >/dev/null || fail "a read-only key cannot use S3 Select"
refused ro s3api put-object --bucket "$BUCKET" --key ro.csv --body "$WORK/ro.out"
refused ro s3api delete-object --bucket "$BUCKET" --key ro.csv
refused ro s3api delete-objects --bucket "$BUCKET" --delete 'Objects=[{Key=ro.csv}]'
refused ro s3api copy-object --bucket "$BUCKET" --key ro2.csv --copy-source "$BUCKET/ro.csv"
refused ro s3api create-multipart-upload --bucket "$BUCKET" --key ro.csv
refused ro s3api put-object-tagging --bucket "$BUCKET" --key ro.csv --tagging 'TagSet=[{Key=a,Value=b}]'
refused ro s3api put-bucket-policy --bucket "$BUCKET" --policy '{"Version":"2012-10-17","Statement":[]}'
refused ro s3api create-bucket --bucket "$BUCKET-ro"
want_status "a read-only key frees itself" 403 "$(AWS_ACCESS_KEY_ID="$OTHER" AWS_SECRET_ACCESS_KEY=smoke-ro-secret \
	admin PUT adduser -d "{\"secretKey\":\"smoke-ro-secret\",\"userId\":\"$OWNER_ID\",\"readOnly\":false}")"
[ "$(s3 s3 cp "s3://$BUCKET/ro.csv" -)" = "$(cat "$WORK/ro.csv")" ] || fail "a read-only key changed the object"
ok "a read-only key reads what its user may read, and changes nothing"

# S3 Select is a POST, but needs the right to read.
want_status "making it a normal key of another user" 200 "$(admin PUT adduser -d '{"secretKey":"smoke-ro-secret","userId":"other","readOnly":false}')"
for right in PutObject GetObject; do
	s3 s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",
		\"Principal\":{\"AWS\":\"arn:aws:iam:::user/other\"},\"Action\":\"s3:$right\",\"Resource\":\"arn:aws:s3:::$BUCKET/*\"}]}"
	if [ "$right" = PutObject ]; then refused select_csv ro; else select_csv ro >/dev/null || fail "GetObject is not enough for S3 Select"; fi
done
s3 s3api delete-bucket-policy --bucket "$BUCKET"
s3 s3 rm --quiet "s3://$BUCKET/ro.csv"
want_status "removing the key" 204 "$(admin DELETE removeuser)"
ok "S3 Select needs the right to read, not to write"

step "Changing the owner of a bucket"
manage() { # method, endpoint?query, curl arguments
	curl -s -o "$WORK/admin.txt" -w '%{http_code}' --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" \
		--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
		-X "$1" "${@:3}" "$ENDPOINT/minio/v1/admin/$2"
}
owner_of() {
	manage GET listbuckets >/dev/null
	python3 -c 'import json, sys; b = json.load(open(sys.argv[1]))[sys.argv[2]]; print(b["owner"], b["orphaned"])' "$WORK/admin.txt" "$MOVED"
}
MOVED="smoke-moved-$$"
s3 s3 mb "s3://$MOVED" >/dev/null
printf 'moved' | s3 s3 cp - "s3://$MOVED/a.txt"
want_status "handing over to nobody" 404 "$(manage PUT "setbucketowner?bucket=$MOVED&userId=other")"
want_status "adding a user" 200 "$(admin PUT adduser -d '{"secretKey":"smoke-other-secret","userId":"other"}')"
want_status "handing over a missing bucket" 404 "$(manage PUT "setbucketowner?bucket=$MOVED-missing&userId=other")"
want_status "handing over" 200 "$(manage PUT "setbucketowner?bucket=$MOVED&userId=other")"
[ "$(owner_of)" = "other False" ] || fail "wrong owner: $(owner_of)"
[ "$(own s3 cp "s3://$MOVED/a.txt" -)" = moved ] || fail "the new owner has no access"
[ "$(own s3api list-objects --bucket "$MOVED" --query 'Contents[0].Owner.ID' --output text)" = other ] || fail "the listing names another owner"
own s3 ls | grep -q "$MOVED" || fail "the new owner does not see the bucket"
refused s3 s3api get-object --bucket "$MOVED" --key a.txt "$WORK/moved.txt"
if s3 s3 ls | grep -q "$MOVED"; then fail "the former owner still sees the bucket"; fi
want_status "taking the bucket as a normal user" 403 "$(AWS_ACCESS_KEY_ID=$OTHER AWS_SECRET_ACCESS_KEY=smoke-other-secret \
	manage PUT "setbucketowner?bucket=$BUCKET&userId=other")"
want_status "removing the user" 204 "$(admin DELETE removeuser)"
[ "$(owner_of)" = "other True" ] || fail "the bucket is not reported as orphaned: $(owner_of)"
want_status "taking it back" 200 "$(manage PUT "setbucketowner?bucket=$MOVED&userId=$OWNER_ID")"
s3 s3 rb --force "s3://$MOVED" >/dev/null
ok "an administrator can hand a bucket over, and the former owner loses it"

step "Managing one's own access keys"
want_status "adding a user" 200 "$(admin PUT adduser -d '{"secretKey":"smoke-other-secret","userId":"other"}')"
KEY=$OTHER SECRET=smoke-other-secret
keys() { # method, query, curl arguments; signed with $KEY and $SECRET
	curl -s -o "$WORK/key.txt" -w '%{http_code}' --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" --user "$KEY:$SECRET" \
		-H "x-amz-content-sha256: UNSIGNED-PAYLOAD" -X "$1" "${@:3}" "$ENDPOINT/minio/v1/user/keys$2"
}
answer() { python3 -c 'import json, sys; print(eval("d" + sys.argv[2], {"d": json.load(open(sys.argv[1]))}))' "$WORK/key.txt" "$1"; }
in_seconds() { python3 -c 'import datetime as d, sys; print((d.datetime.now(d.timezone.utc) + d.timedelta(seconds=int(sys.argv[1]))).isoformat())' "$1"; }
want_status "creating a key" 200 "$(keys POST "")"
second=$(answer '["accessKey"]') second_secret=$(answer '["secretKey"]')
want_status "creating a read-only key" 200 "$(keys POST "" -d '{"readOnly":true}')"
reader=$(answer '["accessKey"]') reader_secret=$(answer '["secretKey"]')
want_status "creating a temporary key" 200 "$(keys POST "" -d "{\"expiresAt\":\"$(in_seconds 6)\"}")"
short=$(answer '["accessKey"]') short_secret=$(answer '["secretKey"]')
want_status "a date in the past" 400 "$(keys POST "" -d '{"expiresAt":"2020-01-01T00:00:00Z"}')"
want_status "a key for somebody else" 400 "$(keys POST "" -d '{"userId":"admin"}')"
want_status "the temporary key works" 200 "$(KEY=$short SECRET=$short_secret keys GET "")"
[ "$(answer '.__len__()')" = 4 ] || fail "expected four keys: $(cat "$WORK/key.txt")"
grep -q "$AWS_ACCESS_KEY_ID\|secretKey\|$second_secret\|$SECRET" "$WORK/key.txt" && fail "the list shows too much: $(cat "$WORK/key.txt")"
# A restricted key must not get rid of its restriction.
for key in "$reader $reader_secret" "$short $short_secret"; do
	read -r KEY SECRET <<< "$key"
	want_status "restricted: creating a key" 403 "$(keys POST "")"
	want_status "restricted: posing as S3 Select" 403 "$(keys POST "?select=")"
	want_status "restricted: changing a secret" 403 "$(keys PUT "?accessKey=$OTHER" -d '{"secretKey":"stolen-secret"}')"
	want_status "restricted: removing a key" 403 "$(keys DELETE "?accessKey=$OTHER")"
done
KEY=$second SECRET=$second_secret
want_status "changing the secret of somebody else" 404 "$(keys PUT "?accessKey=$AWS_ACCESS_KEY_ID" -d '{"secretKey":"stolen-secret"}')"
want_status "removing the key of somebody else" 404 "$(keys DELETE "?accessKey=$AWS_ACCESS_KEY_ID")"
want_status "removing oneself" 409 "$(keys DELETE "?accessKey=$second")"
want_status "a secret of one's choice" 200 "$(keys PUT "?accessKey=$second" -d '{"secretKey":"smoke-second-secret"}')"
want_status "the former secret" 403 "$(keys GET "")"
SECRET=smoke-second-secret
want_status "the new secret" 200 "$(keys GET "")"
want_status "removing another key" 204 "$(keys DELETE "?accessKey=$OTHER")"
ok "users create, renew and remove their own keys, and only those"
want_status "listing all keys" 200 "$(manage GET listusers)"
used() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["lastUsedAt"] is not None)' "$WORK/admin.txt" "$1"; }
[ "$(used "$second")" = True ] || fail "the last use is missing: $(cat "$WORK/admin.txt")"
sleep 6
want_status "the temporary key after its end" 403 "$(KEY=$short SECRET=$short_secret keys GET "")"
manage GET listusers >/dev/null
grep -q '"expired"' "$WORK/admin.txt" || fail "the key is not listed as expired"
want_status "extending it" 200 "$(manage PUT "adduser?accessKey=$short" -d "{\"secretKey\":\"$short_secret\",\"userId\":\"other\",\"expiresAt\":null}")"
want_status "the extended key" 200 "$(KEY=$short SECRET=$short_secret keys GET "")"
for key in "$second" "$reader" "$short"; do want_status "removing $key" 204 "$(manage DELETE "removeuser?accessKey=$key")"; done
ok "a key stops working when it expires, and its last use is known"

step "Policies of users and groups"
KEY=smokeworker SECRET=smoke-worker-secret
worker() { # method, path with query, curl arguments; signed with $KEY and $SECRET
	curl -s -o "$WORK/worker.txt" -w '%{http_code}' --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" --user "$KEY:$SECRET" \
		-H "x-amz-content-sha256: UNSIGNED-PAYLOAD" -X "$1" "${@:3}" "$ENDPOINT/$2"
}
manage_object() { (KEY=$AWS_ACCESS_KEY_ID SECRET=$AWS_SECRET_ACCESS_KEY; worker "$@"); }
policy() { # effect, action, resource
	printf '{"Version":"2012-10-17","Statement":[{"Effect":"%s","Action":%s,"Resource":"%s"}]}' "$@"
}
want_status "adding the worker" 200 "$(manage PUT "adduser?accessKey=$KEY" -d "{\"secretKey\":\"$SECRET\",\"userId\":\"worker\"}")"
want_status "a bucket of the administrator" 200 "$(manage_object PUT smoke-shared)"
want_status "an object of the administrator" 200 "$(manage_object PUT smoke-shared/report -d content)"
want_status "reading it without permission" 403 "$(worker GET smoke-shared/report)"
want_status "a group that may read" 200 "$(manage PUT "setgroup?name=readers" \
	-d "{\"members\":[\"worker\"],\"policy\":$(policy Allow '["s3:GetObject","s3:ListBucket"]' 'arn:aws:s3:::smoke-shared*')}")"
want_status "reading as a member" 200 "$(worker GET smoke-shared/report)"
want_status "listing as a member" 200 "$(worker GET smoke-shared)"
want_status "writing as a member" 403 "$(worker PUT smoke-shared/report -d changed)"
want_status "an own bucket" 200 "$(worker PUT smoke-worker)"
want_status "a policy that denies" 200 "$(manage PUT "userpolicy?userId=worker" -d "$(policy Deny '["s3:CreateBucket","s3:DeleteObject","s3:*BucketPolicy"]' '*')")"
want_status "another bucket" 403 "$(worker PUT smoke-worker2)"
want_status "writing to the own bucket" 200 "$(worker PUT smoke-worker/k -d content)"
want_status "deleting there" 403 "$(worker DELETE smoke-worker/k)"
want_status "changing the policy of the own bucket" 403 "$(worker PUT "smoke-worker?policy=" -d '{}')"
want_status "changing one's own policy" 403 "$(worker DELETE "minio/v1/admin/userpolicy?userId=worker")"
want_status "reading the policy" 200 "$(manage GET "userpolicy?userId=worker")"
grep -q '"groups":\["readers"\]' "$WORK/admin.txt" || fail "unexpected answer: $(cat "$WORK/admin.txt")"
ok "policies of users and groups allow and deny"
want_status "a partial administrator" 200 "$(manage PUT "userpolicy?userId=worker" \
	-d "$(policy Allow '["admin:ListUsers","admin:CreateUser","admin:DeleteUser"]' 'arn:aws:iam:::user/team-*')")"
want_status "creating a user of the team" 200 "$(worker PUT "minio/v1/admin/adduser?accessKey=team1" -d '{"secretKey":"team-secret","userId":"team-a"}')"
want_status "listing users" 200 "$(worker GET minio/v1/admin/listusers)"
grep -q team1 "$WORK/worker.txt" || fail "the user is missing: $(cat "$WORK/worker.txt")"
grep -q "$AWS_ACCESS_KEY_ID" "$WORK/worker.txt" && fail "the list shows other users: $(cat "$WORK/worker.txt")"
for request in "PUT adduser?accessKey=x {\"secretKey\":\"team-secret\",\"userId\":\"admin\"}" \
	"PUT adduser?accessKey=x {\"secretKey\":\"team-secret\",\"userId\":\"worker\"}" \
	"PUT adduser?accessKey=$AWS_ACCESS_KEY_ID {\"secretKey\":\"team-secret\",\"userId\":\"team-a\"}" \
	"DELETE removeuser?accessKey=$AWS_ACCESS_KEY_ID {}" \
	"PUT setuserinfo?accessKey=team1&status=disabled {}" \
	"PUT setbucketowner?bucket=smoke-shared&userId=worker {}" \
	"PUT userpolicy?userId=worker $(policy Allow '"admin:*"' '*')" \
	"PUT setgroup?name=readers {\"members\":[]}" "DELETE removegroup?name=readers {}" "GET listgroups {}"; do
	read -r method path body <<< "$request"
	want_status "partial administrator: $method $path" 403 "$(worker "$method" "minio/v1/admin/$path" -d "$body")"
done
want_status "allowing everything" 200 "$(manage PUT "userpolicy?userId=worker" -d "$(policy Allow '"admin:*"' '*')")"
want_status "becoming a full administrator" 403 "$(worker PUT "minio/v1/admin/adduser?accessKey=x" -d '{"secretKey":"team-secret","userId":"admin"}')"
want_status "removing the user of the team" 204 "$(worker DELETE "minio/v1/admin/removeuser?accessKey=team1")"
ok "a partial administrator cannot become a full one"
want_status "an unknown action" 400 "$(manage PUT "userpolicy?userId=worker" -d "$(policy Deny '"s3:DeleteObjekt"' '*')")"
want_status "a policy for administrators" 400 "$(manage PUT "userpolicy?userId=admin" -d "$(policy Deny '"s3:*"' '*')")"
want_status "a policy for nobody" 404 "$(manage PUT "userpolicy?userId=nobody" -d "$(policy Deny '"s3:*"' '*')")"
want_status "removing the group" 204 "$(manage DELETE "removegroup?name=readers")"
want_status "reading without the group" 403 "$(worker GET smoke-shared/report)"
want_status "removing the policy" 204 "$(manage DELETE "userpolicy?userId=worker")"
for path in smoke-worker/k smoke-worker; do want_status "removing $path" 204 "$(worker DELETE "$path")"; done
for path in smoke-shared/report smoke-shared; do want_status "removing $path" 204 "$(manage_object DELETE "$path")"; done
want_status "removing the worker" 204 "$(manage DELETE "removeuser?accessKey=$KEY")"

step "Limits of a user"
KEY=smokelimited SECRET=smoke-limited-secret
want_status "adding the user" 200 "$(manage PUT "adduser?accessKey=$KEY" -d "{\"secretKey\":\"$SECRET\",\"userId\":\"limited\"}")"
want_status "setting the limits" 200 "$(manage PUT "setlimits?userId=limited" -d '{"maxBytes":100000,"maxBuckets":1}')"
want_status "a misspelt limit" 400 "$(manage PUT "setlimits?userId=limited" -d '{"maxbytes":1}')"
want_status "changing one's own limits" 403 "$(worker PUT "minio/v1/admin/setlimits?userId=limited" -d '{}')"
want_status "the first bucket" 200 "$(worker PUT smoke-limited)"
want_status "the second bucket" 400 "$(worker PUT smoke-limited2)"
head -c 60000 /dev/zero >"$WORK/60k"
want_status "an object below the limit" 200 "$(worker PUT smoke-limited/a -T "$WORK/60k")"
want_status "replacing it" 200 "$(worker PUT smoke-limited/a -T "$WORK/60k")"
want_status "an object above the limit" 403 "$(worker PUT smoke-limited/b -T "$WORK/60k")"
grep -q QuotaExceeded "$WORK/worker.txt" || fail "unexpected answer: $(cat "$WORK/worker.txt")"
want_status "a copy above the limit" 403 "$(worker PUT smoke-limited/b -H "x-amz-copy-source: /smoke-limited/a")"
want_status "starting an upload in parts" 200 "$(worker POST "smoke-limited/c?uploads=")"
upload=$(sed -n 's/.*<UploadId>\(.*\)<\/UploadId>.*/\1/p' "$WORK/worker.txt")
want_status "a part above the limit" 403 "$(worker PUT "smoke-limited/c?partNumber=1&uploadId=$upload" -T "$WORK/60k")"
want_status "a part below the limit" 200 "$(worker PUT "smoke-limited/c?partNumber=1&uploadId=$upload" -d small)"
want_status "the usage" 200 "$(worker GET minio/v1/user/usage)"
[ "$(cat "$WORK/worker.txt")" = '{"buckets":1,"objects":1,"bytes":60005,"maxBytes":100000,"maxBuckets":1}' ] || fail "unexpected usage: $(cat "$WORK/worker.txt")"
want_status "the usage of all" 200 "$(manage GET usage)"
grep -q '"limited":{"buckets":1' "$WORK/admin.txt" || fail "the user is missing: $(cat "$WORK/admin.txt")"
want_status "aborting the upload" 204 "$(worker DELETE "smoke-limited/c?uploadId=$upload")"
want_status "removing the object" 204 "$(worker DELETE smoke-limited/a)"
want_status "an object in the free space" 200 "$(worker PUT smoke-limited/b -T "$WORK/60k")"
want_status "removing the limits" 200 "$(manage PUT "setlimits?userId=limited" -d '{}')"
want_status "an object without a limit" 200 "$(worker PUT smoke-limited/a -T "$WORK/60k")"
for path in smoke-limited/a smoke-limited/b smoke-limited; do want_status "removing $path" 204 "$(worker DELETE "$path")"; done
want_status "removing the user" 204 "$(manage DELETE "removeuser?accessKey=$KEY")"
ok "storage and buckets of a user are limited"

step "Withdrawing all keys of a user"
KEY=smokeleaked SECRET=smoke-leaked-secret
want_status "adding the user" 200 "$(manage PUT "adduser?accessKey=$KEY" -d "{\"secretKey\":\"$SECRET\",\"userId\":\"leaked\"}")"
want_status "another key of the user" 200 "$(manage PUT "adduser?accessKey=smokeleaked2" -d '{"secretKey":"smoke-leaked-secret2","userId":"leaked"}')"
want_status "a policy against own keys" 200 "$(manage PUT "userpolicy?userId=leaked" -d "$(policy Deny '"user:ManageKeys"' '*')")"
want_status "forbidden: creating a key" 403 "$(worker POST minio/v1/user/keys)"
want_status "forbidden: changing a secret" 403 "$(worker PUT "minio/v1/user/keys?accessKey=$KEY")"
want_status "forbidden: removing a key" 403 "$(worker DELETE "minio/v1/user/keys?accessKey=smokeleaked2")"
want_status "listing keys all the same" 200 "$(worker GET minio/v1/user/keys)"
grep -q "$AWS_ACCESS_KEY_ID" "$WORK/worker.txt" && fail "the user sees the key of the administrator: $(cat "$WORK/worker.txt")"
want_status "removing the policy" 204 "$(manage DELETE "userpolicy?userId=leaked")"
want_status "creating a key" 200 "$(worker POST minio/v1/user/keys)"
planted=$(python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["accessKey"], d["secretKey"])' "$WORK/worker.txt")
want_status "taking over the other key" 200 "$(worker PUT "minio/v1/user/keys?accessKey=smokeleaked2" -d '{"secretKey":"smoke-stolen-secret"}')"
want_status "listing users" 200 "$(manage GET listusers)"
python3 - "$WORK/admin.txt" "$AWS_ACCESS_KEY_ID" ${planted% *} <<-'PY' || fail "the changes are not recorded: $(cat "$WORK/admin.txt")"
	import json, sys
	keys, admin, planted = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
	old, new = keys["smokeleaked2"], keys[planted]
	assert old["createdBy"] == admin and old["secretChangedBy"] == "smokeleaked" and old["secretChangedAt"]
	assert new["createdBy"] == "smokeleaked" and not new["secretChangedAt"]
PY
want_status "enabling all keys" 400 "$(manage PUT "setuserinfo?userId=leaked&status=enabled")"
want_status "disabling all administrators" 409 "$(manage PUT "setuserinfo?userId=admin&status=disabled")"
want_status "disabling nobody" 404 "$(manage PUT "setuserinfo?userId=nobody&status=disabled")"
want_status "disabling all keys" 200 "$(manage PUT "setuserinfo?userId=leaked&status=disabled")"
for key in "$KEY $SECRET" "smokeleaked2 smoke-stolen-secret" "$planted"; do
	read -r name secret <<< "$key"
	want_status "using $name" 403 "$(KEY=$name SECRET=$secret worker GET "")"
	want_status "creating a key with $name" 403 "$(KEY=$name SECRET=$secret worker POST minio/v1/user/keys)"
	want_status "removing $name" 204 "$(manage DELETE "removeuser?accessKey=$name")"
done
ok "a user can be shut out at once, whatever keys they have"

step "Any name will do for an object"
# Keys used to be paths: `a/b` failed if there was an object `a`, and names such
# as `..` were refused. A bucket `.temp` was where running uploads are kept.
python3 - "$ENDPOINT" <<'PY' || fail "unusual names"
import datetime, hashlib, hmac, http.client, os, re, sys, urllib.parse
host = urllib.parse.urlsplit(sys.argv[1]).netloc
region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
quote = lambda text: urllib.parse.quote(text, safe="/")
def call(method, path, query={}, headers={}, body=b""):
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {"host": host, "x-amz-content-sha256": "UNSIGNED-PAYLOAD", "x-amz-date": date, **headers}
    query = "&".join(k + "=" + urllib.parse.quote(v, safe="") for k, v in sorted(query.items()))
    names = sorted(headers)
    canonical = "\n".join([method, quote(path), query] + [n + ":" + headers[n] for n in names]
                          + ["", ";".join(names), "UNSIGNED-PAYLOAD"])
    scope = [date[:8], region, "s3", "aws4_request"]
    text = "\n".join(["AWS4-HMAC-SHA256", date, "/".join(scope), hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + os.environ["AWS_SECRET_ACCESS_KEY"]).encode()
    for part in scope + [text]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        os.environ["AWS_ACCESS_KEY_ID"], "/".join(scope), ";".join(names), key.hex())
    c = http.client.HTTPConnection(host, timeout=30)
    c.request(method, quote(path) + ("?" + query if query else ""), body, headers)
    r = c.getresponse()
    return r.status, r.read()
def check(what, got, want):
    if got != want:
        sys.exit("    %s: expected %r, got %r" % (what, want, got))
b = "/smoke-names/"
check("bucket", call("PUT", b[:-1])[0], 200)
keys = ["a", "a/", "a/b", "a//b", "A", "..", ".", "/", "../../escaped", "a/../b", "/etc/passwd", "a\\b",
        "$folder$", "a/$folder$", "x" * 1024, "q?x=1#y", "ü ö"]
for key in keys:
    check("PUT " + key, call("PUT", b + key, body=key.encode())[0], 200)
for key in keys:
    check("GET " + key, call("GET", b + key), (200, key.encode()))
def listed(**query):
    xml = call("GET", b[:-1], {"list-type": "2", "encoding-type": "url", **query})[1].decode()
    return sorted(urllib.parse.unquote_plus(k) for k in re.findall("<Key>(.*?)</Key>", xml))
check("list", listed(), sorted(keys))
check("list of a/", listed(prefix="a/"), sorted(k for k in keys if k.startswith("a/")))
check("copy", call("PUT", b + "../copy", headers={"x-amz-copy-source": b + quote("a/../b")})[0], 200)
check("the copy", call("GET", b + "../copy"), (200, b"a/../b"))
upload = re.search("<UploadId>(.*?)<", call("POST", b + "../parts", {"uploads": ""})[1].decode()).group(1)
part = {"uploadId": upload, "partNumber": "1"}
check("part", call("PUT", b + "../parts", part, body=b"in parts")[0], 200)
check("bucket .temp", call("PUT", "/.temp")[0], 200)
check("removing it", call("DELETE", "/.temp")[0], 204)
done = ("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>"
        % hashlib.md5(b"in parts").hexdigest())
check("complete", call("POST", b + "../parts", {"uploadId": upload}, body=done.encode())[0], 200)
check("the upload", call("GET", b + "../parts"), (200, b"in parts"))
# One slash more or less is another object.
force = {"x-minio-force-delete": "true"}
check("PUT etc/passwd", call("PUT", b + "etc/passwd")[0], 200)
check("removing below /etc or etc", call("DELETE", b + "/etc", headers=force)[0], 409)
check("removing below etc", call("DELETE", b + "etc", headers=force)[0], 204)
check("/etc/passwd is still there", call("GET", b + "/etc/passwd")[0], 200)
check("removing below /etc", call("DELETE", b + "/etc/", headers=force)[0], 204)
check("/etc/passwd is gone", call("GET", b + "/etc/passwd")[0], 404)
check("removing everything by accident", call("DELETE", b + "/", headers=force)[0], 400)
keys.remove("/etc/passwd")
for key in keys + ["../copy", "../parts"]:
    check("DELETE " + key, call("DELETE", b + key)[0], 204)
check("empty", listed(), [])
check("removing the bucket", call("DELETE", b[:-1])[0], 204)
PY
ok "names of objects and buckets do not become paths"

step "Mistakes in the user management"
want_status "removing a missing key" 404 "$(admin DELETE removeuser)"
want_status "disabling a missing key" 404 "$(manage PUT "setuserinfo?accessKey=$OTHER&status=disabled")"
want_status "a short secret" 400 "$(admin PUT adduser -d '{"secretKey":"short","userId":"other"}')"
want_status "an empty user id" 400 "$(admin PUT adduser -d '{"secretKey":"smoke-other-secret","userId":""}')"
# This is the only administrator.
want_status "removing the last administrator" 409 "$(manage DELETE "removeuser?accessKey=$AWS_ACCESS_KEY_ID")"
want_status "disabling the last administrator" 409 "$(manage PUT "setuserinfo?accessKey=$AWS_ACCESS_KEY_ID&status=disabled")"
want_status "restricting the last administrator" 409 "$(manage PUT "adduser?accessKey=$AWS_ACCESS_KEY_ID" \
	-d "{\"secretKey\":\"$AWS_SECRET_ACCESS_KEY\",\"userId\":\"admin\",\"readOnly\":true}")"
want_status "the administrator still works" 200 "$(manage GET listusers)"
ok "they are reported, and nobody can lock everybody out"

step "S3 Select"
printf 'id,name,n\n1,John,3\n2,"Doe, Jane",10\n3,,5.5\n' > "$WORK/select.csv"
s3 s3 cp --quiet "$WORK/select.csv" "s3://$BUCKET/select.csv"
run_select() {
	s3 s3api select-object-content --bucket "$BUCKET" --key select.csv --expression "$1" --expression-type SQL \
		--input-serialization "${3:-{\"CSV\":{\"FileHeaderInfo\":\"USE\"\}\}}" --output-serialization "${2:-{\"CSV\":{\}\}}" "$WORK/select.out"
}
selects() {
	run_select "$1" "${3:-}" >/dev/null || fail "refused: $1"
	[ "$(cat "$WORK/select.out")" = "$2" ] || fail "$1 returned: $(cat "$WORK/select.out")"
}
selects 'SELECT id FROM S3Object WHERE n > 5' $'2\n3'
selects "SELECT id FROM S3Object s WHERE s.id = 1 OR s.name LIKE 'Doe%'" $'1\n2'
selects 'SELECT id FROM S3Object WHERE NOT n BETWEEN 4 AND 6 LIMIT 1' 1
selects 'SELECT name, n FROM S3Object WHERE id = 2' '{"name":"Doe, Jane","n":"10"}' '{"JSON":{}}'
selects 'SELECT name FROM S3Object WHERE id = 2' "'Doe, Jane'" "{\"CSV\":{\"QuoteCharacter\":\"'\",\"QuoteFields\":\"ALWAYS\"}}"
select_fails() {
	if run_select "${@:2}" > "$WORK/settings.txt" 2>&1; then fail "accepted: $2"; fi
	grep -q "($1)" "$WORK/settings.txt" || fail "expected $1 from $2, got: $(cat "$WORK/settings.txt")"
}
select_fails ParseSelectFailure 'SELECT COUNT(*) FROM S3Object'
select_fails MissingHeaders 'SELECT nope FROM S3Object'
select_fails NotImplemented 'SELECT * FROM S3Object' '' '{"JSON":{"Type":"LINES"}}'
s3 s3 rm --quiet "s3://$BUCKET/select.csv"
ok "queries return the right rows, or an error"

step "Public buckets"
printf public > "$WORK/public.txt"
for key in pub/a.txt pub/hidden.txt private.txt; do s3 s3 cp --quiet "$WORK/public.txt" "s3://$BUCKET/$key"; done
anon() { curl -s -o "$WORK/anon.txt" -w '%{http_code}' -X "$1" "${@:3}" "$ENDPOINT/$2"; }
public_policy() { s3 s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[$1]}"; }
arn="arn:aws:s3:::$BUCKET"
want_status "anonymous GET without a policy" 403 "$(anon GET "$BUCKET/pub/a.txt")"
want_status "anonymous GET from a missing bucket" 403 "$(anon GET "$BUCKET-missing/a.txt")"
public_policy "{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam:::user/somebody\"},\"Action\":\"s3:*\",\"Resource\":[\"$arn\",\"$arn/*\"]}"
want_status "anonymous GET with a policy for a user" 403 "$(anon GET "$BUCKET/pub/a.txt")"
public_policy "{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"$arn/pub/*\"},
	{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"$arn/*hidden*\"}"
want_status "anonymous GET of a public object" 200 "$(anon GET "$BUCKET/pub/a.txt")"
[ "$(cat "$WORK/anon.txt")" = public ] || fail "wrong content: $(cat "$WORK/anon.txt")"
want_status "anonymous GET of another object" 403 "$(anon GET "$BUCKET/private.txt")"
want_status "anonymous GET of a denied object" 403 "$(anon GET "$BUCKET/pub/hidden.txt")"
want_status "anonymous listing without permission" 403 "$(anon GET "$BUCKET")"
want_status "a wrong signature is not anonymous" 403 "$(anon GET "$BUCKET/pub/a.txt?X-Amz-Signature=0")"
ok "only what the policy opens to everybody"
public_policy "{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":[\"$arn\",\"$arn/*\"]}"
want_status "anonymous listing" 200 "$(anon GET "$BUCKET?list-type=2&prefix=pub/")"
want_status "anonymous PUT" 403 "$(anon PUT "$BUCKET/pub/a.txt" -d replaced)"
want_status "anonymous DELETE" 403 "$(anon DELETE "$BUCKET/pub/a.txt")"
want_status "anonymous delete of many" 403 "$(anon POST "$BUCKET?delete" -d '<Delete><Object><Key>pub/a.txt</Key></Object></Delete>')"
want_status "anonymous read of the policy" 403 "$(anon GET "$BUCKET?policy")"
want_status "anonymous object still there" 200 "$(anon GET "$BUCKET/pub/a.txt")"
ok "never more than reading, whatever the policy says"
block() { s3 s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration "$1"; }
block RestrictPublicBuckets=true
want_status "anonymous GET in a restricted bucket" 403 "$(anon GET "$BUCKET/pub/a.txt")"
block BlockPublicPolicy=true
if public_policy "{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"$arn/*\"}" 2>/dev/null; then fail "a public policy was accepted in spite of BlockPublicPolicy"; fi
s3 s3api delete-public-access-block --bucket "$BUCKET"
s3 s3api delete-bucket-policy --bucket "$BUCKET"
for key in pub/a.txt pub/hidden.txt private.txt; do s3 s3 rm --quiet "s3://$BUCKET/$key"; done
ok "publicAccessBlock is applied"

step "Conditions in policies"
for key in pub/a.txt private.txt; do s3 s3 cp --quiet "$WORK/public.txt" "s3://$BUCKET/$key"; done
# An effect, an action, a resource and a condition.
statement() { echo "{\"Effect\":\"$1\",\"Principal\":\"*\",\"Action\":\"s3:$2\",\"Resource\":\"$3\",\"Condition\":$4}"; }
here='{"IpAddress":{"aws:SourceIp":["127.0.0.0/8","::1"]}}'
elsewhere='{"NotIpAddress":{"aws:SourceIp":["127.0.0.0/8","::1"]}}'
plain='{"Bool":{"aws:SecureTransport":"false"}}'
public_policy "$(statement Allow GetObject "$arn/*" "$here")"
want_status "anonymous GET from an allowed address" 200 "$(anon GET "$BUCKET/pub/a.txt")"
public_policy "$(statement Allow GetObject "$arn/*" "$elsewhere")"
want_status "anonymous GET from another address" 403 "$(anon GET "$BUCKET/pub/a.txt")"
want_status "an invented address" 403 "$(anon GET "$BUCKET/pub/a.txt" -H 'X-Forwarded-For: 192.0.2.1')"
s3 s3 cp "s3://$BUCKET/pub/a.txt" - >/dev/null || fail "the owner lost access"
public_policy "$(statement Deny GetObject "$arn/*" "$plain")"
refused s3 s3api get-object --bucket "$BUCKET" --key pub/a.txt "$WORK/anon.txt"
s3 s3api head-bucket --bucket "$BUCKET" >/dev/null || fail "another action is refused as well"
ok "the address and the connection of a request count, for the owner as well"
public_policy "$(statement Allow ListBucket "$arn" '{"StringLike":{"s3:prefix":"pub/*"}}')"
want_status "listing the allowed prefix" 200 "$(anon GET "$BUCKET?prefix=pub/")"
grep -q private "$WORK/anon.txt" && fail "the listing shows other objects"
want_status "listing everything" 403 "$(anon GET "$BUCKET")"
want_status "listing another prefix" 403 "$(anon GET "$BUCKET?prefix=&prefix=pub/")"
versions="$(s3 s3api list-object-versions --bucket "$BUCKET" --prefix pub/ --query 'Versions[].Key' --output text)"
[ "$versions" = pub/a.txt ] || fail "the listing of versions ignores the prefix: $versions"
ok "a listing can be limited to a prefix"
for condition in '{"IpAddress":{"aws:SourceVpc":"x"}}' '{"IpAddress":{"aws:SourceIp":"10.0.0.0/33"}}' '{"StringLike":{"s3:prefix":"${aws:username}/*"}}' \
	'{"Bool":{"aws:SecureTransport":"true"},"Bool":{"aws:SecureTransport":"false"}}'; do
	if public_policy "$(statement Allow GetObject "$arn/*" "$condition")" 2> "$WORK/policy.txt"; then fail "accepted: $condition"; fi
	grep -q MalformedPolicy "$WORK/policy.txt" || fail "expected MalformedPolicy: $(cat "$WORK/policy.txt")"
done
s3 s3api delete-bucket-policy --bucket "$BUCKET"
for key in pub/a.txt private.txt; do s3 s3 rm --quiet "s3://$BUCKET/$key"; done
ok "conditions that are not supported are refused"

step "CORS rules are applied"
printf cors > "$WORK/cors.txt"
s3 s3 cp --quiet "$WORK/cors.txt" "s3://$BUCKET/cors.txt"
preflight() { # origin method [curl options]
	curl -s -o /dev/null -D "$WORK/cors.head" -w '%{http_code}' -X OPTIONS -H "Origin: $1" \
		-H "Access-Control-Request-Method: $2" "${@:3}" "$ENDPOINT/$BUCKET/cors.txt"
}
want_status "preflight without rules" 403 "$(preflight https://app.example.com GET)"
s3 s3api put-bucket-cors --bucket "$BUCKET" --cors-configuration '{"CORSRules":[{"AllowedMethods":["GET"],
	"AllowedOrigins":["https://*.example.com"],"AllowedHeaders":["x-amz-*"],"ExposeHeaders":["ETag"]}]}'
want_status "preflight" 200 "$(preflight https://app.example.com GET -H 'Access-Control-Request-Headers: x-amz-date')"
grep -qi '^access-control-allow-origin: https://app.example.com' "$WORK/cors.head" || fail "origin not allowed: $(cat "$WORK/cors.head")"
want_status "preflight for another method" 403 "$(preflight https://app.example.com DELETE)"
want_status "preflight for another origin" 403 "$(preflight https://example.org GET)"
get() { curl -s -o /dev/null -D "$WORK/cors.head" -w '%{http_code}' -H "Origin: $1" "$2"; }
want_status "GET from an allowed origin" 200 "$(get https://app.example.com "$(s3 s3 presign "s3://$BUCKET/cors.txt")")"
grep -qi '^access-control-expose-headers: ETag' "$WORK/cors.head" || fail "the page may not read the answer"
want_status "GET from another origin" 200 "$(get https://example.org "$(s3 s3 presign "s3://$BUCKET/cors.txt")")"
if grep -qi '^access-control-allow-origin' "$WORK/cors.head"; then fail "another origin may read the answer"; fi
want_status "CORS does not replace the signature" 403 "$(get https://app.example.com "$ENDPOINT/$BUCKET/cors.txt")"
s3 s3api delete-bucket-cors --bucket "$BUCKET"
s3 s3 rm --quiet "s3://$BUCKET/cors.txt"
ok "only the allowed origins, methods and headers"

step "A signature covers the body of a request"
# The announced hash was signed, but not compared with what arrived.
printf bodies > "$WORK/bodies.txt"
s3 s3 cp --quiet "$WORK/bodies.txt" "s3://$BUCKET/bodies.txt"
replaced() {
	curl -s --aws-sigv4 "aws:amz:${AWS_DEFAULT_REGION:-us-east-1}:s3" \
		--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
		-H "x-amz-content-sha256: $(printf original | sha256sum | cut -d' ' -f1)" \
		-X "$1" --data-binary "$3" "$ENDPOINT/$2" > "$WORK/replaced.txt"
	grep -q XAmzContentSHA256Mismatch "$WORK/replaced.txt" || fail "$1 $2 took a replaced body: $(cat "$WORK/replaced.txt")"
}
replaced POST "$BUCKET?delete=" '<Delete><Object><Key>bodies.txt</Key></Object></Delete>'
for setting in cors lifecycle object-lock tagging policy; do replaced PUT "$BUCKET?$setting=" '{}'; done
replaced PUT "$BUCKET/bodies.txt?tagging=" '<Tagging><TagSet></TagSet></Tagging>'
replaced POST "$BUCKET/bodies.txt?select=&select-type=2" '<SelectObjectContentRequest/>'
replaced PUT "$BUCKET/bodies.txt" 'other content'
replaced PUT "minio/v1/admin/adduser?accessKey=nobody" '{"secretKey":"x","userId":"admin"}'
[ "$(s3 s3 cp "s3://$BUCKET/bodies.txt" -)" = bodies ] || fail "a replaced body changed the object"
s3 s3 rm --quiet "s3://$BUCKET/bodies.txt"
ok "a replaced body is refused"

step "A signature covers the time and the headers of a request"
url="$(python3 - "$ENDPOINT" "$BUCKET" <<'PY'
import datetime, hashlib, hmac, os, sys, urllib.parse
host, region = urllib.parse.urlsplit(sys.argv[1]).netloc, os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
def presign(age, expires):
    date = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=age)).strftime("%Y%m%dT%H%M%SZ")
    scope = [date[:8], region, "s3", "aws4_request"]
    query = urllib.parse.urlencode(sorted({"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Date": date,
        "X-Amz-Credential": "/".join([os.environ["AWS_ACCESS_KEY_ID"]] + scope),
        "X-Amz-Expires": str(expires), "X-Amz-SignedHeaders": "host"}.items()))
    path = "/" + sys.argv[2] + "/signed.txt"
    canonical = "\n".join(["PUT", path, query, "host:" + host, "", "host", "UNSIGNED-PAYLOAD"])
    text = "\n".join(["AWS4-HMAC-SHA256", date, "/".join(scope), hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + os.environ["AWS_SECRET_ACCESS_KEY"]).encode()
    for part in scope + [text]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return "http://%s%s?%s&X-Amz-Signature=%s" % (host, path, query, key.hex())
print(presign(0, 300), presign(301, 300), presign(0, 604801))
PY
)"
read -r url_good url_expired url_long <<< "$url"
presigned_put() { curl -s -o "$WORK/signed.out" -w '%{http_code}' -X PUT -d data "$@"; }
want_status "presigned PUT" 200 "$(presigned_put "$url_good")"
want_status "expired URL" 403 "$(presigned_put "$url_expired")"
want_status "URL valid for more than a week" 400 "$(presigned_put "$url_long")"
want_status "header that is not signed" 403 "$(presigned_put -H "x-amz-meta-a: b" "$url_good")"
grep -q "not signed: x-amz-meta-a" "$WORK/signed.out" || fail "the unsigned header is not named: $(cat "$WORK/signed.out")"
s3 s3 rm "s3://$BUCKET/signed.txt" >/dev/null
ok "expired URLs and unsigned headers are refused"

step "DeleteObject / DeleteBucket"
s3 s3 rm "s3://$BUCKET/small.txt"
s3 s3 rm "s3://$BUCKET/checksummed.txt"
s3 s3 rm "s3://$BUCKET/big.bin"
s3 s3api put-bucket-cors --bucket "$BUCKET" --cors-configuration "$cors"
s3 s3 rb "s3://$BUCKET"
s3 s3 ls > "$WORK/buckets-after.txt"
grep -q "$BUCKET" "$WORK/buckets-after.txt" && fail "bucket still listed after DeleteBucket"
ok "bucket and objects removed"
s3 s3 mb "s3://$BUCKET" >/dev/null
s3 s3api get-bucket-cors --bucket "$BUCKET" >/dev/null 2>&1 && fail "a new bucket inherited the settings of a deleted one"
s3 s3 rb "s3://$BUCKET" >/dev/null
ok "its settings are gone as well"

printf '\n\033[32mSmoke test passed.\033[0m\n'
