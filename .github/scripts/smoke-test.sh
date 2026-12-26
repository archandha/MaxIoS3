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

step "A wrong secret key is rejected"
if AWS_SECRET_ACCESS_KEY="definitely-the-wrong-key" \
   aws --endpoint-url "$ENDPOINT" s3 ls "s3://$BUCKET/" >/dev/null 2>&1; then
    fail "request with a wrong secret key was ACCEPTED — signature check is broken"
fi
ok "bad signature is refused"

step "DeleteObject / DeleteBucket"
s3 s3 rm "s3://$BUCKET/small.txt"
s3 s3 rm "s3://$BUCKET/checksummed.txt"
s3 s3 rm "s3://$BUCKET/big.bin"
s3 s3 rb "s3://$BUCKET"
s3 s3 ls > "$WORK/buckets-after.txt"
grep -q "$BUCKET" "$WORK/buckets-after.txt" && fail "bucket still listed after DeleteBucket"
ok "bucket and objects removed"

printf '\n\033[32mSmoke test passed.\033[0m\n'
