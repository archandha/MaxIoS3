#!/bin/bash
# Aufruf: ./run-test.sh s3-benchmark
# The server must run with the same ADMIN_ACCESS_KEY and ADMIN_SECRET_KEY.
TESTNAME=$1
: "${ADMIN_ACCESS_KEY:?}" "${ADMIN_SECRET_KEY:?}"
docker run -i --rm \
  -e SERVER_ENDPOINT=192.168.178.38:3000 \
  -e ACCESS_KEY="$ADMIN_ACCESS_KEY" \
  -e SECRET_KEY="$ADMIN_SECRET_KEY" \
  -e ENABLE_HTTPS=0 \
  -v /tmp/mint:/mint/log \
  mein-mint "$TESTNAME"

