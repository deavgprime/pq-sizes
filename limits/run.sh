#!/usr/bin/env bash
# Runs every measurement and rewrites the files in results/.
# Needs: go 1.27+, node, docker with a postgres:16 image, and a headless Chromium (set CHROME to its binary).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=results
mkdir -p $OUT/jwt
: "${CHROME:?set CHROME to a chrome or chrome-headless-shell binary}"

go run ./cmd/measure -jwt-dir $OUT/jwt | tee $OUT/measure.txt

python3 limits/claims_room.py $OUT/jwt | tee $OUT/claims-room.txt

node limits/node_headers.mjs $OUT/jwt | tee $OUT/node-headers.txt

BIN=$(mktemp -d)
go build -o "$BIN/cookieserver" ./cmd/cookieserver
"$BIN/cookieserver" $OUT/jwt & SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1
{
  "$CHROME" --version
  echo "cookies the browser sent back on the next request (name: bytes of name=value):"
  "$CHROME" --no-sandbox --virtual-time-budget=5000 --dump-dom http://127.0.0.1:18471/ 2>/dev/null | grep -o '{[^}]*}'
  echo "cookies set by the server:"
  curl -s -D - -o /dev/null http://127.0.0.1:18471/ | awk -F'[:=;]' '/^Set-Cookie/ {n=$2; gsub(/ /,"",n); print "  " n ": " length($2 "=" $3) - 1}'
} | tee $OUT/cookie-chromium.txt
kill $SRV

docker run -d --rm --name pqsizes-pg -e POSTGRES_PASSWORD=x postgres:16-alpine >/dev/null
trap 'docker stop pqsizes-pg >/dev/null 2>&1 || true' EXIT
until docker exec pqsizes-pg psql -U postgres -c 'select 1' >/dev/null 2>&1; do sleep 1; done
docker exec -i pqsizes-pg psql -U postgres -q < limits/postgres.sql 2>&1 | tee $OUT/postgres.txt
