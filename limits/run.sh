#!/usr/bin/env bash
# Runs every measurement and rewrites the files in results/.
# Needs: go 1.27+, node, docker with a postgres:16 image, and a headless Chromium (set CHROME to its binary).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=results
mkdir -p $OUT/jwt $OUT/boundary
rm -f $OUT/boundary/*.jwt
: "${CHROME:?set CHROME to a chrome or chrome-headless-shell binary}"

go run ./cmd/measure -jwt-dir $OUT/jwt -boundary-dir $OUT/boundary | tee $OUT/measure.txt

python3 limits/claims_room.py $OUT/jwt | tee $OUT/claims-room.txt

node limits/node_headers.mjs $OUT/jwt | tee $OUT/node-headers.txt

node limits/node_budget.mjs $OUT/jwt | tee $OUT/node-budget.txt

BIN=$(mktemp -d)
go build -o "$BIN/cookieserver" ./cmd/cookieserver
"$BIN/cookieserver" $OUT/jwt $OUT/boundary & SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1
{
  "$CHROME" --version
  echo "cookies the browser sent back on the next request (name: bytes of name=value):"
  "$CHROME" --no-sandbox --virtual-time-budget=5000 --dump-dom http://127.0.0.1:18471/ 2>/dev/null | grep -o '{[^}]*}'
  echo "cookies set by the server:"
  curl -s -D - -o /dev/null http://127.0.0.1:18471/ | awk -F'[:=;]' '/^Set-Cookie/ {n=$2; gsub(/ /,"",n); print "  " n ": " length($2 "=" $3) - 1}'
} | tee $OUT/cookie-chromium.txt
{
  "$CHROME" --version
  echo "an application that keeps its token in a cookie named session: /login sets it and redirects to /app,"
  echo "and /app redirects back to /login when the cookie did not arrive"
  for n in ES256 RS256 ML-DSA-44 ML-DSA-65 ML-DSA-87 ES256-fit ES256-over EdDSA-fit EdDSA-over RS256-fit RS256-over ML-DSA-44-fit ML-DSA-44-over ML-DSA-65-empty ML-DSA-87-empty; do
    page=$("$CHROME" --no-sandbox --virtual-time-budget=5000 --dump-dom "http://127.0.0.1:18471/login/$n" 2>&1 | grep -o 'signed in with [A-Za-z0-9-]*\|ERR_[A-Z_]*' | head -1 || true)
    echo "$n: page shows \"${page:-nothing}\""
  done
  echo "server counters:"
  curl -s http://127.0.0.1:18471/stats | python3 -c 'import json,sys; [print(f"  {k}: {v}") for k, v in sorted(json.load(sys.stdin).items())]'
} | tee $OUT/session-chromium.txt
kill $SRV

docker run -d --rm --name pqsizes-pg -e POSTGRES_PASSWORD=x postgres:16-alpine >/dev/null
trap 'docker stop pqsizes-pg >/dev/null 2>&1 || true' EXIT
until docker exec pqsizes-pg psql -U postgres -c 'select 1' >/dev/null 2>&1; do sleep 1; done
docker exec -i pqsizes-pg psql -U postgres -q < limits/postgres.sql 2>&1 | tee $OUT/postgres.txt
