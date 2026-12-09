# pq-sizes

**What happens to a JWT, a cookie, a header, a database column and a TLS handshake when the signature becomes post-quantum, measured.**

[![CI](https://github.com/deavgprime/pq-sizes/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/deavgprime/pq-sizes/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Post-quantum signatures are larger than the ones in use today. This repository measures how much larger, and which common limits that crosses, using Go's standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/tls`), a headless Chromium, Node and PostgreSQL. It is measurement code, not a library. Every number below is in [`results/`](results) and is produced by a command in this repository.

## Results

Measured on 9 December 2026 with Go 1.27.4 on linux/amd64 (8 CPUs), Chromium 156, Node 22.23.3 and PostgreSQL 16.15.

### The same JWT, six signature algorithms

Identical header and claims (336 bytes of JSON, the shape of a typical ID token). ML-DSA tokens follow [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html). Each token is signed and then verified.

| Algorithm | Public key | Signature | JWT | Stored by Chromium as a cookie |
| --- | ---: | ---: | ---: | --- |
| ES256 | 64 B | 64 B | 602 B | Yes |
| EdDSA | 32 B | 64 B | 602 B | Yes |
| RS256 | 256 B | 256 B | 858 B | Yes |
| ML-DSA-44 | 1,312 B | 2,420 B | 3,748 B | Yes |
| ML-DSA-65 | 1,952 B | 3,309 B | 4,933 B | No |
| ML-DSA-87 | 2,592 B | 4,627 B | 6,691 B | No |

Chromium 156 kept a cookie whose name and value totalled 4,096 bytes and did not send back one of 4,097. The page and the server received no error. See [`results/cookie-chromium.txt`](results/cookie-chromium.txt).

### Request headers

Node's default HTTP server accepts 16,384 bytes of headers. One token was sent as `Authorization: Bearer` and further copies as cookies. Sizes count those two headers only.

| Algorithm | Accepted | Rejected with 431 |
| --- | --- | --- |
| ES256, RS256 | 5 tokens (all that were tried) | none |
| ML-DSA-44 | 4 tokens (15,039 B) | 5th |
| ML-DSA-65 | 3 tokens (14,841 B) | 4th |
| ML-DSA-87 | 2 tokens (13,419 B) | 3rd |

### Where the cookie limit falls

`cmd/measure` grows a `groups` claim until the token no longer fits a 4,096-byte cookie named `session`, then a real login is run in the browser with the largest token that fits and the next one up. See [`results/session-chromium.txt`](results/session-chromium.txt).

| Algorithm | Largest claims JSON that fits | Login with that token | Login with one more byte of claims |
| --- | ---: | --- | --- |
| ES256, EdDSA | 2,951 B | Signed in | Redirect loop |
| RS256 | 2,759 B | Signed in | Redirect loop |
| ML-DSA-44 | 591 B | Signed in | Redirect loop |
| ML-DSA-65 | none (4,495 B cookie with empty claims) | Redirect loop with empty claims | |
| ML-DSA-87 | none (6,253 B cookie with empty claims) | Redirect loop with empty claims | |

The test application sets the token as its session cookie and redirects to a page that sends the browser back to the login when no cookie arrives. Chrome followed ten rounds and showed `ERR_TOO_MANY_REDIRECTS`. ES256, EdDSA and RS256 tokens padded to one byte over the limit fail the same way, so the cause is size and not the algorithm. One more byte of claims makes the ML-DSA-44 cookie two bytes longer (4,095 to 4,097) because of base64 steps.

### Header budget

Three tokens on one request (access token as `Authorization: Bearer`, ID and refresh tokens as cookies) against a default Node 22 server. See [`results/node-budget.txt`](results/node-budget.txt).

| Tokens | Three tokens | Three tokens, classical and post-quantum copies of each |
| --- | --- | --- |
| ML-DSA-44 (with ES256) | 11,286 B, accepted | 13,138 B, accepted |
| ML-DSA-65 (with ES256) | 14,841 B, accepted | 16,693 B, `431` |
| ML-DSA-87 | 20,115 B, `431` | |

- A filler string of the same length as each token is accepted and rejected at exactly the same counts as the signed token.
- The headers Chrome adds to a page load (560 B here) did not change any outcome above.
- Node's HTTP/2 server, whose default header list limit is 65,535 bytes, accepted at most 17 ML-DSA-44 tokens, 13 ML-DSA-65 tokens or 9 ML-DSA-87 tokens on one request.

### Database columns

PostgreSQL 16.15, `VARCHAR(512)`:

| Value | Plain `INSERT` | With an explicit `::varchar(512)` cast |
| --- | --- | --- |
| RSA-2048 signature in base64 (344 characters) | Stored | Stored |
| ML-DSA-65 public key (2,604) and signature (4,412) in base64 | `ERROR: value too long` | Stored, cut to 512 characters, no error |

### TLS 1.3 handshake

Loopback, test chains of a leaf and one intermediate (no SCTs or OCSP), median of 101 handshakes.

| Certificate keys | Client offers | ClientHello | Server sends | Time |
| --- | --- | ---: | ---: | ---: |
| ECDSA P-256 | X25519 only | 253 B | 1,321 B | 0.9 ms |
| ECDSA P-256 | Go 1.27 default | 1,485 B | 2,407 B | 1.2 ms |
| RSA-2048 | Go 1.27 default | 1,485 B | 3,385 B | 2.4 ms |
| ML-DSA-44 | Go 1.27 default | 1,485 B | 11,949 B | 1.9 ms |
| ML-DSA-65 | Go 1.27 default | 1,485 B | 15,896 B | 2.3 ms |

The Go default negotiated `X25519MLKEM768`. ECDSA rows vary by a byte or two between runs because ECDSA signatures have a variable encoded length. All twelve combinations are in [`results/measure.txt`](results/measure.txt).

### Speed

One core, 32-byte message, median of seven rounds of 200 operations after a warmup round.

| Algorithm | Sign | Verify |
| --- | ---: | ---: |
| ES256 | 36 µs | 83 µs |
| EdDSA | 25 µs | 60 µs |
| RS256 | 1,133 µs | 34 µs |
| ML-DSA-44 | 493 µs | 135 µs |
| ML-DSA-65 | 774 µs | 214 µs |
| ML-DSA-87 | 901 µs | 349 µs |

Absolute times depend on the machine. The fastest and slowest round for each figure are in [`results/measure.txt`](results/measure.txt).

## Reproduce

The sizes, JWTs, timings and TLS handshakes need only Go 1.27 or later:

```bash
go run ./cmd/measure
```

The cookie, header and database tests also need Node, Docker with a `postgres:16-alpine` image, and a headless Chromium:

```bash
CHROME=/path/to/chrome-headless-shell ./limits/run.sh
```

That script rewrites every file in `results/`.

## How each number is produced

| Result | Code | Method |
| --- | --- | --- |
| Key, signature and JWT sizes | [`cmd/measure`](cmd/measure/main.go) | Generates a key per algorithm, signs one JWT, verifies it, prints lengths |
| TLS handshake | [`cmd/measure`](cmd/measure/main.go) | Builds a three-level chain per key type, counts bytes on a loopback TCP connection. ClientHello is the first TLS record the client writes, record header included |
| Cookie | [`cmd/cookieserver`](cmd/cookieserver/main.go) | Sets each JWT and five padded values as cookies, then reports which cookies the browser sends on its next request |
| Headers | [`limits/node_headers.mjs`](limits/node_headers.mjs) | Sends requests with one to five tokens to a default `http.createServer` |
| Database | [`limits/postgres.sql`](limits/postgres.sql) | Three inserts into a `VARCHAR(512)` column |
| Room for claims | [`limits/claims_room.py`](limits/claims_room.py) | Arithmetic on the generated tokens |
| Cookie boundary | [`cmd/measure`](cmd/measure/main.go) | Binary search over a padded `groups` claim for the largest token that fits, plus the next size up |
| Login round trip | [`cmd/cookieserver`](cmd/cookieserver/main.go) | `/login/<token>` sets a `session` cookie and redirects to `/app/<token>`, which redirects back when the cookie is missing; counters at `/stats` |
| Header budget | [`limits/node_budget.mjs`](limits/node_budget.mjs) | Token combinations, same-length filler, browser headers and HTTP/2 against Node's default servers |

## Limits

- One browser, one HTTP server and one database were tested. Proxies and gateways (nginx, Apache, Envoy, cloud load balancers), MySQL and SQL Server were not.
- Handshakes run over loopback, which shows byte counts and CPU cost and hides round trips, packet loss and fragmentation.
- The ML-DSA certificate chains are generated for the test. They show sizes; they are not certificates a public certificate authority issues.
- The cookie test uses `HttpOnly` cookies and reads what the browser sends back. It does not inspect the browser's developer tools.
- The JWT has 336 bytes of claims. A token with more claims is larger by the size of those claims plus a third.
- Timings come from one machine.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a problem privately, see [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE)
