# py-api-security-probe

A small, dependency-free **Python CLI** that audits an HTTP(S) endpoint for:

- missing or weak **security headers**
- common **misconfigurations** (banner leakage, cookie flags, permissive CORS,
  directory listing)
- **rate-limiting behaviour** under a short, bounded request burst
- **TLS** certificate / protocol details
- *(optional)* a handful of commonly **exposed sensitive paths**
  (`/.env`, `/.git/HEAD`, `/server-status`, `/actuator/env`, `security.txt`)

It writes a human-readable report (with an optional heuristic hardening score)
or machine-readable JSON — and uses **only the Python 3 standard library**.

> **Authorised testing only.** Run this against your own endpoints or systems
> you have explicit written permission to test. The tool sends one base
> request, one short burst of at most 20 requests by default, and no
> credentials or destructive payloads. See [Responsible use](#responsible-use).

---

## Quick start

```bash
python3 probe.py https://example.com
```

No installation is required (Python 3.8+). `requirements.txt` is intentionally
empty of third-party packages.

### Common options

| Option | Description |
|---|---|
| `--json` | Print the full report as JSON (ideal for CI or piping to `jq`) |
| `-o FILE` | Also write the report to `FILE` |
| `--timeout SECONDS` | Per-request timeout (default `10`) |
| `--no-rate-limit` | Skip the rate-limit burst test |
| `--rate-limit-count N` | Requests in the burst (default `20`) |
| `--rate-limit-workers N` | Concurrent requests in the burst (default `4`) |
| `--check-paths` | Also probe commonly exposed paths *(authorised targets only)* |
| `--insecure` | Do not verify TLS certificates (certificate issues are still reported) |
| `--no-color` | Disable ANSI colours (auto-off when output is piped) |
| `-V, --version` | Show version |

### Examples

```bash
# Full scan of your staging API (headers + misconfigurations + burst + TLS)
python3 probe.py https://staging.api.example.com

# Deeper burst, check for exposed files, save JSON
python3 probe.py https://staging.api.example.com \
  --rate-limit-count 30 --rate-limit-workers 6 \
  --check-paths --json -o report.json

# Scan several endpoints at once
python3 probe.py https://api.example.com https://admin.example.com --no-rate-limit
```

## Sample output

See [`sample_output.txt`](sample_output.txt) for a complete run against
`https://example.com`. Excerpt:

```text
  SECURITY HEADERS  (0/8 present)
  ------------------------------------------------------------------------
   [!!]  Strict-Transport-Security      missing  -> Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.
   [!!]  Content-Security-Policy        missing  -> Add a restrictive Content-Security-Policy (start with default-src 'self').
   [ -- ] X-XSS-Protection               not set (deprecated header)

  RATE-LIMIT BURST
  ------------------------------------------------------------------------
  Requests     : 20 GET requests, 4 concurrent, finished in 0.18s
  Status codes : 200 x 20
  Latency      : avg 33.7 ms  |  max 35.8 ms
  Throttling   : NOT OBSERVED during this burst

  FINDINGS  (Hardening score: 48/100)
  ------------------------------------------------------------------------
  [HIGH  ] Missing security header: Strict-Transport-Security
           The response did not include the Strict-Transport-Security header.
           Fix: Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.
```

## What is checked

### Security headers

| Header | Severity if missing | Extra validation |
|---|---|---|
| `Strict-Transport-Security` | High | `max-age` must be ≥ 180 days |
| `Content-Security-Policy` | Medium | Flags `'unsafe-inline'` / `'unsafe-eval'` |
| `X-Content-Type-Options` | Medium | Must equal `nosniff` |
| `X-Frame-Options` | Medium | Must be `DENY` or `SAMEORIGIN` |
| `Referrer-Policy` | Low | Must be a recognised policy value |
| `Permissions-Policy` | Low | Presence |
| `Cross-Origin-Opener-Policy` | Low | Presence |
| `X-XSS-Protection` | *(none — deprecated)* | `0` expected |

### Misconfigurations

- plain **HTTP** (no TLS)
- **server banner version** disclosure (`Server: nginx/1.18.0`)
- technology headers (`X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`)
- **cookie flags** — missing `Secure`, `HttpOnly`, `SameSite`
- **CORS** — arbitrary `Origin` reflected, especially with
  `Access-Control-Allow-Credentials: true`, or wildcard `*`
- **directory listing** (`<title>Index of /`)
- *(with `--check-paths`)* exposed `/.env`, `/.git/HEAD`, `/server-status`,
  `/actuator/env`; presence of `/.well-known/security.txt`

### Rate limiting

Sends a short burst of `GET` requests (default 20, 4 concurrent) to the target
URL and reports:

- status-code distribution (`200`, `429`, `403`, `503`, errors)
- index of the first `429`
- `Retry-After` and any `X-RateLimit-*` / `RateLimit-*` headers
- average and maximum latency

A `429` proves throttling is active on that endpoint. No `429` during a small
burst is only a signal — many rate limits apply to specific routes (login,
OTP, password reset) or authenticated sessions, so test those explicitly.

### TLS

For `https://` targets the tool reports the negotiated protocol and cipher,
certificate expiry (days) and subject CN, and flags certificates that are
expired, expiring within 30 days, or using a legacy protocol (< TLS 1.2).

### Hardening score

A quick heuristic: starts at `100` and subtracts `15` per High, `7` per
Medium and `3` per Low finding (floor `0`). It is meant as a one-glance
indicator, **not** a formal audit or compliance rating.

## JSON output

`--json` emits stable, pretty-printed JSON (`tool`, `target`, `scanned_at`,
`status_code`, `tls`, `headers`, `findings`, `rate_limit`, `score`). The
`findings` array is sorted by severity and ready for CI checks, e.g.:

```bash
python3 probe.py https://staging.example.com --json | jq '.findings[] | select(.severity=="high") | .title'
```

## Project layout

```text
py-api-security-probe/
├── probe.py            # the CLI (stdlib only)
├── README.md
├── requirements.txt    # no third-party dependencies
├── sample_output.txt   # real run against https://example.com
└── LICENSE             # MIT
```

## Responsible use

- Use only on systems you own or have **written authorisation** to test.
- The default request volume is small and bounded; do not raise
  `--rate-limit-count`/`--rate-limit-workers` against production services.
- `--check-paths` sends one request per path in the list above; treat it like
  any active scan and keep it within the agreed scope.
- The tool does not exploit anything, does not send credentials and does not
  store response bodies.
- Findings are heuristics; verify each one manually before reporting it.

## Author

**Arman** — Security Researcher & Python/C++ Developer

## License

[MIT](LICENSE)
