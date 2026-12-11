# pqc-probe

A fast, zero-dependency, pure-Go (`>= 1.24`, `CGO_ENABLED=0`) **Post-Quantum TLS readiness scanner** for web servers, APIs, and internal infrastructure endpoints.

`pqc-probe` performs real TLS handshakes using Go's standard library `crypto/tls` (`tls.X25519MLKEM768`) to verify whether target endpoints actually negotiate hybrid Post-Quantum key exchange (`X25519MLKEM768`) or fall back to classical curves (`X25519`, `P-256`) or legacy TLS versions (`TLS 1.2`, `TLS 1.0/1.1`).

---

## Features
- **Zero external dependencies / zero CGO:** 100% Go standard library (`crypto/tls`, `crypto/x509`, `net`).
- **True hybrid PQC handshake verification:** Offers `X25519MLKEM768` alongside classical fallbacks, reads the negotiated `ConnectionState().CurveID` (Go 1.25+, with strict `X25519MLKEM768`-only fallback on Go 1.24), and distinguishes `PQC_READY`, `CLASSICAL_ONLY`, `LEGACY_WEAK`, and `UNREACHABLE`.
- **Protocol & certificate telemetry:** Captures TLS version, cipher suite, key exchange group, ALPN (`h2`/`http/1.1`), leaf certificate details (`Subject`, `Issuer`, `NotAfter`, remaining days, signature algorithm), and deprecated TLS 1.0/1.1 acceptance.
- **Fast bounded parallelism:** Scans large target lists concurrently (`--concurrency`, `--timeout`) while preserving deterministic output ordering.
- **CI/CD & Security-Tab ready:** Outputs human-readable tables (`--format text`), structured JSON (`--format json`), and OASIS **SARIF 2.1.0** (`--format sarif`), plus `--fail-on-classical` deployment gating.

---

## Build & Test

Requires Go `>= 1.24` (Go `>= 1.25` recommended for direct `ConnectionState.CurveID` reporting of all negotiated curves).

```bash
# Pure-Go static binary (zero CGO)
CGO_ENABLED=0 go build -trimpath -o pqc-probe ./cmd/pqc-probe

# Run test suite with race detector (uses local httptest servers, no internet required)
go test -race -v ./...
```

---

## Usage & Example Output

```bash
# Scan one or more targets (default port: 443)
./pqc-probe scan example.com api.example.com:8443

# Scan from a target list (ignores blank lines and # comments)
./pqc-probe scan --file targets.txt --concurrency 20 --timeout 5s

# Scan internal self-signed test endpoints in JSON or SARIF 2.1.0
./pqc-probe scan 127.0.0.1:8443 --insecure --format json
./pqc-probe scan --file targets.txt --format sarif > pqc-probe.sarif

# Show version
./pqc-probe version
```

### Example Table Output (`--format text`)
```text
TARGET                STATUS          TLS      KEY EXCHANGE    CIPHER                  ALPN      CERT EXPIRY          LEGACY TLS
------                ------          ---      ------------    ------                  ----      -----------          ----------
edge.example.com:443  PQC_READY       TLS 1.3  X25519MLKEM768  TLS_AES_128_GCM_SHA256  h2        84d (2027-03-05)     no
api.example.com:8443  CLASSICAL_ONLY  TLS 1.3  X25519          TLS_AES_128_GCM_SHA256  http/1.1  42d (2027-01-22)     no
old.example.com:443   LEGACY_WEAK     TLS 1.2  X25519          TLS_ECDHE_...           -         12d (2026-12-23)     YES (TLS 1.1)

Summary: 3 target(s) | PQC_READY: 1 | CLASSICAL_ONLY: 1 | LEGACY_WEAK: 1 | UNREACHABLE: 0

Findings & Recommendations:
  - [CLASSICAL_ONLY] api.example.com:8443: TLS 1.3 is active, but key exchange is classical-only (X25519). Enable X25519MLKEM768 via OpenSSL 3.5+, BoringSSL, Go 1.24+, Nginx/HAProxy, or Cloudflare PQC.
  - [LEGACY_WEAK] old.example.com:443: Disable deprecated TLS 1.1, enforce TLS 1.3 minimum, and enable hybrid PQC (X25519MLKEM768) via OpenSSL 3.5+, BoringSSL, Nginx, or Cloudflare.
```

---

## CI/CD Deployment Gate (`--fail-on-classical`)

Use `--fail-on-classical` in GitHub Actions to block releases or flag endpoints in the GitHub Security tab when any reachable endpoint lacks `X25519MLKEM768`:

```yaml
- name: Scan production TLS endpoints for PQC readiness
  run: |
    ./pqc-probe scan --file endpoints.txt --format sarif --fail-on-classical > pqc-probe.sarif
  continue-on-error: false

- name: Upload SARIF to GitHub Security tab
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqc-probe.sarif
```

- Exits **`0`** when all reachable targets negotiate hybrid PQC (`PQC_READY`).
- Exits **`1`** when at least one reachable target is `CLASSICAL_ONLY` or `LEGACY_WEAK` (the full `text`/`json`/`sarif` report is always written to `stdout` first).

---

## Threat Model & Scope

### What `pqc-probe` Assesses
- **Harvest Now, Decrypt Later (HNDL) exposure on TLS key exchange:** Detects whether live TLS endpoints protect session keys with hybrid `X25519MLKEM768` (combining classical X25519 with NIST FIPS 203 ML-KEM-768) so recorded network captures cannot be retroactively decrypted by a future cryptographically relevant quantum computer.
- **Protocol downgrade exposure:** Explicitly tests whether endpoints still accept deprecated `TLS 1.0` or `TLS 1.1` connections or fail to offer `TLS 1.3`.
- **Certificate hygiene:** Reports leaf certificate expiration and signature algorithm (e.g. `ECDSA-SHA256`, `SHA256-RSA`) without crashing on expired or untrusted certificates.

### Limitations / Out of Scope
- **Certificate signatures are still classical today:** `PQC_READY` verifies hybrid Post-Quantum **key exchange** (protecting confidentiality against HNDL). Quantum-resistant X.509 certificate authentication (e.g. `ML-DSA`) is not yet broadly deployed in public WebPKI.
- **Point-in-time external view:** Results reflect the TLS edge terminator reached over the network (e.g. CDN/load balancer), not internal backend hops behind the terminator.
- **Authorized scanning only:** Only probe infrastructure and endpoints you own or have explicit permission to test.
