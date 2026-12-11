// Package probe implements a pure-Go Post-Quantum TLS scanner using crypto/tls.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Status represents the Post-Quantum TLS readiness classification of an endpoint.
type Status string

const (
	StatusPQCReady      Status = "PQC_READY"
	StatusClassicalOnly Status = "CLASSICAL_ONLY"
	StatusLegacyWeak    Status = "LEGACY_WEAK"
	StatusUnreachable   Status = "UNREACHABLE"

	// Standard IANA NamedGroup IDs for NIST ML-KEM hybrids (RFC / IETF drafts).
	curveSecP256r1MLKEM768  tls.CurveID = 4587
	curveX25519MLKEM768     tls.CurveID = tls.X25519MLKEM768 // 4588
	curveSecP384r1MLKEM1024 tls.CurveID = 4589
)

// Options configures TLS probing behavior.
type Options struct {
	Timeout     time.Duration
	Concurrency int
	Insecure    bool
	RootCAs     *x509.CertPool // optional custom trust store (useful in tests & private PKIs)
}

func (o Options) normalized() Options {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 10
	}
	return o
}

// CertInfo summarizes the peer leaf certificate presented during the handshake.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	Expired            bool      `json:"expired"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
}

// Result holds the structured TLS and PQC readiness analysis for a single target.
type Result struct {
	Target           string    `json:"target"`
	Address          string    `json:"address"`
	Status           Status    `json:"status"`
	PQCEnabled       bool      `json:"pqc_enabled"`
	PQCSupported     bool      `json:"pqc_supported"`
	TLSVersion       string    `json:"tls_version,omitempty"`
	CipherSuite      string    `json:"cipher_suite,omitempty"`
	KeyExchange      string    `json:"key_exchange,omitempty"`
	CurveID          uint16    `json:"curve_id,omitempty"`
	ALPN             string    `json:"alpn,omitempty"`
	AcceptsLegacyTLS bool      `json:"accepts_legacy_tls"`
	LegacyTLSVersion string    `json:"legacy_tls_version,omitempty"`
	CertValid        bool      `json:"cert_valid"`
	CertError        string    `json:"cert_error,omitempty"`
	Certificate      *CertInfo `json:"certificate,omitempty"`
	Recommendation   string    `json:"recommendation"`
	Error            string    `json:"error,omitempty"`
	DurationMS       int64     `json:"duration_ms"`
}

// IsHybridPQC reports whether id is a recognized hybrid Post-Quantum ML-KEM group.
func IsHybridPQC(id tls.CurveID) bool {
	switch id {
	case curveX25519MLKEM768, curveSecP256r1MLKEM768, curveSecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// CurveName returns a human-readable IANA name for a tls.CurveID.
func CurveName(id tls.CurveID) string {
	switch id {
	case 0:
		return "RSA-KeyExchange/None"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.X25519:
		return "X25519"
	case curveX25519MLKEM768:
		return "X25519MLKEM768"
	case curveSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case curveSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	default:
		return fmt.Sprintf("CurveID(0x%04x)", uint16(id))
	}
}

// NormalizeTarget parses a host or host:port specification, defaulting to port 443.
func NormalizeTarget(raw string) (addr, serverName string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("empty target")
	}
	for _, prefix := range []string{"https://", "http://", "tls://"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return "", "", fmt.Errorf("invalid target %q", raw)
	}

	host, port, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		// Handle bare IPv6 literal (e.g. "::1") or bare hostname without port.
		bare := strings.Trim(s, "[]")
		if bare == "" {
			return "", "", fmt.Errorf("invalid target %q", raw)
		}
		return net.JoinHostPort(bare, "443"), bare, nil
	}
	if host == "" || port == "" {
		return "", "", fmt.Errorf("invalid target %q", raw)
	}
	return net.JoinHostPort(host, port), host, nil
}

// ParseTargetsReader reads target host[:port] entries line-by-line, ignoring blank lines and '#' comments.
func ParseTargetsReader(r io.Reader) ([]string, error) {
	var targets []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		targets = append(targets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

// LoadTargetsFile reads target host[:port] entries from a file.
func LoadTargetsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open targets file %s: %w", path, err)
	}
	defer f.Close()
	return ParseTargetsReader(f)
}

// ScanTargets probes multiple targets concurrently using a bounded worker pool,
// preserving the original input order in the returned slice.
func ScanTargets(ctx context.Context, targets []string, opts Options) []Result {
	opts = opts.normalized()
	results := make([]Result, len(targets))
	if len(targets) == 0 {
		return results
	}

	workers := opts.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = ScanTarget(ctx, targets[idx], opts)
			}
		}()
	}
	wg.Wait()
	return results
}

// ScanTarget performs a full Post-Quantum TLS inspection against a single host[:port].
func ScanTarget(ctx context.Context, target string, opts Options) Result {
	opts = opts.normalized()
	start := time.Now()
	res := Result{Target: target}
	defer func() {
		res.DurationMS = time.Since(start).Milliseconds()
	}()

	addr, serverName, err := NormalizeTarget(target)
	if err != nil {
		res.Status = StatusUnreachable
		res.Error = err.Error()
		res.Recommendation = "Fix target syntax (expected host or host:port)."
		return res
	}
	res.Address = addr

	// 1. Primary TLS handshake offering X25519MLKEM768 first + classical fallbacks.
	primaryCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: opts.Insecure,
		RootCAs:            opts.RootCAs,
	}

	state, err := dialTLS(ctx, addr, primaryCfg, opts.Timeout)
	if err != nil {
		// If certificate validation failed, extract leaf certificate metadata without crashing.
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			res.CertValid = false
			res.CertError = certErr.Err.Error()
			if len(certErr.UnverifiedCertificates) > 0 {
				res.Certificate = extractCertInfo(certErr.UnverifiedCertificates[0], time.Now())
			}
		}
		res.Status = StatusUnreachable
		res.Error = err.Error()
		res.Recommendation = buildUnreachableRecommendation(&res)
		return res
	}

	res.TLSVersion = tls.VersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.ALPN = state.NegotiatedProtocol

	if len(state.PeerCertificates) > 0 {
		ci := extractCertInfo(state.PeerCertificates[0], time.Now())
		res.Certificate = ci
		res.CertValid = !opts.Insecure && !ci.Expired
		if ci.Expired {
			res.CertValid = false
			res.CertError = fmt.Sprintf("certificate expired on %s", ci.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	// 2. Determine exact negotiated key exchange / PQC hybrid support.
	if cid, supported := connectionCurveID(state); supported {
		res.CurveID = uint16(cid)
		res.KeyExchange = CurveName(cid)
		if IsHybridPQC(cid) {
			res.PQCEnabled = true
			res.PQCSupported = true
		}
	}

	// If TLS 1.3 succeeded without negotiating PQC (or on Go 1.24 without ConnectionState.CurveID),
	// run a strict X25519MLKEM768-only handshake to verify server support conclusively.
	if state.Version == tls.VersionTLS13 && !res.PQCEnabled {
		strictCfg := &tls.Config{
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: opts.Insecure,
			RootCAs:            opts.RootCAs,
		}
		if pqcState, pqcErr := dialTLS(ctx, addr, strictCfg, opts.Timeout); pqcErr == nil {
			res.PQCSupported = true
			// On Go 1.24 (where CurveID wasn't exposed on primary), strict handshake proves X25519MLKEM768.
			if _, hasCurveID := connectionCurveID(pqcState); !hasCurveID {
				res.PQCEnabled = true
				res.CurveID = uint16(tls.X25519MLKEM768)
				res.KeyExchange = CurveName(tls.X25519MLKEM768)
			}
		} else if res.KeyExchange == "" {
			res.KeyExchange = "classical"
		}
	}

	// 3. Probe whether deprecated TLS 1.0 / TLS 1.1 is still accepted.
	legacyCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		InsecureSkipVerify: true,
	}
	if legacyState, legacyErr := dialTLS(ctx, addr, legacyCfg, opts.Timeout); legacyErr == nil {
		res.AcceptsLegacyTLS = true
		res.LegacyTLSVersion = tls.VersionName(legacyState.Version)
	}

	// 4. Classify PQC readiness and generate actionable recommendation.
	classifyResult(&res, state.Version)
	return res
}

func dialTLS(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, errors.New("unexpected non-TLS connection")
	}
	return tlsConn.ConnectionState(), nil
}

func extractCertInfo(cert *x509.Certificate, now time.Time) *CertInfo {
	days := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24.0))
	return &CertInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		NotAfter:           cert.NotAfter.UTC(),
		DaysRemaining:      days,
		Expired:            now.After(cert.NotAfter),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
	}
}

func classifyResult(res *Result, tlsVer uint16) {
	switch {
	case tlsVer < tls.VersionTLS13 || res.AcceptsLegacyTLS:
		res.Status = StatusLegacyWeak
		if res.AcceptsLegacyTLS {
			res.Recommendation = fmt.Sprintf("Disable deprecated %s, enforce TLS 1.3 minimum, and enable hybrid PQC (X25519MLKEM768) via OpenSSL 3.5+, BoringSSL, Nginx, or Cloudflare.", res.LegacyTLSVersion)
		} else {
			res.Recommendation = fmt.Sprintf("Endpoint negotiated %s (no TLS 1.3). Upgrade to TLS 1.3 and enable hybrid PQC key exchange (X25519MLKEM768) via OpenSSL 3.5+, BoringSSL, Nginx, or CDN edge termination.", res.TLSVersion)
		}
	case res.PQCEnabled:
		res.Status = StatusPQCReady
		res.Recommendation = fmt.Sprintf("Hybrid PQC key exchange (%s) is active over TLS 1.3. Keep TLS 1.0/1.1 disabled and plan for PQC certificates (ML-DSA) as CA support matures.", res.KeyExchange)
	default:
		res.Status = StatusClassicalOnly
		if res.PQCSupported {
			res.Recommendation = fmt.Sprintf("Server supports X25519MLKEM768 but prioritized classical %s. Reorder server TLS 1.3 group preferences to prioritize X25519MLKEM768.", res.KeyExchange)
		} else {
			res.Recommendation = fmt.Sprintf("TLS 1.3 is active, but key exchange is classical-only (%s). Enable X25519MLKEM768 via OpenSSL 3.5+, BoringSSL, Go 1.24+, Nginx/HAProxy, or Cloudflare PQC.", res.KeyExchange)
		}
	}

	if res.Certificate != nil && res.Certificate.Expired {
		res.Recommendation += " URGENT: Server certificate is expired — renew immediately."
	}
}

func buildUnreachableRecommendation(res *Result) string {
	if res.Certificate != nil && res.Certificate.Expired {
		return fmt.Sprintf("Certificate expired on %s (%d days ago). Renew the server certificate and re-scan.", res.Certificate.NotAfter.Format("2006-01-02"), -res.Certificate.DaysRemaining)
	}
	if res.CertError != "" {
		return "TLS certificate verification failed (check trust chain/hostname, or pass --insecure for internal self-signed test servers)."
	}
	return "Verify network reachability, firewall rules, DNS resolution, and target port."
}
