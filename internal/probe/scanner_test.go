package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1", Organization: []string{"pqc-probe-test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func startTLSServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestScanPQCReadyServer(t *testing.T) {
	cert, pool := generateTestCert(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"h2", "http/1.1"},
	})

	addr := srv.Listener.Addr().String()
	res := ScanTarget(context.Background(), addr, Options{
		Timeout: 3 * time.Second,
		RootCAs: pool,
	})

	if res.Status != StatusPQCReady {
		t.Fatalf("status = %s (err=%q, kex=%q), want %s", res.Status, res.Error, res.KeyExchange, StatusPQCReady)
	}
	if !res.PQCEnabled || !res.PQCSupported {
		t.Fatalf("expected PQCEnabled & PQCSupported true, got %+v", res)
	}
	if res.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("key exchange = %q, want X25519MLKEM768", res.KeyExchange)
	}
	if res.TLSVersion != "TLS 1.3" {
		t.Fatalf("tls version = %q, want TLS 1.3", res.TLSVersion)
	}
	if res.AcceptsLegacyTLS {
		t.Fatal("expected AcceptsLegacyTLS == false")
	}
	if !res.CertValid || res.Certificate == nil || res.Certificate.Expired || res.Certificate.DaysRemaining < 28 {
		t.Fatalf("unexpected certificate info: valid=%v cert=%+v", res.CertValid, res.Certificate)
	}
	if res.ALPN != "h2" {
		t.Fatalf("alpn = %q, want h2", res.ALPN)
	}
	if got := NonPQCReachable([]Result{res}); len(got) != 0 {
		t.Fatalf("expected 0 NonPQCReachable, got %d", len(got))
	}
}

func TestScanClassicalOnlyServer(t *testing.T) {
	cert, pool := generateTestCert(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"http/1.1"},
	})

	res := ScanTarget(context.Background(), srv.Listener.Addr().String(), Options{
		Timeout: 3 * time.Second,
		RootCAs: pool,
	})

	if res.Status != StatusClassicalOnly {
		t.Fatalf("status = %s (err=%q, kex=%q), want %s", res.Status, res.Error, res.KeyExchange, StatusClassicalOnly)
	}
	if res.PQCEnabled || res.PQCSupported {
		t.Fatalf("expected PQC disabled on X25519-only server, got %+v", res)
	}
	if res.TLSVersion != "TLS 1.3" {
		t.Fatalf("tls version = %q, want TLS 1.3", res.TLSVersion)
	}
	if got := NonPQCReachable([]Result{res}); len(got) != 1 {
		t.Fatalf("expected 1 NonPQCReachable, got %d", len(got))
	}
}

func TestScanLegacyWeakServers(t *testing.T) {
	cert, pool := generateTestCert(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))

	// 1. TLS 1.2 only server -> LEGACY_WEAK
	srv12 := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	res12 := ScanTarget(context.Background(), srv12.Listener.Addr().String(), Options{
		Timeout: 3 * time.Second,
		RootCAs: pool,
	})
	if res12.Status != StatusLegacyWeak || res12.TLSVersion != "TLS 1.2" || res12.PQCEnabled {
		t.Fatalf("TLS 1.2 server: got status=%s ver=%q pqc=%v, want LEGACY_WEAK/TLS 1.2/false",
			res12.Status, res12.TLSVersion, res12.PQCEnabled)
	}

	// 2. Server still accepting TLS 1.0/1.1 -> AcceptsLegacyTLS == true & LEGACY_WEAK
	srv10 := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
	})
	res10 := ScanTarget(context.Background(), srv10.Listener.Addr().String(), Options{
		Timeout: 3 * time.Second,
		RootCAs: pool,
	})
	if !res10.AcceptsLegacyTLS || res10.Status != StatusLegacyWeak {
		t.Fatalf("TLS 1.0/1.1 server: got acceptsLegacy=%v status=%s, want true/LEGACY_WEAK",
			res10.AcceptsLegacyTLS, res10.Status)
	}
}

func TestScanExpiredCertAndUnreachable(t *testing.T) {
	// 1. Expired certificate server
	expiredCert, pool := generateTestCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	srvExp := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{expiredCert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	addrExp := srvExp.Listener.Addr().String()

	// Strict mode: fails cleanly with UNREACHABLE and exposes expired cert metadata
	resStrict := ScanTarget(context.Background(), addrExp, Options{Timeout: 3 * time.Second, RootCAs: pool})
	if resStrict.Status != StatusUnreachable || resStrict.CertValid || resStrict.Error == "" {
		t.Fatalf("expired cert strict: got %+v", resStrict)
	}
	if resStrict.Certificate == nil || !resStrict.Certificate.Expired {
		t.Fatalf("expected expired certificate metadata, got %+v", resStrict.Certificate)
	}

	// Insecure mode: still completes handshake and warns about expired certificate
	resInsecure := ScanTarget(context.Background(), addrExp, Options{Timeout: 3 * time.Second, Insecure: true})
	if resInsecure.Status != StatusPQCReady || resInsecure.Certificate == nil || !resInsecure.Certificate.Expired {
		t.Fatalf("expired cert insecure: got %+v", resInsecure)
	}
	if !strings.Contains(resInsecure.Recommendation, "expired") {
		t.Fatalf("expected expired warning in recommendation, got %q", resInsecure.Recommendation)
	}

	// 2. Unreachable port (allocate and immediately close a local listener)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	resDead := ScanTarget(context.Background(), closedAddr, Options{Timeout: 2 * time.Second})
	if resDead.Status != StatusUnreachable || resDead.Error == "" {
		t.Fatalf("unreachable port: got %+v", resDead)
	}
}

func TestScanTargetsConcurrency20Servers(t *testing.T) {
	cert, pool := generateTestCert(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))

	const total = 20
	targets := make([]string, total)
	wantStatuses := make([]Status, total)

	for i := 0; i < total; i++ {
		var cfg *tls.Config
		switch {
		case i < 10:
			cfg = &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}
			wantStatuses[i] = StatusPQCReady
		case i < 16:
			cfg = &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
			}
			wantStatuses[i] = StatusClassicalOnly
		default:
			cfg = &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
			}
			wantStatuses[i] = StatusLegacyWeak
		}
		srv := startTLSServer(t, cfg)
		targets[i] = srv.Listener.Addr().String()
	}

	results := ScanTargets(context.Background(), targets, Options{
		Timeout:     5 * time.Second,
		Concurrency: 10,
		RootCAs:     pool,
	})

	if len(results) != total {
		t.Fatalf("got %d results, want %d", len(results), total)
	}
	for i, r := range results {
		if r.Target != targets[i] {
			t.Fatalf("result[%d] target=%q, want %q (order not preserved)", i, r.Target, targets[i])
		}
		if r.Status != wantStatuses[i] {
			t.Fatalf("result[%d] status=%s (err=%q), want %s", i, r.Status, r.Error, wantStatuses[i])
		}
	}

	s := ComputeSummary(results)
	if s.PQCReady != 10 || s.ClassicalOnly != 6 || s.LegacyWeak != 4 || s.Unreachable != 0 {
		t.Fatalf("unexpected summary: %+v", s)
	}
}

func TestTargetParsingAndOutputFormats(t *testing.T) {
	addr, sni, err := NormalizeTarget("example.com")
	if err != nil || addr != "example.com:443" || sni != "example.com" {
		t.Fatalf("NormalizeTarget(example.com) = (%q, %q, %v)", addr, sni, err)
	}
	addr, sni, err = NormalizeTarget("https://api.example.com:8443/health")
	if err != nil || addr != "api.example.com:8443" || sni != "api.example.com" {
		t.Fatalf("NormalizeTarget(url) = (%q, %q, %v)", addr, sni, err)
	}

	targets, err := ParseTargetsReader(strings.NewReader("# comment\n\nexample.com\napi.example.com:8443 # inline\nexample.com\n"))
	if err != nil || len(targets) != 2 || targets[0] != "example.com" || targets[1] != "api.example.com:8443" {
		t.Fatalf("ParseTargetsReader = (%v, %v)", targets, err)
	}

	sample := []Result{
		{Target: "pqc.local:443", Address: "127.0.0.1:443", Status: StatusPQCReady, PQCEnabled: true, TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", CipherSuite: "TLS_AES_128_GCM_SHA256"},
		{Target: "old.local:443", Address: "127.0.0.1:444", Status: StatusClassicalOnly, TLSVersion: "TLS 1.3", KeyExchange: "X25519", Recommendation: "Enable X25519MLKEM768"},
		{Target: "weak.local:443", Address: "127.0.0.1:445", Status: StatusLegacyWeak, TLSVersion: "TLS 1.2", Recommendation: "Upgrade to TLS 1.3"},
	}

	// Text format
	var txt bytes.Buffer
	if err := WriteOutput(&txt, "text", "0.1.0", sample); err != nil {
		t.Fatalf("WriteOutput(text): %v", err)
	}
	if !strings.Contains(txt.String(), "PQC_READY") || !strings.Contains(txt.String(), "CLASSICAL_ONLY") {
		t.Fatalf("unexpected text output:\n%s", txt.String())
	}

	// JSON format
	var js bytes.Buffer
	if err := WriteOutput(&js, "json", "0.1.0", sample); err != nil {
		t.Fatalf("WriteOutput(json): %v", err)
	}
	var rep JSONReport
	if err := json.Unmarshal(js.Bytes(), &rep); err != nil || rep.Summary.Total != 3 || rep.Summary.PQCReady != 1 {
		t.Fatalf("invalid JSON report: err=%v rep=%+v", err, rep)
	}

	// SARIF 2.1.0 format (only non-PQC_READY targets emit alerts -> 2 results)
	var sf bytes.Buffer
	if err := WriteOutput(&sf, "sarif", "0.1.0", sample); err != nil {
		t.Fatalf("WriteOutput(sarif): %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" || doc["$schema"] != SARIFSchema {
		t.Fatalf("unexpected SARIF header: %v %v", doc["version"], doc["$schema"])
	}
	runs := doc["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 SARIF findings (excluding PQC_READY), got %d", len(results))
	}
}
