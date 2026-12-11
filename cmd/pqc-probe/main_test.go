package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func startLocalServer(t *testing.T, curves []tls.CurveID, minVer, maxVer uint16) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:       minVer,
		MaxVersion:       maxVer,
		CurvePreferences: curves,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestCLIFailOnClassicalAndFileInput(t *testing.T) {
	pqcAddr := startLocalServer(t, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
	clsAddr := startLocalServer(t, []tls.CurveID{tls.X25519}, tls.VersionTLS13, tls.VersionTLS13)

	// 1. PQC_READY server with --fail-on-classical -> exit 0
	var out, errBuf bytes.Buffer
	code := run([]string{"scan", pqcAddr, "--insecure", "--fail-on-classical", "--format", "json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("PQC server with --fail-on-classical: code=%d stderr=%s", code, errBuf.String())
	}

	// 2. CLASSICAL_ONLY server with --fail-on-classical -> exit 1
	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", clsAddr, "--insecure", "--fail-on-classical"}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "GATE FAIL") {
		t.Fatalf("classical server with --fail-on-classical: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "CLASSICAL_ONLY") {
		t.Fatalf("expected full report written even when gate fails, got:\n%s", out.String())
	}

	// 3. --file targets.txt + --format sarif
	tf := filepath.Join(t.TempDir(), "targets.txt")
	content := "# test targets\n\n" + pqcAddr + "\n" + clsAddr + " # classical\n"
	if err := os.WriteFile(tf, []byte(content), 0o600); err != nil {
		t.Fatalf("write targets file: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", "--file", tf, "--insecure", "--format", "sarif"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("scan --file sarif: code=%d stderr=%s", code, errBuf.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF CLI output: err=%v", err)
	}
}
