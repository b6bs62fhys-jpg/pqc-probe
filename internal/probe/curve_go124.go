//go:build !go1.25

package probe

import "crypto/tls"

// connectionCurveID falls back cleanly on Go 1.24 where ConnectionState.CurveID
// is not yet exported; scanner.go confirms X25519MLKEM768 via a dedicated strict probe.
func connectionCurveID(_ tls.ConnectionState) (tls.CurveID, bool) {
	return 0, false
}
