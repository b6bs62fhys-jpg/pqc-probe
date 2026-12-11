//go:build go1.25

package probe

import "crypto/tls"

// connectionCurveID returns the negotiated key-exchange CurveID exposed by Go 1.25+.
func connectionCurveID(state tls.ConnectionState) (tls.CurveID, bool) {
	return state.CurveID, true
}
