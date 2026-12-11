package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"
)

const SARIFSchema = "https://json.schemastore.org/sarif-2.1.0.json"

// Summary aggregates status counts across a scan run.
type Summary struct {
	Total         int `json:"total"`
	PQCReady      int `json:"pqc_ready"`
	ClassicalOnly int `json:"classical_only"`
	LegacyWeak    int `json:"legacy_weak"`
	Unreachable   int `json:"unreachable"`
}

// ComputeSummary tallies results by readiness status.
func ComputeSummary(results []Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case StatusPQCReady:
			s.PQCReady++
		case StatusClassicalOnly:
			s.ClassicalOnly++
		case StatusLegacyWeak:
			s.LegacyWeak++
		default:
			s.Unreachable++
		}
	}
	return s
}

// NonPQCReachable returns all reachable targets that did not negotiate hybrid PQC.
func NonPQCReachable(results []Result) []Result {
	var failing []Result
	for _, r := range results {
		if r.Status != StatusUnreachable && !r.PQCEnabled {
			failing = append(failing, r)
		}
	}
	return failing
}

// JSONReport is the structured envelope emitted by --format json.
type JSONReport struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Timestamp time.Time `json:"timestamp"`
	Summary   Summary   `json:"summary"`
	Results   []Result  `json:"results"`
}

// WriteOutput formats results in "text", "json", or "sarif" format to w.
func WriteOutput(w io.Writer, format, version string, results []Result) error {
	switch format {
	case "text":
		return writeText(w, results)
	case "json":
		return writeJSON(w, version, results)
	case "sarif":
		return writeSARIF(w, version, results)
	default:
		return fmt.Errorf("unsupported output format %q (expected text, json, or sarif)", format)
	}
}

func writeText(w io.Writer, results []Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tSTATUS\tTLS\tKEY EXCHANGE\tCIPHER\tALPN\tCERT EXPIRY\tLEGACY TLS")
	fmt.Fprintln(tw, "------\t------\t---\t------------\t------\t----\t-----------\t----------")

	for _, r := range results {
		tlsVer := dash(r.TLSVersion)
		kex := dash(r.KeyExchange)
		cipher := dash(r.CipherSuite)
		alpn := dash(r.ALPN)
		certExp := "-"
		if r.Certificate != nil {
			if r.Certificate.Expired {
				certExp = fmt.Sprintf("EXPIRED (%dd)", r.Certificate.DaysRemaining)
			} else {
				certExp = fmt.Sprintf("%dd (%s)", r.Certificate.DaysRemaining, r.Certificate.NotAfter.Format("2006-01-02"))
			}
		} else if r.CertError != "" {
			certExp = "INVALID"
		}
		legacy := "no"
		if r.Status == StatusUnreachable {
			legacy = "-"
		} else if r.AcceptsLegacyTLS {
			legacy = "YES (" + r.LegacyTLSVersion + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Target, r.Status, tlsVer, kex, cipher, alpn, certExp, legacy)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	s := ComputeSummary(results)
	fmt.Fprintf(w, "\nSummary: %d target(s) | PQC_READY: %d | CLASSICAL_ONLY: %d | LEGACY_WEAK: %d | UNREACHABLE: %d\n",
		s.Total, s.PQCReady, s.ClassicalOnly, s.LegacyWeak, s.Unreachable)

	hasDetails := false
	for _, r := range results {
		if r.Status == StatusPQCReady && (r.Certificate == nil || !r.Certificate.Expired) {
			continue
		}
		if !hasDetails {
			fmt.Fprintln(w, "\nFindings & Recommendations:")
			hasDetails = true
		}
		if r.Error != "" {
			fmt.Fprintf(w, "  - [%s] %s: %s -> %s\n", r.Status, r.Target, r.Error, r.Recommendation)
		} else {
			fmt.Fprintf(w, "  - [%s] %s: %s\n", r.Status, r.Target, r.Recommendation)
		}
	}
	return nil
}

func writeJSON(w io.Writer, version string, results []Result) error {
	rep := JSONReport{
		Tool:      "pqc-probe",
		Version:   version,
		Timestamp: time.Now().UTC(),
		Summary:   ComputeSummary(results),
		Results:   results,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	Help                 sarifText         `json:"help"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func writeSARIF(w io.Writer, version string, results []Result) error {
	rules := []sarifRule{
		{
			ID:                   "pqc-probe/classical-only",
			Name:                 "ClassicalOnlyTLSKeyExchange",
			ShortDescription:     sarifText{Text: "TLS endpoint lacks hybrid Post-Quantum key exchange (X25519MLKEM768)"},
			FullDescription:      sarifText{Text: "Endpoint supports TLS 1.3 but negotiates only classical elliptic-curve key exchange, leaving recorded traffic vulnerable to Harvest-Now-Decrypt-Later quantum attacks."},
			Help:                 sarifText{Text: "Enable X25519MLKEM768 in OpenSSL 3.5+, BoringSSL, Go 1.24+, Nginx/HAProxy, or your CDN/load balancer."},
			DefaultConfiguration: sarifRuleConfig{Level: "warning"},
			Properties:           map[string]any{"tags": []string{"security", "tls", "pqc", "cryptography"}, "security-severity": "6.5"},
		},
		{
			ID:                   "pqc-probe/legacy-weak",
			Name:                 "LegacyWeakTLSConfiguration",
			ShortDescription:     sarifText{Text: "TLS endpoint uses legacy protocol version (< TLS 1.3 or accepts TLS 1.0/1.1)"},
			FullDescription:      sarifText{Text: "Endpoint either fails to negotiate TLS 1.3 or still accepts deprecated TLS 1.0/1.1 connections."},
			Help:                 sarifText{Text: "Disable TLS 1.0/1.1, enable TLS 1.3, and activate hybrid PQC key exchange (X25519MLKEM768)."},
			DefaultConfiguration: sarifRuleConfig{Level: "error"},
			Properties:           map[string]any{"tags": []string{"security", "tls", "deprecated", "pqc"}, "security-severity": "8.0"},
		},
		{
			ID:                   "pqc-probe/unreachable",
			Name:                 "TLSEndpointUnreachableOrInvalidCert",
			ShortDescription:     sarifText{Text: "TLS endpoint unreachable or certificate verification failed"},
			FullDescription:      sarifText{Text: "Could not complete a verified TLS handshake against the target endpoint."},
			Help:                 sarifText{Text: "Check endpoint availability, firewall rules, DNS, and certificate validity/expiration."},
			DefaultConfiguration: sarifRuleConfig{Level: "note"},
			Properties:           map[string]any{"tags": []string{"security", "tls", "availability"}, "security-severity": "4.0"},
		},
	}

	sarifResults := make([]sarifResult, 0)
	for _, r := range results {
		if r.Status == StatusPQCReady {
			continue
		}
		var ruleID, level, msg string
		switch r.Status {
		case StatusClassicalOnly:
			ruleID = "pqc-probe/classical-only"
			level = "warning"
			msg = fmt.Sprintf("Target %s negotiated %s with classical key exchange %s (%s). %s",
				r.Target, r.TLSVersion, r.KeyExchange, r.CipherSuite, r.Recommendation)
		case StatusLegacyWeak:
			ruleID = "pqc-probe/legacy-weak"
			level = "error"
			msg = fmt.Sprintf("Target %s has weak/legacy TLS (%s, accepts_legacy_tls=%v). %s",
				r.Target, r.TLSVersion, r.AcceptsLegacyTLS, r.Recommendation)
		default:
			ruleID = "pqc-probe/unreachable"
			level = "note"
			msg = fmt.Sprintf("Target %s could not be verified: %s. %s", r.Target, r.Error, r.Recommendation)
		}

		uri := r.Target
		if r.Address != "" {
			uri = "tls://" + r.Address
		}
		sarifResults = append(sarifResults, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifText{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			}},
			Properties: map[string]any{
				"target":           r.Target,
				"address":          r.Address,
				"status":           string(r.Status),
				"tlsVersion":       r.TLSVersion,
				"keyExchange":      r.KeyExchange,
				"cipherSuite":      r.CipherSuite,
				"acceptsLegacyTLS": r.AcceptsLegacyTLS,
				"recommendation":   r.Recommendation,
			},
		})
	}

	log := sarifLog{
		Schema:  SARIFSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "pqc-probe",
					Version:        version,
					InformationURI: "https://github.com/b6bs62fhys-jpg/pqc-probe",
					Rules:          rules,
				},
			},
			Results: sarifResults,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
