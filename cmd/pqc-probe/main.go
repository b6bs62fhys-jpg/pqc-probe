package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/b6bs62fhys-jpg/pqc-probe/internal/probe"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "pqc-probe %s (pure Go crypto/tls, X25519MLKEM768)\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "ERROR: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `pqc-probe %s — Post-Quantum TLS Readiness Scanner (X25519MLKEM768)

Usage:
  pqc-probe scan [flags] <host[:port] ...>
  pqc-probe scan --file <targets.txt> [flags]
  pqc-probe version

Flags for scan:
  --file <path>          Read target host[:port] entries line-by-line (ignores # comments & blank lines)
  --format <fmt>         Output format: text, json, or sarif (default: text)
  --fail-on-classical    Exit with code 1 if any reachable target lacks X25519MLKEM768
  --timeout <dur>        Per-handshake timeout (default: 5s)
  --concurrency <n>      Maximum concurrent target scans (default: 10)
  --insecure             Skip TLS certificate verification (for internal self-signed servers)
`, version)
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "file containing target host[:port] lines")
	format := fs.String("format", "text", "output format: text, json, or sarif")
	failOnClassical := fs.Bool("fail-on-classical", false, "exit 1 if any reachable target lacks X25519MLKEM768")
	timeout := fs.Duration("timeout", 5*time.Second, "per-handshake timeout")
	concurrency := fs.Int("concurrency", 10, "maximum parallel target scans")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")

	reordered := reorderFlags(args, map[string]bool{
		"fail-on-classical": true,
		"insecure":          true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}

	switch *format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "ERROR: invalid --format %q (expected text, json, or sarif)\n", *format)
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "ERROR: --timeout must be positive")
		return 2
	}
	if *concurrency <= 0 {
		fmt.Fprintln(stderr, "ERROR: --concurrency must be >= 1")
		return 2
	}

	var targets []string
	seen := make(map[string]struct{})
	addTarget := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		if _, ok := seen[t]; ok {
			return
		}
		seen[t] = struct{}{}
		targets = append(targets, t)
	}

	if *filePath != "" {
		fromFile, err := probe.LoadTargetsFile(*filePath)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		for _, t := range fromFile {
			addTarget(t)
		}
	}
	for _, t := range fs.Args() {
		addTarget(t)
	}
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "ERROR: at least one target or --file is required")
		return 2
	}

	opts := probe.Options{
		Timeout:     *timeout,
		Concurrency: *concurrency,
		Insecure:    *insecure,
	}
	results := probe.ScanTargets(context.Background(), targets, opts)

	if err := probe.WriteOutput(stdout, *format, version, results); err != nil {
		fmt.Fprintf(stderr, "ERROR: write output: %v\n", err)
		return 1
	}

	if *failOnClassical {
		failing := probe.NonPQCReachable(results)
		if len(failing) > 0 {
			names := make([]string, 0, len(failing))
			for _, f := range failing {
				names = append(names, fmt.Sprintf("%s (%s)", f.Target, f.Status))
			}
			fmt.Fprintf(stderr, "GATE FAIL (--fail-on-classical): %d reachable target(s) without X25519MLKEM768: %s\n",
				len(failing), strings.Join(names, ", "))
			return 1
		}
	}
	return 0
}

// reorderFlags allows flags to appear before or after positional targets while
// remaining compatible with Go's standard flag.FlagSet parser.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flagsOut, posOut []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posOut = append(posOut, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsOut = append(flagsOut, arg)
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") || boolFlags[name] || name == "h" || name == "help" {
				continue
			}
			if i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
		} else {
			posOut = append(posOut, arg)
		}
	}
	return append(flagsOut, posOut...)
}
