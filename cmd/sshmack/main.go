package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"sshmack/internal/advice"
	"sshmack/internal/compliance"
	"sshmack/internal/scan"
	"sshmack/internal/sshprobe"
	"sshmack/internal/target"
)

var (
	version = "1.0.0"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if code, ok := err.(exitError); ok {
			os.Exit(code.code)
		}
		fmt.Fprintln(os.Stderr, "sshmack:", err)
		os.Exit(1)
	}
}

type exitError struct {
	code int
}

func (e exitError) Error() string {
	return fmt.Sprintf("scan completed with exit code %d", e.code)
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "version", "--version", "-version":
		fmt.Printf("sshmack %s %s/%s commit=%s date=%s\n", version, runtime.GOOS, runtime.GOARCH, commit, date)
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var listFile string
	var outputFile string
	var port int
	var jsonOut bool
	var ndjsonOut bool
	var quiet bool
	var noPrecheck bool
	var verbose bool
	var openOnly bool
	var force bool
	var failOnFindings bool
	var failOnErrors bool
	var policyName string
	var baselineSpecs multiFlag
	var mismatchOnly bool
	var timeout time.Duration
	var precheckTimeout time.Duration
	var concurrency int

	fs.StringVar(&listFile, "f", "", "read targets from file")
	fs.StringVar(&listFile, "file", "", "read targets from file")
	fs.StringVar(&outputFile, "o", "", "write scan results to file")
	fs.StringVar(&outputFile, "output", "", "write scan results to file")
	fs.IntVar(&port, "p", 22, "default SSH port")
	fs.IntVar(&port, "port", 22, "default SSH port")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON")
	fs.BoolVar(&ndjsonOut, "ndjson", false, "emit newline-delimited JSON")
	fs.BoolVar(&quiet, "quiet", false, "disable progress output")
	fs.BoolVar(&verbose, "v", false, "show per-target scan phases")
	fs.BoolVar(&verbose, "verbose", false, "show per-target scan phases")
	fs.BoolVar(&openOnly, "open-only", false, "write only open targets to result output")
	fs.BoolVar(&mismatchOnly, "mismatch-only", false, "write only targets that do not match the baseline")
	fs.BoolVar(&force, "force", false, "overwrite output file if it exists")
	fs.BoolVar(&failOnFindings, "fail-on-findings", false, "exit 2 when remove-level findings are found")
	fs.BoolVar(&failOnErrors, "fail-on-errors", false, "exit 3 when scan errors are found")
	fs.BoolVar(&noPrecheck, "no-precheck", false, "disable TCP reachability precheck")
	fs.StringVar(&policyName, "policy", string(advice.PolicyBalanced), "advice policy: balanced, modern, or legacy")
	fs.Var(&baselineSpecs, "baseline", "known compliant SSH target to compare scanned hosts against; may be repeated or comma-separated")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "per-target timeout")
	fs.DurationVar(&precheckTimeout, "precheck-timeout", 750*time.Millisecond, "TCP precheck timeout")
	fs.IntVar(&concurrency, "concurrency", 32, "parallel scans")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}

	var specs []string
	specs = append(specs, fs.Args()...)
	if listFile != "" {
		fileTargets, err := target.ReadListFile(listFile)
		if err != nil {
			return err
		}
		specs = append(specs, fileTargets...)
	}
	if len(specs) == 0 {
		return fmt.Errorf("provide a target, CIDR/range, or -f targets.txt")
	}
	if jsonOut && ndjsonOut {
		return fmt.Errorf("--json and --ndjson are mutually exclusive")
	}
	policy, err := parsePolicy(policyName)
	if err != nil {
		return err
	}

	targets, err := target.Expand(specs, port)
	if err != nil {
		return err
	}
	baselineList := splitMultiFlag(baselineSpecs)
	if mismatchOnly && len(baselineList) == 0 {
		return fmt.Errorf("--mismatch-only requires --baseline")
	}

	var out io.Writer = os.Stdout
	var outFile *os.File
	if outputFile != "" {
		var err error
		flag := os.O_WRONLY | os.O_CREATE
		if force {
			flag |= os.O_TRUNC
		} else {
			flag |= os.O_EXCL
		}
		outFile, err = os.OpenFile(outputFile, flag, 0o644)
		if err != nil {
			return err
		}
		defer outFile.Close()
		out = outFile
		if !quiet {
			fmt.Fprintf(os.Stderr, "Writing scan results to %s\n", outputFile)
		}
	}

	ctx := context.Background()
	precheck := "tcp"
	if noPrecheck {
		precheck = "none"
	}
	opts := scan.Options{Timeout: timeout, Concurrency: concurrency, Precheck: precheck, PrecheckTimeout: precheckTimeout, Policy: policy}
	if len(baselineList) > 0 {
		baselineTargets, err := target.Expand(baselineList, port)
		if err != nil {
			return fmt.Errorf("baseline: %w", err)
		}
		if len(baselineTargets) == 0 {
			return fmt.Errorf("baseline did not expand to any targets")
		}
		baselineTargets = dedupeTargets(baselineTargets)
		var baselines []compliance.Baseline
		for _, baselineTarget := range baselineTargets {
			baselineAddress := baselineTarget.String()
			if !quiet {
				fmt.Fprintf(os.Stderr, "Scanning baseline %s\n", baselineAddress)
			}
			baseline, err := sshprobe.Probe(ctx, baselineAddress, timeout)
			if err != nil {
				return fmt.Errorf("baseline scan failed for %s: %w", baselineAddress, err)
			}
			baselines = append(baselines, compliance.Baseline{
				Target:     baselineAddress,
				Algorithms: baseline.Algorithms,
			})
		}
		opts.Baselines = baselines
		if !quiet {
			fmt.Fprintf(os.Stderr, "Captured %d baseline(s)\n", len(baselines))
		}
	}
	if !quiet {
		fmt.Fprintf(os.Stderr, "Scanning %d target(s) with timeout %s and concurrency %d\n", len(targets), timeout, concurrency)
		if noPrecheck {
			fmt.Fprintln(os.Stderr, "TCP precheck is disabled.")
		} else {
			fmt.Fprintf(os.Stderr, "TCP precheck is enabled with timeout %s; disable with --no-precheck.\n", precheckTimeout)
		}
		if outputFile == "" {
			fmt.Fprintln(os.Stderr, "Progress is written to stderr; scan results are written to stdout.")
		} else {
			fmt.Fprintln(os.Stderr, "Progress is written to stderr; scan results are written to the output file.")
		}
		if verbose {
			opts.OnPhase = func(target string, phase string) {
				fmt.Fprintf(os.Stderr, "[...] %-10s %s\n", phase, target)
			}
		}
		opts.Progress = func(done int, total int, result scan.Result) {
			status := result.Status
			if status == "" {
				status = "unknown"
			}
			fmt.Fprintf(os.Stderr, "[%d/%d] %s %s\n", done, total, status, result.Target)
		}
	}
	if ndjsonOut {
		enc := json.NewEncoder(out)
		opts.OnResult = func(result scan.Result) {
			if skipResult(result, openOnly, mismatchOnly) {
				return
			}
			if err := enc.Encode(result); err != nil {
				fmt.Fprintf(os.Stderr, "encode result: %v\n", err)
			}
		}
	} else if !jsonOut {
		opts.OnResult = func(result scan.Result) {
			if skipResult(result, openOnly, mismatchOnly) {
				return
			}
			printHuman(out, result)
		}
	}
	results := scan.Run(ctx, targets, opts)

	if jsonOut {
		if openOnly {
			results = filterOpen(results)
		}
		if mismatchOnly {
			results = filterMismatches(results)
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			return err
		}
	} else if ndjsonOut {
		// Results were streamed through OnResult.
	} else {
		// Results were streamed through OnResult.
	}
	if !quiet {
		printSummary(os.Stderr, results)
	}
	if failOnFindings && hasRemoveFindings(results) {
		return exitError{code: 2}
	}
	if failOnErrors && hasScanErrors(results) {
		return exitError{code: 3}
	}
	return nil
}

func skipResult(result scan.Result, openOnly bool, mismatchOnly bool) bool {
	if openOnly && result.Status != "open" {
		return true
	}
	if mismatchOnly {
		return result.Compliance == nil || result.Compliance.Match
	}
	return false
}

func dedupeTargets(targets []target.Target) []target.Target {
	seen := make(map[string]bool)
	out := targets[:0]
	for _, t := range targets {
		key := t.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out
}

type multiFlag []string

func (m *multiFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

func splitMultiFlag(values []string) []string {
	var out []string
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
	}
	return out
}

func parsePolicy(name string) (advice.Policy, error) {
	switch advice.Policy(name) {
	case advice.PolicyBalanced, advice.PolicyModern, advice.PolicyLegacy:
		return advice.Policy(name), nil
	default:
		return "", fmt.Errorf("unknown policy %q", name)
	}
}

func hasRemoveFindings(results []scan.Result) bool {
	for _, result := range results {
		for _, finding := range result.Advice {
			if finding.Level == "remove" {
				return true
			}
		}
	}
	return false
}

func hasScanErrors(results []scan.Result) bool {
	for _, result := range results {
		if result.Error != "" {
			return true
		}
	}
	return false
}

func filterOpen(results []scan.Result) []scan.Result {
	out := results[:0]
	for _, result := range results {
		if result.Status == "open" {
			out = append(out, result)
		}
	}
	return out
}

func filterMismatches(results []scan.Result) []scan.Result {
	out := results[:0]
	for _, result := range results {
		if result.Compliance != nil && !result.Compliance.Match {
			out = append(out, result)
		}
	}
	return out
}

func printSummary(w io.Writer, results []scan.Result) {
	counts := make(map[string]int)
	for _, result := range results {
		status := result.Status
		if status == "" {
			status = "unknown"
		}
		counts[status]++
	}
	order := []string{"open", "closed", "filtered", "unreachable", "non-ssh", "timeout", "ssh-error", "unknown"}
	fmt.Fprintf(w, "Summary:")
	for _, status := range order {
		if counts[status] > 0 {
			fmt.Fprintf(w, " %s=%d", status, counts[status])
		}
	}
	fmt.Fprintln(w)
}

func printHuman(w io.Writer, r scan.Result) {
	fmt.Fprintf(w, "%s [%s]\n", r.Target, r.Status)
	if r.Error != "" {
		fmt.Fprintf(w, "  error: %s\n\n", r.Error)
		return
	}
	fmt.Fprintf(w, "  banner: %s\n", r.Banner)
	fmt.Fprintf(w, "  bannerdb: ")
	if r.Software.Product == "" {
		fmt.Fprintf(w, "unknown\n")
	} else {
		fmt.Fprintf(w, "%s", r.Software.Product)
		if r.Software.Version != "" {
			fmt.Fprintf(w, " %s", r.Software.Version)
		}
		if r.Software.OS != "" {
			fmt.Fprintf(w, " on %s", r.Software.OS)
		}
		fmt.Fprintf(w, " (%s)\n", r.Software.Confidence)
	}
	if r.HASSH.MD5 != "" {
		fmt.Fprintf(w, "  hassh-server: %s\n", r.HASSH.MD5)
		fmt.Fprintf(w, "  hassh-string: %s\n", r.HASSH.String)
	}
	if r.Compliance != nil {
		if r.Compliance.Match {
			fmt.Fprintf(w, "  compliance: matches %s", r.Compliance.BaselineTarget)
			if len(r.Compliance.Checked) > 1 {
				fmt.Fprintf(w, " (%d baselines checked)", len(r.Compliance.Checked))
			}
			fmt.Fprintln(w)
		} else {
			fmt.Fprintf(w, "  compliance: differs from closest baseline %s (%s)", r.Compliance.BaselineTarget, strings.Join(r.Compliance.Differences, ", "))
			if len(r.Compliance.Checked) > 1 {
				fmt.Fprintf(w, " (%d baselines checked)", len(r.Compliance.Checked))
			}
			fmt.Fprintln(w)
		}
	}
	if len(r.HostKeys) > 0 {
		fmt.Fprintln(w, "  host keys:")
		for _, hk := range r.HostKeys {
			fmt.Fprintf(w, "    %s %s %s\n", hk.Type, hk.SHA256, hk.MD5)
		}
	}
	if len(r.Algorithms.Kex) > 0 {
		fmt.Fprintln(w, "  algorithms:")
		printList(w, "kex", r.Algorithms.Kex)
		printList(w, "hostkey", r.Algorithms.ServerHostKey)
		printList(w, "cipher c2s", r.Algorithms.CiphersClientServer)
		printList(w, "cipher s2c", r.Algorithms.CiphersServerClient)
		printList(w, "mac c2s", r.Algorithms.MACsClientServer)
		printList(w, "mac s2c", r.Algorithms.MACsServerClient)
		printList(w, "compression", r.Algorithms.CompressionClientServer)
	}
	if len(r.Advice) > 0 {
		fmt.Fprintln(w, "  advice:")
		for _, a := range r.Advice {
			fmt.Fprintf(w, "    [%s] %s: %s\n", a.Level, a.Category, a.Message)
		}
	}
	fmt.Fprintln(w)
}

func printList(w io.Writer, label string, values []string) {
	if len(values) == 0 {
		return
	}
	fmt.Fprintf(w, "    %-12s %s\n", label+":", strings.Join(values, ", "))
}

func usage() {
	fmt.Println(`sshmack 1.0.0

Usage:
  sshmack scan [options] <host|host:port|cidr|range> [...]
  sshmack version

Examples:
  sshmack scan example.com
  sshmack scan example.com:2222
  sshmack scan 192.168.1.0/24
  sshmack scan 192.168.1.10-192.168.1.50
  sshmack scan -f targets.txt --json

Options:
  -p, --port          default SSH port for targets without a port
  -f, --file          read targets from a file
  --timeout           per-target timeout, for example 5s
  --precheck-timeout  TCP precheck timeout, for example 750ms
  --concurrency       parallel scans
  --no-precheck       disable default TCP reachability precheck
  --policy            advice policy: balanced, modern, or legacy
  --baseline          known compliant SSH target; may be repeated or comma-separated
  --open-only         write only open targets to result output
  --mismatch-only     write only targets that do not match the baseline
  --fail-on-findings  exit 2 when remove-level findings are found
  --fail-on-errors    exit 3 when scan errors are found
  --json              emit JSON
  --ndjson            emit newline-delimited JSON, streamed per target
  -o, --output        write scan results to file
  --force             overwrite output file if it exists
  -v, --verbose       show per-target scan phases on stderr
  --quiet             disable progress output on stderr`)
}
