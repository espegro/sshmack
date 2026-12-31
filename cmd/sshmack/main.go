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
	"sshmack/internal/bannerdb"
	"sshmack/internal/compliance"
	"sshmack/internal/discovery"
	"sshmack/internal/profile"
	"sshmack/internal/report"
	"sshmack/internal/scan"
	"sshmack/internal/sshprobe"
	"sshmack/internal/target"
)

var (
	version = "2.1.0"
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
	case "diff":
		return runDiff(args[1:])
	case "fleet":
		return runFleet(args[1:])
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

	startedAt := time.Now().UTC()
	var profileName, configFile, evaluationDate string
	var listFile string
	var outputFile string
	var port int
	var jsonOut bool
	var ndjsonOut bool
	var quiet bool
	var noPrecheck bool
	var enablePrecheck bool
	var ping bool
	var pingTimeout time.Duration
	var verbose bool
	var filters outputFilters
	var details bool
	var force bool
	var failOnFindings bool
	var failOnErrors bool
	var baselineSpecs multiFlag
	var timeout time.Duration
	var precheckTimeout time.Duration
	var concurrency int
	var rate float64

	fs.StringVar(&profileName, "profile", "balanced", "assessment profile")
	fs.StringVar(&configFile, "config", "", "JSON profile configuration")
	fs.StringVar(&evaluationDate, "as-of", time.Now().UTC().Format("2006-01-02"), "assessment date (YYYY-MM-DD)")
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
	fs.BoolVar(&filters.OpenOnly, "open-only", false, "write only SSH targets with complete algorithm observations")
	fs.BoolVar(&filters.FindingsOnly, "findings-only", false, "show only hosts with findings at or above --min-level")
	fs.StringVar(&filters.MinLevel, "min-level", "review", "minimum finding level for --findings-only: info, review, remove")
	fs.BoolVar(&filters.ErrorsOnly, "errors-only", false, "show incomplete scans and host key errors; excludes closed ports")
	fs.StringVar(&filters.OS, "os", "", "match possible OS name (case-insensitive substring)")
	fs.StringVar(&filters.PQ, "pq", "all", "filter recognized advertised PQ KEX: all, yes, no, unknown")
	fs.BoolVar(&details, "details", false, "show detailed human output")
	fs.BoolVar(&filters.MismatchOnly, "mismatch-only", false, "write only targets that do not match the baseline")
	fs.BoolVar(&force, "force", false, "overwrite output file if it exists")
	fs.BoolVar(&failOnFindings, "fail-on-findings", false, "exit 2 when remove-level findings are found")
	fs.BoolVar(&failOnErrors, "fail-on-errors", false, "exit 3 when scan errors are found")
	fs.BoolVar(&ping, "ping", false, "skip SSH probing for targets that do not answer IPv4 ICMP echo (Linux only)")
	fs.DurationVar(&pingTimeout, "ping-timeout", time.Second, "ICMP echo timeout")
	fs.BoolVar(&noPrecheck, "no-precheck", false, "disable TCP reachability precheck")
	fs.BoolVar(&enablePrecheck, "precheck", false, "enable TCP reachability precheck")
	fs.Var(&baselineSpecs, "baseline", "known compliant SSH target to compare scanned hosts against; may be repeated or comma-separated")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "per-target timeout")
	fs.DurationVar(&precheckTimeout, "precheck-timeout", 750*time.Millisecond, "TCP precheck timeout")
	fs.IntVar(&concurrency, "concurrency", 32, "parallel scans")
	fs.Float64Var(&rate, "rate", 0, "maximum target starts per second (0: unlimited)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}

	filters.OS = strings.TrimSpace(filters.OS)
	if err := filters.validate(); err != nil {
		return err
	}
	if details && (jsonOut || ndjsonOut) {
		return fmt.Errorf("--details applies to human output only")
	}
	if timeout <= 0 || precheckTimeout <= 0 || pingTimeout <= 0 || concurrency <= 0 {
		return fmt.Errorf("timeouts and concurrency must be positive")
	}
	pacer, err := scan.NewPacer(rate)
	if err != nil {
		return err
	}
	if ping {
		if err := discovery.CheckSupport(); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "ICMP discovery enabled: hosts that do not reply will not be scanned for SSH and may still be reachable.")
	}
	profiles, err := profile.Load(configFile)
	if err != nil {
		return err
	}
	selectedProfile, ok := profiles[profileName]
	if !ok {
		return fmt.Errorf("unknown profile %q", profileName)
	}
	if _, err := time.Parse("2006-01-02", evaluationDate); err != nil {
		return fmt.Errorf("invalid assessment date %q", evaluationDate)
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

	targets, err := target.Expand(specs, port)
	if err != nil {
		return err
	}
	baselineList := splitMultiFlag(baselineSpecs)
	if filters.MismatchOnly && len(baselineList) == 0 {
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
		outFile, err = os.OpenFile(outputFile, flag, 0o600)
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
	if !enablePrecheck || noPrecheck {
		precheck = "none"
	}
	opts := scan.Options{Timeout: timeout, Concurrency: concurrency, Precheck: precheck, PrecheckTimeout: precheckTimeout, Ping: ping, PingTimeout: pingTimeout, Pacer: pacer}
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
			if err := pacer.Wait(ctx); err != nil {
				return fmt.Errorf("baseline pacing: %w", err)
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
		if rate > 0 {
			fmt.Fprintf(os.Stderr, "Target start rate: %g per second\n", rate)
		}
		if precheck == "none" {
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
	var streamErr error
	shown := 0
	if !jsonOut {
		enc := json.NewEncoder(out)
		opts.OnResult = func(result scan.Result) {
			host := makeHost(result, profileName, selectedProfile, evaluationDate)
			if !filters.matches(host) {
				return
			}
			shown++
			if streamErr != nil {
				return
			}
			if ndjsonOut {
				streamErr = enc.Encode(host)
				return
			}
			if details {
				result.Advice = profileAdvice(profileName, selectedProfile, result.Algorithms, evaluationDate)
				printHuman(out, result)
				return
			}
			streamErr = printCompact(out, host)
		}
	}
	results := scan.Run(ctx, targets, opts)
	if streamErr != nil {
		return fmt.Errorf("write result: %w", streamErr)
	}
	for i := range results {
		results[i].Advice = profileAdvice(profileName, selectedProfile, results[i].Algorithms, evaluationDate)
	}
	if jsonOut {
		hosts := make([]report.Host, 0, len(results))
		for _, result := range results {
			host := makeHost(result, profileName, selectedProfile, evaluationDate)
			if filters.matches(host) {
				hosts = append(hosts, host)
			}
		}
		shown = len(hosts)
		snapshot := report.Report{SchemaVersion: report.Version, StartedAt: startedAt, CompletedAt: time.Now().UTC(), Profile: profileName, ProfileDefinition: selectedProfile, EvaluationDate: evaluationDate, Hosts: hosts, OutputFilters: filters.names(), Settings: report.Settings{Timeout: timeout.String(), Precheck: precheck, PrecheckTimeout: precheckTimeout.String(), Concurrency: concurrency, Ping: ping, PingTimeout: pingTimeout.String(), RateTargetsPerSecond: rate}}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snapshot); err != nil {
			return err
		}
	}
	if !quiet {
		printSummary(os.Stderr, results, shown)
	}

	if failOnFindings && hasRemoveFindings(results) {
		return exitError{code: 2}
	}
	if failOnErrors && hasScanErrors(results) {
		return exitError{code: 3}
	}
	return nil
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
		if result.Error != "" || result.HostKeyError != "" {
			return true
		}
	}
	return false
}

func printSummary(w io.Writer, results []scan.Result, shown int) {
	withFindings, notAssessed := 0, 0
	counts := make(map[string]int)
	for _, result := range results {
		if result.Status != "open" {
			notAssessed++
		}
		for _, finding := range result.Advice {
			if severity(finding.Level) >= severity("review") {
				withFindings++
				break
			}
		}
		status := result.Status
		if status == "" {
			status = "unknown"
		}
		counts[status]++
	}
	order := []string{"open", "closed", "filtered", "unreachable", "non-ssh", "timeout", "ssh-error", "icmp-no-reply", "icmp-error", "unknown"}
	fmt.Fprintf(w, "Summary:")
	for _, status := range order {
		if counts[status] > 0 {
			fmt.Fprintf(w, " %s=%d", status, counts[status])
		}
	}
	fmt.Fprintf(w, " findings_hosts=%d not_assessed=%d shown=%d total=%d\n", withFindings, notAssessed, shown, len(results))
}

func printHuman(w io.Writer, r scan.Result) {
	fmt.Fprintf(w, "%s [%s]\n", r.Target, r.Status)
	if r.Error != "" {
		if r.Banner != "" {
			fmt.Fprintf(w, "  banner: %s\n", r.Banner)
			printOSCandidates(w, r.Software.OSCandidates)
		}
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
	printOSCandidates(w, r.Software.OSCandidates)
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
	if r.HostKeyError != "" {
		fmt.Fprintf(w, "  host key unavailable: %s\n", r.HostKeyError)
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

func printOSCandidates(w io.Writer, candidates []bannerdb.OSCandidate) {
	if len(candidates) == 0 {
		return
	}
	fmt.Fprintln(w, "  possible OS releases (banner-based guesses):")
	for _, candidate := range candidates {
		fmt.Fprintf(w, "    %s (%s; %s)\n", candidate.OS, candidate.Match, candidate.Source)
	}
}

func printList(w io.Writer, label string, values []string) {
	if len(values) == 0 {
		return
	}
	fmt.Fprintf(w, "    %-12s %s\n", label+":", strings.Join(values, ", "))
}

func usage() {
	fmt.Println(`sshmack

Usage:
  sshmack scan [options] <host|host:port|cidr|range> [...]
  sshmack diff <old.json> <new.json>
  sshmack fleet [options] <scan.json>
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
  --rate              maximum target starts per second (0: unlimited)
  --ping              scan SSH only on hosts responding to IPv4 ICMP echo (Linux)
  --ping-timeout      ICMP echo timeout
  --precheck          enable TCP reachability precheck
  --profile           assessment profile
  --config            optional JSON profile configuration
  --as-of             assessment date (YYYY-MM-DD)
  --baseline          known compliant SSH target; may be repeated or comma-separated
  --open-only         show only scanned SSH services
  --findings-only     show only hosts with findings at --min-level
  --min-level         minimum finding level: info, review, remove
  --errors-only       show incomplete scans and host key errors
  --os                match possible OS name
  --pq                filter advertised PQ support: all, yes, no, unknown
  --details           show detailed human output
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

func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 2 {
		return fmt.Errorf("usage: sshmack diff [--json] old.json new.json")
	}
	before, err := report.Read(fs.Args()[0])
	if err != nil {
		return err
	}
	after, err := report.Read(fs.Args()[1])
	if err != nil {
		return err
	}
	delta := report.Compare(before, after)
	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(delta)
	}
	if len(delta.Changes) == 0 {
		fmt.Println("No comparable changes detected.")
		return nil
	}
	for _, change := range delta.Changes {
		fmt.Printf("%s  %s  %s\n", change.Target, change.Kind, change.Field)
		if change.Before != nil {
			b, _ := json.Marshal(change.Before)
			fmt.Printf("  before: %s\n", b)
		}
		if change.After != nil {
			b, _ := json.Marshal(change.After)
			fmt.Printf("  after:  %s\n", b)
		}
	}
	return nil
}

func profileAdvice(name string, p profile.Profile, algorithms sshprobe.Algorithms, date string) []advice.Finding {
	var out []advice.Finding
	for _, f := range profile.Evaluate(name, p, algorithms, date) {
		out = append(out, advice.Finding{Level: f.Level, Category: f.Category, Message: f.Algorithm + ": " + f.Message})
	}
	return out
}
func makeHost(result scan.Result, name string, p profile.Profile, date string) report.Host {
	result.Advice = nil
	return report.Host{Result: result, Findings: profile.Evaluate(name, p, result.Algorithms, date), PQKex: report.PQAlgorithms(result.Algorithms.Kex), Unclassified: profile.UnclassifiedAlgorithms(p, result.Algorithms, date)}
}
