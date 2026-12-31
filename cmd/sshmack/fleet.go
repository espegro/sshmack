package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"sshmack/internal/report"
)

func runFleet(args []string) error {
	fs := flag.NewFlagSet("fleet", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "emit JSON")
	minLevel := fs.String("min-level", "review", "minimum finding level: info, review, remove")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if len(fs.Args()) != 1 {
		return fmt.Errorf("usage: sshmack fleet [--json] [--min-level info|review|remove] scan.json")
	}
	snapshot, err := report.Read(fs.Args()[0])
	if err != nil {
		return err
	}
	summary, err := report.Summarize(snapshot, *minLevel)
	if err != nil {
		return err
	}
	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}
	return printFleet(os.Stdout, summary)
}
func printFleet(w io.Writer, s report.FleetSummary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Profile: %s; assessment date: %s; minimum level: %s\n", s.Profile, s.EvaluationDate, s.MinLevel)
	if len(s.OutputFilters) > 0 {
		fmt.Fprintf(&b, "WARNING: snapshot is filtered (%s); counts cover only hosts in this report.\n", strings.Join(s.OutputFilters, ", "))
	}
	fmt.Fprintf(&b, "Hosts: %d; SSH algorithms observed: %d; not assessed: %d; with findings: %d; with unclassified algorithms: %d; host key errors: %d\n", s.TotalHosts, s.OpenHosts, s.NotAssessed, s.HostsWithFindings, s.HostsWithUnclassified, len(s.HostKeyErrors))
	fmt.Fprintln(&b, "\nStatuses:")
	for _, g := range s.Statuses {
		fmt.Fprintf(&b, "  %s: %d", g.Status, g.Count)
		if g.Status != "open" && g.Status != "closed" {
			fmt.Fprintf(&b, " (%s)", strings.Join(g.Targets, ", "))
		}
		fmt.Fprintln(&b)
	}
	if len(s.HostKeyErrors) > 0 {
		fmt.Fprintf(&b, "  host key unavailable: %s\n", strings.Join(s.HostKeyErrors, ", "))
	}
	fmt.Fprintln(&b, "\nPQ hybrid key exchange (advertised, not negotiated):")
	for _, group := range s.PQ {
		fmt.Fprintf(&b, "  %s: %d", group.Status, group.Count)
		if group.Status == "none_recognized" {
			fmt.Fprintf(&b, " (%s)", strings.Join(group.Targets, ", "))
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintln(&b, "\nFindings:")
	if len(s.Findings) == 0 {
		fmt.Fprintln(&b, "  No findings at this level. This does not establish compliance.")
	}
	for _, f := range s.Findings {
		fmt.Fprintf(&b, "  [%s] %s/%s: %d host(s)\n    %s\n    hosts: %s\n", f.Level, f.Category, f.Algorithm, f.Count, f.Message, strings.Join(f.Targets, ", "))
		if f.Source != "" {
			fmt.Fprintf(&b, "    source: %s\n", f.Source)
		}
	}
	fmt.Fprintln(&b, "\nUnclassified advertised names (not a safety assessment):")
	if len(s.Unclassified) == 0 {
		fmt.Fprintln(&b, "  None recorded.")
	}
	for _, u := range s.Unclassified {
		fmt.Fprintf(&b, "  %s/%s: %d host(s): %s\n", u.Category, u.Algorithm, u.Count, strings.Join(u.Targets, ", "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
