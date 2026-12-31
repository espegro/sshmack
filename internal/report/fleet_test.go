package report

import (
	"sshmack/internal/profile"
	"sshmack/internal/scan"
	"testing"
)

func TestFleetAggregatesAndDeduplicatesPerHost(t *testing.T) {
	finding := profile.Finding{Level: "remove", Category: "cipher", Algorithm: "arcfour", Message: "remove", Source: "example"}
	unknown := profile.Unclassified{Category: "kex", Algorithm: "unknown-kex"}
	snapshot := Report{Profile: "balanced", EvaluationDate: "2026-12-31", OutputFilters: []string{"open-only"}, Hosts: []Host{
		{Result: scan.Result{Target: "b:22", Status: "open", HostKeyError: "error"}, Findings: []profile.Finding{finding, finding}, Unclassified: []profile.Unclassified{unknown, unknown}},
		{Result: scan.Result{Target: "a:22", Status: "open"}, Findings: []profile.Finding{finding}, Unclassified: []profile.Unclassified{unknown}},
		{Result: scan.Result{Target: "c:22", Status: "timeout"}},
	}}
	got, err := Summarize(snapshot, "review")
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalHosts != 3 || got.OpenHosts != 2 || got.NotAssessed != 1 || got.HostsWithFindings != 2 || got.HostsWithUnclassified != 2 || len(got.OutputFilters) != 1 {
		t.Fatalf("summary: %+v", got)
	}
	if len(got.Findings) != 1 || got.Findings[0].Count != 2 || got.Findings[0].Targets[0] != "a:22" {
		t.Fatalf("findings: %+v", got.Findings)
	}
	if len(got.Unclassified) != 1 || got.Unclassified[0].Count != 2 || len(got.HostKeyErrors) != 1 {
		t.Fatalf("unknown: %+v, errors: %v", got.Unclassified, got.HostKeyErrors)
	}
}
func TestFleetRespectsFindingLevel(t *testing.T) {
	snapshot := Report{Hosts: []Host{{Result: scan.Result{Target: "host", Status: "open"}, Findings: []profile.Finding{{Level: "info", Category: "kex", Algorithm: "pq"}}}}}
	review, err := Summarize(snapshot, "review")
	if err != nil {
		t.Fatal(err)
	}
	if review.HostsWithFindings != 0 {
		t.Fatalf("%+v", review)
	}
	info, err := Summarize(snapshot, "info")
	if err != nil {
		t.Fatal(err)
	}
	if info.HostsWithFindings != 1 {
		t.Fatalf("%+v", info)
	}
	if _, err = Summarize(snapshot, "invalid"); err == nil {
		t.Fatal("expected invalid level error")
	}
}
