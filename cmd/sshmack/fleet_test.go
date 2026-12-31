package main

import (
	"bytes"
	"strings"
	"testing"

	"sshmack/internal/report"
)

func TestPrintFleetWarnsForFilteredSnapshot(t *testing.T) {
	s := report.FleetSummary{Profile: "balanced", EvaluationDate: "2026-12-31", MinLevel: "review", TotalHosts: 1, OpenHosts: 1, OutputFilters: []string{"open-only"}, Findings: []report.FindingGroup{{Level: "remove", Category: "cipher", Algorithm: "arcfour", Message: "remove", Source: "source", Count: 1, Targets: []string{"a:22"}}}}
	var out bytes.Buffer
	if err := printFleet(&out, s); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"WARNING: snapshot is filtered", "[remove] cipher/arcfour", "hosts: a:22", "source: source", "Unclassified advertised names"} {
		if !strings.Contains(out.String(), text) {
			t.Fatalf("missing %q in %s", text, out.String())
		}
	}
}
