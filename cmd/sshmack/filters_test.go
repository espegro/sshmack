package main

import (
	"bytes"
	"strings"
	"testing"

	"sshmack/internal/advice"
	"sshmack/internal/bannerdb"
	"sshmack/internal/profile"
	"sshmack/internal/report"
	"sshmack/internal/scan"
)

func TestOutputFilters(t *testing.T) {
	host := report.Host{Result: scan.Result{Target: "host:22", Status: "open", Software: bannerdb.Guess{OSCandidates: []bannerdb.OSCandidate{{OS: "Ubuntu 24.04"}}}}, Findings: []profile.Finding{{Level: "review"}}, PQKex: []string{"mlkem768x25519-sha256"}}
	tests := []struct {
		name string
		f    outputFilters
		host report.Host
		want bool
	}{
		{"default", outputFilters{MinLevel: "review", PQ: "all"}, host, true},
		{"finding review", outputFilters{FindingsOnly: true, MinLevel: "review", PQ: "all"}, host, true},
		{"finding remove", outputFilters{FindingsOnly: true, MinLevel: "remove", PQ: "all"}, host, false},
		{"OS candidate case insensitive", outputFilters{OS: "UBUNTU", MinLevel: "review", PQ: "all"}, host, true},
		{"wrong OS", outputFilters{OS: "FreeBSD", MinLevel: "review", PQ: "all"}, host, false},
		{"PQ advertised", outputFilters{PQ: "yes", MinLevel: "review"}, host, true},
		{"PQ not recognized", outputFilters{PQ: "no", MinLevel: "review"}, host, false},
		{"PQ unknown for failed scan", outputFilters{PQ: "unknown", MinLevel: "review"}, report.Host{Result: scan.Result{Status: "timeout"}}, true},
		{"failed scan is not PQ no", outputFilters{PQ: "no", MinLevel: "review"}, report.Host{Result: scan.Result{Status: "timeout"}}, false},
		{"host key error", outputFilters{ErrorsOnly: true, PQ: "all", MinLevel: "review"}, report.Host{Result: scan.Result{Status: "open", HostKeyError: "no key"}}, true},
		{"closed port is not error", outputFilters{ErrorsOnly: true, PQ: "all", MinLevel: "review"}, report.Host{Result: scan.Result{Status: "closed", Error: "refused"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.f.matches(tc.host); got != tc.want {
				t.Fatalf("matches=%v want %v", got, tc.want)
			}
		})
	}
}
func TestCompactAndFullSummary(t *testing.T) {
	host := report.Host{Result: scan.Result{Target: "host:22", Status: "open"}, Findings: []profile.Finding{{Level: "remove"}}}
	var out bytes.Buffer
	if err := printCompact(&out, host); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "remove:1") {
		t.Fatalf("compact: %q", out.String())
	}
	out.Reset()
	printSummary(&out, []scan.Result{{Status: "open", Advice: []advice.Finding{{Level: "remove"}}}, {Status: "closed"}}, 1)
	if !strings.Contains(out.String(), "findings_hosts=1 not_assessed=1 shown=1 total=2") {
		t.Fatalf("summary: %q", out.String())
	}
}
func TestInvalidFilterValues(t *testing.T) {
	for _, f := range []outputFilters{{MinLevel: "bad", PQ: "all"}, {MinLevel: "review", PQ: "bad"}} {
		if f.validate() == nil {
			t.Fatalf("expected validation error for %+v", f)
		}
	}
}
