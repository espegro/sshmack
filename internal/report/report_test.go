package report

import (
	"sshmack/internal/scan"
	"sshmack/internal/sshprobe"
	"testing"
)

func TestCompareUnavailableHostKeyIsUnknown(t *testing.T) {
	a := Report{Hosts: []Host{{Result: scan.Result{Target: "example:22", Status: "open", HostKeys: []sshprobe.HostKey{{Type: "ssh-ed25519", SHA256: "abc"}}}}}}
	b := Report{Hosts: []Host{{Result: scan.Result{Target: "example:22", Status: "open", HostKeyError: "unavailable"}}}}
	got := Compare(a, b)
	if len(got.Changes) != 1 || got.Changes[0].Kind != "unknown" || got.Changes[0].Field != "host_keys" {
		t.Fatalf("%+v", got)
	}
}
func TestCompareAbsentTargetAndPQ(t *testing.T) {
	got := Compare(Report{Hosts: []Host{{Result: scan.Result{Target: "old:22"}}}}, Report{Hosts: []Host{{Result: scan.Result{Target: "new:22"}}}})
	if len(got.Changes) != 2 || got.Changes[0].Kind != "added" || got.Changes[1].Kind != "absent_from_scan" {
		t.Fatalf("%+v", got)
	}
	pq := PQAlgorithms([]string{"curve25519-sha256", "mlkem768x25519-sha256"})
	if len(pq) != 1 || pq[0] != "mlkem768x25519-sha256" {
		t.Fatalf("%v", pq)
	}
}

func TestCompareFilteredReportsDoesNotImplyHostAddedOrGone(t *testing.T) {
	a := Report{Hosts: []Host{{Result: scan.Result{Target: "old:22"}}}, OutputFilters: []string{"open-only"}}
	b := Report{Hosts: []Host{{Result: scan.Result{Target: "new:22"}}}, OutputFilters: []string{"findings-only:review"}}
	changes := Compare(a, b).Changes
	if len(changes) != 2 || changes[0].Kind != "not_in_previous_report" || changes[1].Kind != "not_in_current_report" {
		t.Fatalf("changes: %+v", changes)
	}
}
