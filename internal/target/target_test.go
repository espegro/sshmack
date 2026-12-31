package target

import "testing"

func TestExpandHostAndPort(t *testing.T) {
	got, err := Expand([]string{"example.com", "example.net:2222"}, 22)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("len=%d, want 2", len(got))
	}
	if got[0].String() != "example.com:22" {
		t.Fatalf("first target=%q", got[0].String())
	}
	if got[1].String() != "example.net:2222" {
		t.Fatalf("second target=%q", got[1].String())
	}
}

func TestExpandCIDR(t *testing.T) {
	got, err := Expand([]string{"192.0.2.0/30"}, 22)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1:22", "192.0.2.2:22"}
	if len(got) != len(want) {
		t.Fatalf("len=%d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("target[%d]=%q, want %q", i, got[i].String(), want[i])
		}
	}
}

func TestExpandMultipleNetworksDeduplicatesTargets(t *testing.T) {
	got, err := Expand([]string{"192.0.2.0/30", "192.0.2.4/30", "192.0.2.1"}, 22)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1:22", "192.0.2.2:22", "192.0.2.5:22", "192.0.2.6:22"}
	if len(got) != len(want) {
		t.Fatalf("got %d targets, want %d: %v", len(got), len(want), got)
	}
	for i, target := range got {
		if target.String() != want[i] {
			t.Errorf("target[%d] = %q, want %q", i, target.String(), want[i])
		}
	}
}

func TestExpandRange(t *testing.T) {
	got, err := Expand([]string{"192.0.2.10-192.0.2.12"}, 2222)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.10:2222", "192.0.2.11:2222", "192.0.2.12:2222"}
	if len(got) != len(want) {
		t.Fatalf("len=%d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("target[%d]=%q, want %q", i, got[i].String(), want[i])
		}
	}
}

func TestRangeAtIPv4Maximum(t *testing.T) {
	got, err := Expand([]string{"255.255.255.254-255.255.255.255"}, 22)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
}
func TestRejectExcessiveExpansion(t *testing.T) {
	if _, err := Expand([]string{"10.0.0.0/8"}, 22); err == nil {
		t.Fatal("expected expansion limit error")
	}
}
