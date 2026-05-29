package compliance

import (
	"testing"

	"sshmack/internal/sshprobe"
)

func TestCompareMatch(t *testing.T) {
	a := sshprobe.Algorithms{
		Kex:                     []string{"curve25519-sha256"},
		ServerHostKey:           []string{"ssh-ed25519"},
		CiphersServerClient:     []string{"chacha20-poly1305@openssh.com"},
		MACsServerClient:        []string{"hmac-sha2-256"},
		CompressionServerClient: []string{"none"},
	}
	got := Compare("baseline:22", a, a)
	if !got.Match || len(got.Differences) != 0 {
		t.Fatalf("unexpected mismatch: %+v", got)
	}
}

func TestCompareMismatch(t *testing.T) {
	base := sshprobe.Algorithms{Kex: []string{"curve25519-sha256"}}
	current := sshprobe.Algorithms{Kex: []string{"diffie-hellman-group14-sha1"}}
	got := Compare("baseline:22", base, current)
	if got.Match {
		t.Fatalf("expected mismatch")
	}
	if len(got.Differences) != 1 || got.Differences[0] != "kex" {
		t.Fatalf("unexpected differences: %+v", got.Differences)
	}
}

func TestCompareAnyMatchesOneBaseline(t *testing.T) {
	baseA := sshprobe.Algorithms{Kex: []string{"curve25519-sha256"}}
	baseB := sshprobe.Algorithms{Kex: []string{"sntrup761x25519-sha512@openssh.com"}}
	got := CompareAny([]Baseline{
		{Target: "rhel8:22", Algorithms: baseA},
		{Target: "rhel9:22", Algorithms: baseB},
	}, baseB)

	if !got.Match {
		t.Fatalf("expected match: %+v", got)
	}
	if got.BaselineTarget != "rhel9:22" {
		t.Fatalf("baseline=%q, want rhel9:22", got.BaselineTarget)
	}
}

func TestCompareAnyReportsClosestBaseline(t *testing.T) {
	baseA := sshprobe.Algorithms{
		Kex:                 []string{"curve25519-sha256"},
		CiphersServerClient: []string{"aes128-gcm@openssh.com"},
	}
	baseB := sshprobe.Algorithms{
		Kex:                 []string{"sntrup761x25519-sha512@openssh.com"},
		CiphersServerClient: []string{"aes128-gcm@openssh.com"},
	}
	current := sshprobe.Algorithms{
		Kex:                 []string{"diffie-hellman-group14-sha1"},
		CiphersServerClient: []string{"aes128-gcm@openssh.com"},
	}

	got := CompareAny([]Baseline{
		{Target: "rhel8:22", Algorithms: baseA},
		{Target: "rhel9:22", Algorithms: baseB},
	}, current)

	if got.Match {
		t.Fatalf("expected mismatch")
	}
	if len(got.Differences) != 1 || got.Differences[0] != "kex" {
		t.Fatalf("unexpected differences: %+v", got.Differences)
	}
}
