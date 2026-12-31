package profile

import (
	"os"
	"path/filepath"
	"sshmack/internal/sshprobe"
	"testing"
)

func TestNISTDateTransition(t *testing.T) {
	p := Builtins()["nist"]
	a := sshprobe.Algorithms{ServerHostKey: []string{"ssh-ed25519"}}
	for _, tc := range []struct{ date, level string }{{"2027-12-31", "review"}, {"2028-01-01", "remove"}} {
		got := Evaluate("nist", p, a, tc.date)
		if len(got) != 1 || got[0].Level != tc.level {
			t.Errorf("%s: %+v", tc.date, got)
		}
	}
}
func TestLoadCustomProfileAndRejectInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, tc := range []struct {
		body    string
		wantErr bool
	}{{`{"profiles":{"mine":{"rules":[{"category":"kex","algorithm":"example","level":"review","message":"review"}]}}}`, false}, {`{"profiles":{"mine":{"rules":[{"category":"bad","algorithm":"x","level":"review","message":"x"}]}}}`, true}, {`{"unexpected":true}`, true}} {
		if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}

func TestBalancedCoverageAndCategorySpecificNone(t *testing.T) {
	p := Builtins()["balanced"]
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	a := sshprobe.Algorithms{Kex: []string{"curve25519-sha256", "ext-info-s", "custom-kex"}, CiphersClientServer: []string{"arcfour128", "aes128-gcm@openssh.com"}, CompressionClientServer: []string{"none"}}
	got := Evaluate("balanced", p, a, "2026-12-31")
	if len(got) != 1 || got[0].Algorithm != "arcfour128" || got[0].Level != "remove" || got[0].Source == "" {
		t.Fatalf("findings: %+v", got)
	}
	unknown := UnclassifiedAlgorithms(p, a, "2026-12-31")
	if len(unknown) != 1 || unknown[0].Algorithm != "custom-kex" {
		t.Fatalf("unclassified: %+v", unknown)
	}
}
func TestRecognizedCustomRuleHasNoFinding(t *testing.T) {
	p := Profile{Rules: []Rule{{Category: "cipher", Algorithm: "custom", Level: "recognized", Message: "Reviewed locally"}}}
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	a := sshprobe.Algorithms{CiphersServerClient: []string{"custom"}}
	if got := Evaluate("custom", p, a, "2026-12-31"); len(got) != 0 {
		t.Fatalf("unexpected finding: %+v", got)
	}
	if got := UnclassifiedAlgorithms(p, a, "2026-12-31"); len(got) != 0 {
		t.Fatalf("unexpected unclassified: %+v", got)
	}
}
