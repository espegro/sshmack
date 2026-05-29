package advice

import (
	"testing"

	"sshmack/internal/sshprobe"
)

func TestEvaluateFlagsWeakAlgorithms(t *testing.T) {
	got := Evaluate(sshprobe.Algorithms{
		Kex:                 []string{"diffie-hellman-group1-sha1"},
		ServerHostKey:       []string{"ssh-rsa"},
		CiphersClientServer: []string{"3des-cbc"},
		CiphersServerClient: []string{"3des-cbc"},
		MACsClientServer:    []string{"hmac-md5"},
		MACsServerClient:    []string{"hmac-md5"},
	})
	var removeCount int
	for _, finding := range got {
		if finding.Level == "remove" {
			removeCount++
		}
	}
	if removeCount < 4 {
		t.Fatalf("remove findings=%d, want at least 4: %+v", removeCount, got)
	}
}
