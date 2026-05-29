package hassh

import (
	"crypto/md5"
	"encoding/hex"
	"testing"

	"sshmack/internal/sshprobe"
)

func TestServer(t *testing.T) {
	algos := sshprobe.Algorithms{
		Kex:                     []string{"curve25519-sha256", "ecdh-sha2-nistp256"},
		CiphersServerClient:     []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
		MACsServerClient:        []string{"hmac-sha2-256"},
		CompressionServerClient: []string{"none"},
	}

	got := Server(algos)
	wantString := "curve25519-sha256,ecdh-sha2-nistp256;chacha20-poly1305@openssh.com,aes128-gcm@openssh.com;hmac-sha2-256;none"
	sum := md5.Sum([]byte(wantString))
	wantMD5 := hex.EncodeToString(sum[:])

	if got.String != wantString {
		t.Fatalf("string=%q, want %q", got.String, wantString)
	}
	if got.MD5 != wantMD5 {
		t.Fatalf("md5=%q, want %q", got.MD5, wantMD5)
	}
}
