package hassh

import (
	"crypto/md5"
	"encoding/hex"
	"strings"

	"sshmack/internal/sshprobe"
)

type Fingerprint struct {
	String string `json:"string"`
	MD5    string `json:"md5"`
}

func Server(a sshprobe.Algorithms) Fingerprint {
	raw := strings.Join([]string{
		strings.Join(a.Kex, ","),
		strings.Join(a.CiphersServerClient, ","),
		strings.Join(a.MACsServerClient, ","),
		strings.Join(a.CompressionServerClient, ","),
	}, ";")
	sum := md5.Sum([]byte(raw))
	return Fingerprint{
		String: raw,
		MD5:    hex.EncodeToString(sum[:]),
	}
}
