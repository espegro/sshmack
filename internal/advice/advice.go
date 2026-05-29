package advice

import (
	"fmt"
	"strings"

	"sshmack/internal/sshprobe"
)

type Finding struct {
	Level    string `json:"level"`
	Category string `json:"category"`
	Message  string `json:"message"`
}

type Policy string

const (
	PolicyBalanced Policy = "balanced"
	PolicyModern   Policy = "modern"
	PolicyLegacy   Policy = "legacy"
)

var remove = map[string]string{
	"diffie-hellman-group1-sha1":  "uses weak 1024-bit DH and SHA-1",
	"diffie-hellman-group14-sha1": "uses SHA-1; prefer SHA-2 or curve-based KEX",
	"ssh-rsa":                     "uses RSA/SHA-1 signatures in many contexts",
	"ssh-dss":                     "DSA is obsolete",
	"3des-cbc":                    "legacy cipher with small block size",
	"arcfour":                     "RC4 is obsolete",
	"arcfour128":                  "RC4 is obsolete",
	"arcfour256":                  "RC4 is obsolete",
	"aes128-cbc":                  "CBC mode is legacy for SSH",
	"aes192-cbc":                  "CBC mode is legacy for SSH",
	"aes256-cbc":                  "CBC mode is legacy for SSH",
	"hmac-md5":                    "MD5 MAC is obsolete",
	"hmac-md5-96":                 "MD5 MAC is obsolete",
	"hmac-sha1-96":                "truncated SHA-1 MAC is legacy",
	"none":                        "disables protection for this category",
}

var modernExtraRemove = map[string]string{
	"hmac-sha1":                 "SHA-1 MAC is not appropriate for modern profiles",
	"hmac-sha1-etm@openssh.com": "SHA-1 MAC is not appropriate for modern profiles",
}

var preferred = map[string][]string{
	"kex":     {"curve25519-sha256", "curve25519-sha256@libssh.org", "sntrup761x25519-sha512@openssh.com"},
	"hostkey": {"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"},
	"cipher":  {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com"},
	"mac":     {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"},
}

func Evaluate(a sshprobe.Algorithms) []Finding {
	return EvaluateWithPolicy(a, PolicyBalanced)
}

func EvaluateWithPolicy(a sshprobe.Algorithms, policy Policy) []Finding {
	var out []Finding
	out = append(out, checkList(policy, "kex", a.Kex)...)
	out = append(out, checkList(policy, "hostkey", a.ServerHostKey)...)
	out = append(out, checkList(policy, "cipher c2s", a.CiphersClientServer)...)
	out = append(out, checkList(policy, "cipher s2c", a.CiphersServerClient)...)
	out = append(out, checkList(policy, "mac c2s", a.MACsClientServer)...)
	out = append(out, checkList(policy, "mac s2c", a.MACsServerClient)...)
	if policy != PolicyLegacy {
		out = append(out, checkPreferred("kex", a.Kex)...)
		out = append(out, checkPreferred("hostkey", a.ServerHostKey)...)
		out = append(out, checkPreferred("cipher", append(a.CiphersClientServer, a.CiphersServerClient...))...)
		out = append(out, checkPreferred("mac", append(a.MACsClientServer, a.MACsServerClient...))...)
	}
	return out
}

func checkList(policy Policy, category string, values []string) []Finding {
	var out []Finding
	for _, v := range values {
		if reason, ok := remove[v]; ok {
			out = append(out, Finding{
				Level:    "remove",
				Category: category,
				Message:  fmt.Sprintf("%s: %s", v, reason),
			})
			continue
		}
		if policy == PolicyModern {
			if reason, ok := modernExtraRemove[v]; ok {
				out = append(out, Finding{
					Level:    "remove",
					Category: category,
					Message:  fmt.Sprintf("%s: %s", v, reason),
				})
				continue
			}
		}
		if policy != PolicyLegacy && strings.Contains(v, "sha1") && !strings.Contains(v, "sha1-96") {
			if _, already := remove[v]; !already {
				out = append(out, Finding{
					Level:    "review",
					Category: category,
					Message:  fmt.Sprintf("%s uses SHA-1; verify it is still required", v),
				})
			}
		}
	}
	return out
}

func checkPreferred(category string, values []string) []Finding {
	for _, want := range preferred[category] {
		for _, got := range values {
			if got == want {
				return nil
			}
		}
	}
	return []Finding{{
		Level:    "add",
		Category: category,
		Message:  fmt.Sprintf("add at least one preferred %s algorithm: %s", category, strings.Join(preferred[category], ", ")),
	}}
}
