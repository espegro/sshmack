package profile

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"sshmack/internal/sshprobe"
)

const nistSource = "https://csrc.nist.gov/projects/crypto-transitions/timelines"

type Rule struct {
	Category  string `json:"category"`
	Algorithm string `json:"algorithm"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	From      string `json:"from,omitempty"`
	Until     string `json:"until,omitempty"`
	Source    string `json:"source,omitempty"`
}
type Profile struct {
	Description string `json:"description"`
	Rules       []Rule `json:"rules"`
}
type Config struct {
	Profiles map[string]Profile `json:"profiles"`
}
type Finding struct {
	Profile   string `json:"profile"`
	Category  string `json:"category"`
	Algorithm string `json:"algorithm"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	Source    string `json:"source,omitempty"`
}

func Builtins() map[string]Profile {
	profiles := map[string]Profile{
		"balanced": {Description: "Practical SSH algorithm hygiene", Rules: []Rule{
			{Category: "kex", Algorithm: "mlkem768x25519-sha256", Level: "info", Message: "Advertises hybrid post-quantum key exchange; successful negotiation is not established by advertisement"},
			{Category: "kex", Algorithm: "diffie-hellman-group1-sha1", Level: "remove", Message: "1024-bit Diffie-Hellman and SHA-1 are legacy"},
			{Category: "kex", Algorithm: "diffie-hellman-group14-sha1", Level: "remove", Message: "SHA-1 key exchange is legacy"},
			{Category: "hostkey", Algorithm: "ssh-rsa", Level: "remove", Message: "RSA/SHA-1 signatures are legacy"},
			{Category: "hostkey", Algorithm: "ssh-dss", Level: "remove", Message: "DSA is obsolete"},
			{Category: "cipher", Algorithm: "3des-cbc", Level: "remove", Message: "3DES is obsolete"},
			{Category: "mac", Algorithm: "hmac-md5", Level: "remove", Message: "MD5 MAC is obsolete"},
		}},
		"nist": {Description: "Selected NIST transition indicators; not a compliance certification", Rules: []Rule{
			{Category: "kex", Algorithm: "mlkem768x25519-sha256", Level: "info", Message: "Advertises hybrid ML-KEM key exchange; the algorithm name alone does not establish NIST compliance", Source: nistSource},
			{Category: "cipher", Algorithm: "3des-cbc", Level: "remove", Message: "TDEA encryption is disallowed in the NIST transition timeline", Source: nistSource},
			{Category: "mac", Algorithm: "hmac-sha1", Level: "review", Message: "HMAC using SHA-1 is deprecated for new protection in the NIST transition timeline", Until: "2030-12-31", Source: nistSource},
			{Category: "mac", Algorithm: "hmac-sha1", Level: "remove", Message: "HMAC using SHA-1 is disallowed for new protection from 2031 under the NIST transition timeline", From: "2031-01-01", Source: nistSource},
			{Category: "kex", Algorithm: "curve25519-sha256", Level: "review", Message: "Classical key exchange: review the NIST transition timeline and scheme applicability", Source: nistSource},
			{Category: "hostkey", Algorithm: "ssh-ed25519", Level: "review", Message: "Ed25519 is deprecated for new signatures in the NIST transition timeline", Until: "2027-12-31", Source: nistSource},
			{Category: "hostkey", Algorithm: "ecdsa-sha2-nistp256", Level: "review", Message: "P-256 is deprecated for new signatures in the NIST transition timeline", Until: "2027-12-31", Source: nistSource},
			{Category: "hostkey", Algorithm: "ssh-ed25519", Level: "remove", Message: "NIST timeline disallows new signatures from 2028, subject to its conditions", From: "2028-01-01", Source: nistSource},
			{Category: "hostkey", Algorithm: "ecdsa-sha2-nistp256", Level: "remove", Message: "NIST timeline disallows new signatures from 2028, subject to its conditions", From: "2028-01-01", Source: nistSource},
		}},
	}
	balanced := profiles["balanced"]
	rfcRC4 := "https://datatracker.ietf.org/doc/html/rfc8758"
	rfcKEX := "https://datatracker.ietf.org/doc/html/rfc9142"
	for _, algorithm := range []string{"arcfour", "arcfour128", "arcfour256"} {
		balanced.Rules = append(balanced.Rules, Rule{Category: "cipher", Algorithm: algorithm, Level: "remove", Message: "RC4 is deprecated for SSH; plan removal after checking client compatibility", Source: rfcRC4})
	}
	for _, algorithm := range []string{"aes128-cbc", "aes192-cbc", "aes256-cbc"} {
		balanced.Rules = append(balanced.Rules, Rule{Category: "cipher", Algorithm: algorithm, Level: "review", Message: "CBC mode is a legacy SSH configuration; review compatibility and available alternatives"})
	}
	for _, algorithm := range []string{"hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com"} {
		balanced.Rules = append(balanced.Rules, Rule{Category: "mac", Algorithm: algorithm, Level: "remove", Message: "MD5-based SSH MAC is legacy; plan replacement after checking compatibility"})
	}
	for _, algorithm := range []string{"hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com"} {
		balanced.Rules = append(balanced.Rules, Rule{Category: "mac", Algorithm: algorithm, Level: "review", Message: "SHA-1-based MAC is legacy; review compatibility and migration options"})
	}
	for _, algorithm := range []string{"diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"} {
		if algorithm == "diffie-hellman-group14-sha1" {
			continue
		}
		balanced.Rules = append(balanced.Rules, Rule{Category: "kex", Algorithm: algorithm, Level: "remove", Message: "SHA-1 key exchange is legacy; check client compatibility before removal", Source: rfcKEX})
	}
	for _, category := range []string{"cipher", "mac"} {
		balanced.Rules = append(balanced.Rules, Rule{Category: category, Algorithm: "none", Level: "remove", Message: "Disables protection in this SSH algorithm category"})
	}
	for _, group := range []struct {
		category   string
		algorithms []string
	}{
		{"kex", []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "ext-info-s", "kex-strict-s-v00@openssh.com"}},
		{"hostkey", []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512"}},
		{"cipher", []string{"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"}},
		{"mac", []string{"hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "umac-128-etm@openssh.com"}},
		{"compression", []string{"none", "zlib", "zlib@openssh.com"}},
	} {
		for _, algorithm := range group.algorithms {
			balanced.Rules = append(balanced.Rules, Rule{Category: group.category, Algorithm: algorithm, Level: "recognized", Message: "Recognized by this profile; no separate finding"})
		}
	}
	for i := range balanced.Rules {
		rule := &balanced.Rules[i]
		if rule.Source != "" {
			continue
		}
		switch {
		case rule.Category == "kex" && (rule.Algorithm == "diffie-hellman-group1-sha1" || rule.Algorithm == "diffie-hellman-group14-sha1"):
			rule.Source = rfcKEX
		case rule.Category == "cipher" && rule.Algorithm == "3des-cbc":
			rule.Source = nistSource
		case rule.Category == "hostkey" && (rule.Algorithm == "ssh-rsa" || rule.Algorithm == "ssh-dss"):
			rule.Source = "https://www.openssh.com/legacy.html"
		default:
			rule.Source = "sshmack balanced profile (local policy)"
		}
	}
	profiles["balanced"] = balanced
	return profiles

}
func Load(path string) (map[string]Profile, error) {
	profiles := Builtins()
	if path == "" {
		return profiles, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cfg Config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("config: expected one JSON object")
	}
	for name, p := range cfg.Profiles {
		if name == "" {
			return nil, fmt.Errorf("empty profile name")
		}
		if err = Validate(p); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
		profiles[name] = p
	}
	return profiles, nil
}
func Validate(p Profile) error {
	for i, r := range p.Rules {
		switch r.Category {
		case "kex", "hostkey", "cipher", "mac", "compression":
		default:
			return fmt.Errorf("rule %d: invalid category %q", i+1, r.Category)
		}
		switch r.Level {
		case "recognized", "info", "review", "remove":
		default:
			return fmt.Errorf("rule %d: invalid level %q", i+1, r.Level)
		}
		if r.Algorithm == "" || r.Message == "" {
			return fmt.Errorf("rule %d: algorithm and message required", i+1)
		}
		for _, v := range []string{r.From, r.Until} {
			if v != "" {
				if _, err := time.Parse("2006-01-02", v); err != nil {
					return fmt.Errorf("rule %d: invalid date %q", i+1, v)
				}
			}
		}
		if r.From != "" && r.Until != "" && r.From > r.Until {
			return fmt.Errorf("rule %d: from after until", i+1)
		}
	}
	return nil
}
func Evaluate(name string, p Profile, a sshprobe.Algorithms, date string) []Finding {
	lists := map[string][]string{"kex": a.Kex, "hostkey": a.ServerHostKey, "cipher": append(append([]string{}, a.CiphersClientServer...), a.CiphersServerClient...), "mac": append(append([]string{}, a.MACsClientServer...), a.MACsServerClient...), "compression": append(append([]string{}, a.CompressionClientServer...), a.CompressionServerClient...)}
	var findings []Finding
	for _, r := range p.Rules {
		if r.Level == "recognized" || r.From != "" && date < r.From || r.Until != "" && date > r.Until {
			continue
		}
		for _, v := range lists[r.Category] {
			if v == r.Algorithm {
				findings = append(findings, Finding{name, r.Category, r.Algorithm, r.Level, r.Message, r.Source})
				break
			}
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].Algorithm < findings[j].Algorithm
	})
	return findings
}

type Unclassified struct {
	Category  string `json:"category"`
	Algorithm string `json:"algorithm"`
}

// UnclassifiedAlgorithms identifies advertised names for which a profile has no rule.
func UnclassifiedAlgorithms(p Profile, a sshprobe.Algorithms, date string) []Unclassified {
	lists := map[string][]string{"kex": a.Kex, "hostkey": a.ServerHostKey, "cipher": append(append([]string{}, a.CiphersClientServer...), a.CiphersServerClient...), "mac": append(append([]string{}, a.MACsClientServer...), a.MACsServerClient...), "compression": append(append([]string{}, a.CompressionClientServer...), a.CompressionServerClient...)}
	covered := map[Unclassified]bool{}
	for _, r := range p.Rules {
		if r.From != "" && date < r.From || r.Until != "" && date > r.Until {
			continue
		}
		covered[Unclassified{r.Category, r.Algorithm}] = true
	}
	var out []Unclassified
	seen := map[Unclassified]bool{}
	for _, category := range []string{"kex", "hostkey", "cipher", "mac", "compression"} {
		for _, name := range lists[category] {
			item := Unclassified{category, name}
			if !covered[item] && !seen[item] {
				out = append(out, item)
				seen[item] = true
			}
		}
	}
	return out
}
