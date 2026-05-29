package bannerdb

import (
	"regexp"
)

type Guess struct {
	Product    string `json:"product,omitempty"`
	Version    string `json:"version,omitempty"`
	OS         string `json:"os,omitempty"`
	Info       string `json:"info,omitempty"`
	Device     string `json:"device,omitempty"`
	CPE        string `json:"cpe,omitempty"`
	Confidence string `json:"confidence"`
}

type rule struct {
	re         *regexp.Regexp
	product    string
	os         string
	confidence string
	versionIdx int
	osIdx      int
}

var rules = []rule{
	{regexp.MustCompile(`^SSH-[\d.]+-OpenSSH_([^\s]+)\s+Ubuntu-`), "OpenSSH", "Ubuntu Linux", "pattern", 1, 0},
	{regexp.MustCompile(`^SSH-[\d.]+-OpenSSH_([^\s]+)\s+Debian-`), "OpenSSH", "Debian Linux", "pattern", 1, 0},
	{regexp.MustCompile(`^SSH-[\d.]+-OpenSSH_([^\s]+)\s+FreeBSD-([^\s]+)`), "OpenSSH", "FreeBSD", "pattern", 1, 2},
	{regexp.MustCompile(`^SSH-[\d.]+-OpenSSH_([^\s]+)`), "OpenSSH", "", "generic", 1, 0},
	{regexp.MustCompile(`^SSH-[\d.]+-dropbear_([^\s]+)`), "Dropbear SSH", "embedded/Linux", "pattern", 1, 0},
	{regexp.MustCompile(`^SSH-[\d.]+-libssh-([^\s]+)`), "libssh", "", "pattern", 1, 0},
	{regexp.MustCompile(`^SSH-[\d.]+-RomSShell_([^\s]+)`), "RomSShell", "embedded", "pattern", 1, 0},
}

func Match(banner string) Guess {
	if got := matchNmap(banner); got.Confidence != "" {
		return got
	}
	for _, r := range rules {
		m := r.re.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		g := Guess{Product: r.product, OS: r.os, Confidence: r.confidence}
		if r.versionIdx > 0 && len(m) > r.versionIdx {
			g.Version = m[r.versionIdx]
		}
		if r.osIdx > 0 && len(m) > r.osIdx {
			g.OS = r.os + " " + m[r.osIdx]
		}
		return g
	}
	return Guess{Confidence: "unknown"}
}
