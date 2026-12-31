package bannerdb

import (
	"regexp"
)

type Guess struct {
	Product      string        `json:"product,omitempty"`
	Version      string        `json:"version,omitempty"`
	OS           string        `json:"os,omitempty"`
	Info         string        `json:"info,omitempty"`
	Device       string        `json:"device,omitempty"`
	CPE          string        `json:"cpe,omitempty"`
	Confidence   string        `json:"confidence"`
	Evidence     string        `json:"evidence,omitempty"`
	OSCandidates []OSCandidate `json:"os_candidates,omitempty"`
}

type rule struct {
	re         *regexp.Regexp
	product    string
	os         string
	confidence string
	versionIdx int
	osIdx      int
}

var ubuntuMarker = regexp.MustCompile(`(?i)\bUbuntu-`)
var debianMarker = regexp.MustCompile(`(?i)\bDebian-`)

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
		got.Evidence = "Nmap-derived SSH banner pattern"
		if got.OS == "" || got.OS == "Linux" {
			switch {
			case ubuntuMarker.MatchString(banner):
				got.OS = "Ubuntu Linux (possible)"
				got.Evidence += "; Ubuntu package marker"
			case debianMarker.MatchString(banner):
				got.OS = "Debian Linux (possible)"
				got.Evidence += "; Debian package marker"
			}
		}
		return withDefaultBannerCandidates(got, banner)
	}
	for _, r := range rules {
		m := r.re.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		g := Guess{Product: r.product, OS: r.os, Confidence: r.confidence, Evidence: "SSH banner pattern"}
		if r.versionIdx > 0 && len(m) > r.versionIdx {
			g.Version = m[r.versionIdx]
		}
		if r.osIdx > 0 && len(m) > r.osIdx {
			g.OS = r.os + " " + m[r.osIdx]
		}
		return withDefaultBannerCandidates(g, banner)
	}
	return withDefaultBannerCandidates(Guess{Confidence: "unknown"}, banner)
}

func withDefaultBannerCandidates(g Guess, banner string) Guess {
	candidates := matchDefaultBanner(banner)
	if len(candidates) == 0 {
		return g
	}
	g.OSCandidates = candidates
	if len(candidates) == 1 {
		g.OS = candidates[0].OS + " (possible)"
	} else {
		// Multiple releases, or even distributions, may share a banner.
		g.OS = ""
	}
	if g.Evidence != "" {
		g.Evidence += "; "
	}
	g.Evidence += "ssh-default-banners " + candidates[0].Match + " match"
	return g
}
