package bannerdb

import "testing"

func TestMatchUbuntuOpenSSH(t *testing.T) {
	got := Match("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
	if got.Product != "OpenSSH" || got.Version == "" || got.OS == "" {
		t.Fatalf("unexpected guess: %+v", got)
	}
}

func TestMatchNmapDebianOpenSSH(t *testing.T) {
	got := Match("SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u7")
	if got.Confidence != "nmap-snapshot" {
		t.Fatalf("confidence=%q, want nmap-snapshot", got.Confidence)
	}
	if got.Product != "OpenSSH" || got.Version != "6.0p1 Debian 4+deb7u7" || len(got.OSCandidates) == 0 {
		t.Fatalf("unexpected guess: %+v", got)
	}
	if got.CPE != "cpe:/a:openbsd:openssh:6.0p1/" {
		t.Fatalf("cpe=%q", got.CPE)
	}
}

func TestMatchNmapWindowsOpenSSH(t *testing.T) {
	got := Match("SSH-2.0-OpenSSH_for_Windows_9.5")
	if got.Product != "OpenSSH" || got.Version == "" {
		t.Fatalf("unexpected guess: %+v", got)
	}
}

func TestMatchUnknown(t *testing.T) {
	got := Match("SSH-2.0-custom")
	if got.Confidence != "unknown" {
		t.Fatalf("confidence=%q, want unknown", got.Confidence)
	}
}

func TestDefaultBannerCandidates(t *testing.T) {
	tests := []struct {
		name, banner, kind string
		want               []string
	}{
		{"Ubuntu exact", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "exact", []string{"Ubuntu 24.04 Noble Numbat"}},
		{"Ubuntu package update", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "package-build", []string{"Ubuntu 22.04 Jammy Jellyfish"}},
		{"FreeBSD ambiguous", "SSH-2.0-OpenSSH_7.9 FreeBSD-20200214", "exact", []string{"FreeBSD 12.2-RELEASE", "FreeBSD 12.3-RELEASE", "FreeBSD 13.0-RELEASE"}},
		{"Debian and Raspbian ambiguity", "SSH-2.0-OpenSSH_6.0p1 Debian-4", "exact", []string{"Debian 7.0 Wheezy", "Raspbian (Debian 7 \"Wheezy\" based)"}},
		{"unknown build", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-99", "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Match(tc.banner)
			if len(got.OSCandidates) != len(tc.want) {
				t.Fatalf("candidates = %+v, want %v", got.OSCandidates, tc.want)
			}
			for i, want := range tc.want {
				c := got.OSCandidates[i]
				if c.OS != want || c.Match != tc.kind || c.Source != "ssh-default-banners" {
					t.Errorf("candidate = %+v, want %q (%s)", c, want, tc.kind)
				}
			}
			if len(tc.want) > 1 && got.OS != "" {
				t.Errorf("ambiguous result has a single OS: %q", got.OS)
			}
		})
	}
}
