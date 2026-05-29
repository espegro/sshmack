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
	if got.Product != "OpenSSH" || got.Version != "6.0p1 Debian 4+deb7u7" || got.OS != "Linux" {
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
