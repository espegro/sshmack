package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"sshmack/internal/report"
)

func TestScanSnapshotRoundTrip(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}, NoClientAuth: true}
	config.ServerVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			server, _, _, _ := ssh.NewServerConn(conn, config)
			if server != nil {
				_ = server.Close()
			}
			_ = conn.Close()
		}
	}()
	path := filepath.Join(t.TempDir(), "scan.json")
	if err := runScan([]string{"--json", "--no-precheck", "--quiet", "--rate", "0.5", "--profile", "nist", "--as-of", "2028-01-01", "--findings-only", "--os", "ubuntu", "--pq", "yes", "-o", path, listener.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	<-done
	snapshot, err := report.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Hosts) != 1 || snapshot.Hosts[0].Status != "open" || len(snapshot.Hosts[0].HostKeys) != 1 || len(snapshot.Hosts[0].PQKex) == 0 {
		t.Fatalf("snapshot: %+v", snapshot)
	}
	if err := runFleet([]string{"--json", path}); err != nil {
		t.Fatalf("fleet: %v", err)
	}
	if len(snapshot.Hosts[0].Findings) == 0 {
		t.Fatal("expected profile findings")
	}
	if len(snapshot.OutputFilters) != 3 {
		t.Fatalf("missing report filters: %v", snapshot.OutputFilters)
	}
	if snapshot.Settings.RateTargetsPerSecond != 0.5 {
		t.Fatalf("unexpected rate: %v", snapshot.Settings.RateTargetsPerSecond)
	}
	if candidates := snapshot.Hosts[0].Software.OSCandidates; len(candidates) != 1 || candidates[0].OS != "Ubuntu 24.04 Noble Numbat" {
		t.Fatalf("unexpected OS candidates: %+v", candidates)
	}
	if changes := report.Compare(snapshot, snapshot).Changes; len(changes) != 0 {
		t.Fatalf("unexpected changes: %+v", changes)
	}
}

func TestFilteredJSONStillFailsOnScanErrors(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "filtered.json")
	err = runScan([]string{"--json", "--quiet", "--open-only", "--fail-on-errors", "-o", path, address})
	if e, ok := err.(exitError); !ok || e.code != 3 {
		t.Fatalf("expected exit code 3, got %v", err)
	}
	snapshot, err := report.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Hosts) != 0 || len(snapshot.OutputFilters) != 1 {
		t.Fatalf("unexpected filtered snapshot: %+v", snapshot)
	}
}
