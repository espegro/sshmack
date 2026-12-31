package sshprobe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"

	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbeRetainsBannerOnEarlyDisconnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "SSH-2.0-example\r\n")
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
	}()
	result, err := Probe(context.Background(), listener.Addr().String(), time.Second)
	<-done
	if err == nil {
		t.Fatal("expected error after disconnect")
	}
	if result.Banner != "SSH-2.0-example" {
		t.Fatalf("banner = %q", result.Banner)
	}
}

func TestHostKeyProbeHonorsTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()
	start := time.Now()
	keys, err := probeHostKey(context.Background(), listener.Addr().String(), 100*time.Millisecond)
	<-done
	if err == nil || len(keys) != 0 {
		t.Fatalf("keys = %v, err = %v", keys, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout took %s", elapsed)
	}
	if !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected timeout, got %v", err)
	}
}

func TestProbePQOnlyServer(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}, NoClientAuth: true}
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
	result, err := Probe(context.Background(), listener.Addr().String(), time.Second)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Algorithms.Kex) == 0 || result.Algorithms.Kex[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("kex: %v", result.Algorithms.Kex)
	}
	if len(result.HostKeys) == 0 {
		t.Fatalf("host key missing: %s", result.HostKeyError)
	}
}

func TestProbeTimeoutCoversAllPhases(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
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
			time.Sleep(120 * time.Millisecond)
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			server, _, _, _ := ssh.NewServerConn(conn, config)
			if server != nil {
				_ = server.Close()
			}
			_ = conn.Close()
		}
	}()
	started := time.Now()
	result, err := Probe(context.Background(), listener.Addr().String(), 200*time.Millisecond)
	elapsed := time.Since(started)
	_ = listener.Close()
	<-done
	if err != nil {
		t.Fatalf("expected partial result, got %v", err)
	}
	if result.Banner == "" || len(result.Algorithms.Kex) == 0 || result.HostKeyError == "" {
		t.Fatalf("expected algorithms and host key timeout: %+v", result)
	}
	if elapsed > 350*time.Millisecond {
		t.Fatalf("probe exceeded overall timeout: %v", elapsed)
	}
}
