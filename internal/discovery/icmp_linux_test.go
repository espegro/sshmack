//go:build linux

package discovery

import (
	"context"
	"testing"
	"time"
)

func TestPingLoopback(t *testing.T) {
	if err := CheckSupport(); err != nil {
		t.Skipf("ICMP ping socket is unavailable in this environment: %v", err)
	}
	ok, err := Ping(context.Background(), "127.0.0.1", time.Second)
	if err != nil || !ok {
		t.Fatalf("Ping loopback = %v, %v", ok, err)
	}
}
func TestPingCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ok, err := Ping(ctx, "127.0.0.1", time.Second)
	if ok || err == nil {
		t.Fatalf("cancelled Ping = %v, %v", ok, err)
	}
}
