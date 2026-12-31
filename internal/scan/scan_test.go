package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"sshmack/internal/target"
)

func TestScanRetainsBannerWhenServerDisconnects(t *testing.T) {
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
		fmt.Fprint(conn, "SSH-2.0-OpenSSH_9.0\r\n")
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	results := Run(context.Background(), []target.Target{{Host: host, Port: port}}, Options{Precheck: "none", Timeout: time.Second})
	<-done
	if len(results) != 1 || results[0].Error == "" || results[0].Banner != "SSH-2.0-OpenSSH_9.0" || results[0].Software.Product != "OpenSSH" {
		t.Fatalf("unexpected result: %+v", results)
	}
}

func TestPingNoReplySkipsSSHWithoutDeclaringHostDown(t *testing.T) {
	called := false
	options := Options{Ping: true, PingTimeout: time.Second, Timeout: time.Second, Precheck: "none", pingProbe: func(_ context.Context, host string, timeout time.Duration) (bool, error) {
		called = true
		return false, nil
	}}
	results := Run(context.Background(), []target.Target{{Host: "127.0.0.1", Port: 22}}, options)
	if !called || len(results) != 1 || results[0].Status != "icmp-no-reply" || !strings.Contains(results[0].Error, "may still be reachable") {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestPingFailureReportedSeparately(t *testing.T) {
	options := Options{Ping: true, Timeout: time.Second, Precheck: "none", pingProbe: func(_ context.Context, host string, timeout time.Duration) (bool, error) {
		return false, errors.New("socket unavailable")
	}}
	results := Run(context.Background(), []target.Target{{Host: "127.0.0.1", Port: 22}}, options)
	if len(results) != 1 || results[0].Status != "icmp-error" {
		t.Fatalf("unexpected results: %+v", results)
	}
}
