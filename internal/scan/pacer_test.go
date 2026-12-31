package scan

import (
	"context"
	"math"
	"testing"
	"time"

	"sshmack/internal/target"
)

func TestPacerRateValidation(t *testing.T) {
	for _, rate := range []float64{-1, math.NaN(), math.Inf(1), 0.0001, 1000001} {
		if _, err := NewPacer(rate); err == nil {
			t.Errorf("NewPacer(%v): expected error", rate)
		}
	}
	if p, err := NewPacer(0); err != nil || p != nil {
		t.Fatalf("zero rate: %v %v", p, err)
	}
	if p, err := NewPacer(0.5); err != nil || p == nil {
		t.Fatalf("fractional rate: %v %v", p, err)
	}
}

func TestPacerWaitRespectsCancellation(t *testing.T) {
	p, err := NewPacer(0.001)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := p.Wait(ctx); err != context.DeadlineExceeded {
		t.Fatalf("wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
}

func TestScanPacesStartsBeforePerTargetTimeout(t *testing.T) {
	p, err := NewPacer(20)
	if err != nil {
		t.Fatal(err)
	}
	starts := make(chan time.Time, 3)
	opts := Options{Pacer: p, Concurrency: 3, Timeout: 10 * time.Millisecond, Precheck: "none", Ping: true, PingTimeout: time.Second,
		pingProbe: func(ctx context.Context, _ string, _ time.Duration) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			starts <- time.Now()
			return false, nil
		}}
	targets := []target.Target{{Host: "one", Port: 22}, {Host: "two", Port: 22}, {Host: "three", Port: 22}}
	start := time.Now()
	results := Run(context.Background(), targets, opts)
	elapsed := time.Since(start)
	if len(results) != 3 {
		t.Fatalf("got %d results", len(results))
	}
	for _, r := range results {
		if r.Status != "icmp-no-reply" {
			t.Fatalf("pacing consumed target timeout: %+v", r)
		}
	}
	if elapsed < 90*time.Millisecond {
		t.Fatalf("three target starts were not paced: %s", elapsed)
	}
	if len(starts) != 3 {
		t.Fatalf("got %d target starts", len(starts))
	}
}
