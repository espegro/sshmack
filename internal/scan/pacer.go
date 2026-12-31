package scan

import (
	"context"
	"fmt"
	"math"
	"time"
)

// Pacer spaces target starts. A nil Pacer imposes no limit.
type Pacer struct {
	gate     chan struct{}
	interval time.Duration
	next     time.Time
}

// NewPacer creates a shared target-start pacer; zero disables pacing.
func NewPacer(rate float64) (*Pacer, error) {
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 || rate > 1_000_000 || rate > 0 && rate < 0.001 {
		return nil, fmt.Errorf("invalid rate %v: use 0 (unlimited) or 0.001 to 1000000 targets per second", rate)
	}
	if rate == 0 {
		return nil, nil
	}
	p := &Pacer{gate: make(chan struct{}, 1), interval: time.Duration(math.Ceil(float64(time.Second) / rate))}
	p.gate <- struct{}{}
	return p, nil
}

// Wait waits for the next target-start slot, or for ctx to be canceled.
func (p *Pacer) Wait(ctx context.Context) error {
	if p == nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.gate:
	}
	defer func() { p.gate <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay := time.Until(p.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.next = time.Now().Add(p.interval)
	return nil
}
