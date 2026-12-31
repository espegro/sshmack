package scan

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"sshmack/internal/advice"
	"sshmack/internal/bannerdb"
	"sshmack/internal/compliance"
	"sshmack/internal/discovery"
	"sshmack/internal/hassh"
	"sshmack/internal/sshprobe"
	"sshmack/internal/target"
)

type Options struct {
	Timeout         time.Duration
	Concurrency     int
	Pacer           *Pacer
	Precheck        string
	PrecheckTimeout time.Duration
	Ping            bool
	PingTimeout     time.Duration
	pingProbe       func(context.Context, string, time.Duration) (bool, error)
	Policy          advice.Policy
	Baselines       []compliance.Baseline
	OnPhase         func(target string, phase string)
	Progress        func(done int, total int, result Result)
	OnResult        func(result Result)
}

type Result struct {
	Target       string                 `json:"target"`
	Status       string                 `json:"status"`
	Banner       string                 `json:"banner,omitempty"`
	Software     bannerdb.Guess         `json:"software"`
	HASSH        hassh.Fingerprint      `json:"hassh_server"`
	Algorithms   sshprobe.Algorithms    `json:"algorithms"`
	HostKeys     []sshprobe.HostKey     `json:"host_keys,omitempty"`
	HostKeyError string                 `json:"host_key_error,omitempty"`
	Advice       []advice.Finding       `json:"advice,omitempty"`
	Compliance   *compliance.Comparison `json:"compliance,omitempty"`
	Error        string                 `json:"error,omitempty"`
}

func Run(ctx context.Context, targets []target.Target, opts Options) []Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 32
	}
	if opts.Precheck == "" {
		opts.Precheck = "tcp"
	}
	if opts.PrecheckTimeout <= 0 {
		opts.PrecheckTimeout = minDuration(opts.Timeout, 750*time.Millisecond)
	}
	if opts.PingTimeout <= 0 {
		opts.PingTimeout = minDuration(opts.Timeout, time.Second)
	}
	if opts.Policy == "" {
		opts.Policy = advice.PolicyBalanced
	}

	jobs := make(chan target.Target)
	results := make(chan Result)
	var wg sync.WaitGroup

	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if err := opts.Pacer.Wait(ctx); err != nil {
					return
				}
				results <- probeOne(ctx, t, opts)
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, t := range targets {
			select {
			case <-ctx.Done():
				return
			case jobs <- t:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var out []Result
	for result := range results {
		out = append(out, result)
		if opts.Progress != nil {
			opts.Progress(len(out), len(targets), result)
		}
		if opts.OnResult != nil {
			opts.OnResult(result)
		}
	}
	return out
}

func probeOne(ctx context.Context, t target.Target, opts Options) Result {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	address := t.String()
	result := Result{Target: address, Status: "unknown"}
	if opts.Ping {
		reportPhase(opts, address, "icmp")
		ping := opts.pingProbe
		if ping == nil {
			ping = discovery.Ping
		}
		replied, err := ping(ctx, t.Host, opts.PingTimeout)
		if err != nil {
			result.Status = "icmp-error"
			result.Error = "ICMP discovery failed: " + err.Error()
			return result
		}
		if !replied {
			result.Status = "icmp-no-reply"
			result.Error = "no ICMP echo reply; SSH was not checked and the host may still be reachable"
			return result
		}
	}
	if opts.Precheck == "tcp" {
		reportPhase(opts, address, "precheck")
		if err := reachable(ctx, address, opts.PrecheckTimeout); err != nil {
			result.Status = classifyDialError(err)
			result.Error = "precheck failed: " + err.Error()
			return result
		}
	}
	probe, err := sshprobe.ProbeWithProgress(ctx, address, opts.Timeout, func(phase string) {
		reportPhase(opts, address, phase)
	})
	result.Banner = probe.Banner
	if probe.Banner != "" {
		result.Software = bannerdb.Match(probe.Banner)
	}
	if err != nil {
		result.Status = classifyProbeError(err)
		result.Error = err.Error()
		return result
	}
	result.Status = "open"
	result.Banner = probe.Banner
	result.Software = bannerdb.Match(probe.Banner)
	result.Algorithms = probe.Algorithms
	result.HASSH = hassh.Server(probe.Algorithms)
	result.HostKeys = probe.HostKeys
	result.HostKeyError = probe.HostKeyError
	result.Advice = advice.EvaluateWithPolicy(probe.Algorithms, opts.Policy)
	if len(opts.Baselines) > 0 {
		c := compliance.CompareAny(opts.Baselines, probe.Algorithms)
		result.Compliance = &c
	}
	return result
}

func reportPhase(opts Options, target string, phase string) {
	if opts.OnPhase != nil {
		opts.OnPhase(target, phase)
	}
}

func reachable(ctx context.Context, address string, timeout time.Duration) error {
	var d net.Dialer
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	_ = c.Close()
	return nil
}

func classifyProbeError(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	switch {
	case contains(msg, "connection refused"):
		return "closed"
	case contains(msg, "no route to host"), contains(msg, "network is unreachable"):
		return "unreachable"
	case contains(msg, "no SSH banner"), contains(msg, "expected SSH_MSG_KEXINIT"):
		return "non-ssh"
	default:
		return "ssh-error"
	}
}

func classifyDialError(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "filtered"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "filtered"
	}
	msg := err.Error()
	switch {
	case contains(msg, "connection refused"):
		return "closed"
	case contains(msg, "no route to host"), contains(msg, "network is unreachable"):
		return "unreachable"
	default:
		return "filtered"
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || strings.Contains(strings.ToLower(s), sub)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
