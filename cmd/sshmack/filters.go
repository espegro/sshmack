package main

import (
	"fmt"
	"io"
	"strings"

	"sshmack/internal/report"
)

type outputFilters struct {
	OpenOnly     bool
	MismatchOnly bool
	FindingsOnly bool
	MinLevel     string
	ErrorsOnly   bool
	OS           string
	PQ           string
}

func (f outputFilters) validate() error {
	switch f.MinLevel {
	case "info", "review", "remove":
	default:
		return fmt.Errorf("invalid --min-level %q (choose info, review, or remove)", f.MinLevel)
	}
	switch f.PQ {
	case "all", "yes", "no", "unknown":
	default:
		return fmt.Errorf("invalid --pq %q (choose all, yes, no, or unknown)", f.PQ)
	}
	return nil
}
func severity(level string) int {
	switch level {
	case "info":
		return 1
	case "review":
		return 2
	case "remove":
		return 3
	}
	return 0
}
func (f outputFilters) matches(h report.Host) bool {
	if f.OpenOnly && h.Status != "open" {
		return false
	}
	if f.MismatchOnly && (h.Compliance == nil || h.Compliance.Match) {
		return false
	}
	if f.FindingsOnly {
		found := false
		for _, finding := range h.Findings {
			if severity(finding.Level) >= severity(f.MinLevel) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.ErrorsOnly && !hasError(h) {
		return false
	}
	if f.OS != "" {
		match := strings.Contains(strings.ToLower(h.Software.OS), strings.ToLower(f.OS))
		for _, c := range h.Software.OSCandidates {
			if strings.Contains(strings.ToLower(c.OS), strings.ToLower(f.OS)) {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}
	if f.PQ != "all" {
		pq := "unknown"
		if h.Status == "open" {
			pq = "no"
			if len(h.PQKex) > 0 {
				pq = "yes"
			}
		}
		if f.PQ != pq {
			return false
		}
	}
	return true
}
func hasError(h report.Host) bool {
	return h.HostKeyError != "" || (h.Status != "open" && h.Status != "closed")
}
func (f outputFilters) names() []string {
	var out []string
	if f.OpenOnly {
		out = append(out, "open-only")
	}
	if f.MismatchOnly {
		out = append(out, "mismatch-only")
	}
	if f.FindingsOnly {
		out = append(out, "findings-only:"+f.MinLevel)
	}
	if f.ErrorsOnly {
		out = append(out, "errors-only")
	}
	if f.OS != "" {
		out = append(out, "os:"+f.OS)
	}
	if f.PQ != "all" {
		out = append(out, "pq:"+f.PQ)
	}
	return out
}

func printCompact(w io.Writer, h report.Host) error {
	osName := h.Software.OS
	if osName == "" && len(h.Software.OSCandidates) > 0 {
		parts := make([]string, 0, len(h.Software.OSCandidates))
		for _, c := range h.Software.OSCandidates {
			parts = append(parts, c.OS)
		}
		osName = strings.Join(parts, " | ") + " (possible)"
	}
	if osName == "" {
		osName = "unknown"
	}
	counts := map[string]int{}
	for _, f := range h.Findings {
		counts[f.Level]++
	}
	pq := "unknown"
	if h.Status == "open" {
		pq = "none recognized"
		if len(h.PQKex) > 0 {
			pq = "advertised"
		}
	}
	extra := ""
	if h.Error != "" {
		extra = " error=" + strings.ReplaceAll(h.Error, "\n", " ")
	} else if h.HostKeyError != "" {
		extra = " hostkey_error=" + strings.ReplaceAll(h.HostKeyError, "\n", " ")
	}
	_, err := fmt.Fprintf(w, "%s [%s] os=%s findings=remove:%d,review:%d,info:%d pq=%s%s\n", h.Target, h.Status, osName, counts["remove"], counts["review"], counts["info"], pq, extra)
	return err
}
