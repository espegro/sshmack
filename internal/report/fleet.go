package report

import (
	"fmt"
	"sort"
)

// FleetSummary groups observations from the hosts present in one saved snapshot.
type FleetSummary struct {
	Profile               string           `json:"profile"`
	EvaluationDate        string           `json:"evaluation_date"`
	OutputFilters         []string         `json:"output_filters,omitempty"`
	MinLevel              string           `json:"min_level"`
	TotalHosts            int              `json:"total_hosts"`
	OpenHosts             int              `json:"open_hosts"`
	NotAssessed           int              `json:"not_assessed"`
	HostsWithFindings     int              `json:"hosts_with_findings"`
	HostsWithUnclassified int              `json:"hosts_with_unclassified"`
	HostKeyErrors         []string         `json:"host_key_errors"`
	Statuses              []StatusGroup    `json:"statuses"`
	PQ                    []StatusGroup    `json:"pq"`
	Findings              []FindingGroup   `json:"findings"`
	Unclassified          []AlgorithmGroup `json:"unclassified"`
}
type StatusGroup struct {
	Status  string   `json:"status"`
	Count   int      `json:"count"`
	Targets []string `json:"targets"`
}
type FindingGroup struct {
	Level     string   `json:"level"`
	Category  string   `json:"category"`
	Algorithm string   `json:"algorithm"`
	Message   string   `json:"message"`
	Source    string   `json:"source,omitempty"`
	Count     int      `json:"count"`
	Targets   []string `json:"targets"`
}
type AlgorithmGroup struct {
	Category  string   `json:"category"`
	Algorithm string   `json:"algorithm"`
	Count     int      `json:"count"`
	Targets   []string `json:"targets"`
}

type findingKey struct{ level, category, algorithm, message, source string }
type algorithmKey struct{ category, algorithm string }

func levelRank(level string) int {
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

func Summarize(snapshot Report, minLevel string) (FleetSummary, error) {
	rank := levelRank(minLevel)
	if rank == 0 {
		return FleetSummary{}, fmt.Errorf("invalid minimum level %q", minLevel)
	}
	out := FleetSummary{Profile: snapshot.Profile, EvaluationDate: snapshot.EvaluationDate, OutputFilters: snapshot.OutputFilters, MinLevel: minLevel, TotalHosts: len(snapshot.Hosts), HostKeyErrors: []string{}, Statuses: []StatusGroup{}, PQ: []StatusGroup{}, Findings: []FindingGroup{}, Unclassified: []AlgorithmGroup{}}
	statuses := map[string][]string{}
	pqGroups := map[string][]string{}
	findings := map[findingKey][]string{}
	unknown := map[algorithmKey][]string{}
	for _, h := range snapshot.Hosts {
		status := h.Status
		if status == "" {
			status = "unknown"
		}
		statuses[status] = append(statuses[status], h.Target)
		pqStatus := "unknown"
		if status == "open" {
			pqStatus = "none_recognized"
			if len(h.PQKex) > 0 {
				pqStatus = "advertised"
			}
		}
		pqGroups[pqStatus] = append(pqGroups[pqStatus], h.Target)
		if status == "open" {
			out.OpenHosts++
		} else {
			out.NotAssessed++
		}
		if h.HostKeyError != "" {
			out.HostKeyErrors = append(out.HostKeyErrors, h.Target)
		}
		hasFinding := false
		seenFindings := map[findingKey]bool{}
		for _, f := range h.Findings {
			if levelRank(f.Level) < rank {
				continue
			}
			key := findingKey{f.Level, f.Category, f.Algorithm, f.Message, f.Source}
			if !seenFindings[key] {
				findings[key] = append(findings[key], h.Target)
				seenFindings[key] = true
			}
			hasFinding = true
		}
		if hasFinding {
			out.HostsWithFindings++
		}
		seenUnknown := map[algorithmKey]bool{}
		for _, u := range h.Unclassified {
			key := algorithmKey{u.Category, u.Algorithm}
			if !seenUnknown[key] {
				unknown[key] = append(unknown[key], h.Target)
				seenUnknown[key] = true
			}
		}
		if len(seenUnknown) > 0 {
			out.HostsWithUnclassified++
		}
	}
	sort.Strings(out.HostKeyErrors)
	for status, targets := range statuses {
		sort.Strings(targets)
		out.Statuses = append(out.Statuses, StatusGroup{status, len(targets), targets})
	}
	sort.Slice(out.Statuses, func(i, j int) bool { return out.Statuses[i].Status < out.Statuses[j].Status })
	for status, targets := range pqGroups {
		sort.Strings(targets)
		out.PQ = append(out.PQ, StatusGroup{status, len(targets), targets})
	}
	sort.Slice(out.PQ, func(i, j int) bool { return out.PQ[i].Status < out.PQ[j].Status })
	for k, targets := range findings {
		sort.Strings(targets)
		out.Findings = append(out.Findings, FindingGroup{k.level, k.category, k.algorithm, k.message, k.source, len(targets), targets})
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if levelRank(a.Level) != levelRank(b.Level) {
			return levelRank(a.Level) > levelRank(b.Level)
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Source < b.Source
	})
	for k, targets := range unknown {
		sort.Strings(targets)
		out.Unclassified = append(out.Unclassified, AlgorithmGroup{k.category, k.algorithm, len(targets), targets})
	}
	sort.Slice(out.Unclassified, func(i, j int) bool {
		a, b := out.Unclassified[i], out.Unclassified[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Algorithm < b.Algorithm
	})
	return out, nil
}
