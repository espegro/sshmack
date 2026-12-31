package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"time"

	"sshmack/internal/profile"
	"sshmack/internal/scan"
)

const Version = 1

type Host struct {
	scan.Result
	Findings     []profile.Finding      `json:"findings,omitempty"`
	Unclassified []profile.Unclassified `json:"unclassified,omitempty"`
	PQKex        []string               `json:"advertised_pq_hybrid_kex,omitempty"`
}
type Settings struct {
	Ping                 bool    `json:"ping"`
	PingTimeout          string  `json:"ping_timeout,omitempty"`
	Timeout              string  `json:"timeout"`
	Precheck             string  `json:"precheck"`
	PrecheckTimeout      string  `json:"precheck_timeout"`
	Concurrency          int     `json:"concurrency"`
	RateTargetsPerSecond float64 `json:"rate_targets_per_second,omitempty"`
}

type Report struct {
	SchemaVersion     int             `json:"schema_version"`
	StartedAt         time.Time       `json:"started_at"`
	CompletedAt       time.Time       `json:"completed_at"`
	Profile           string          `json:"profile"`
	ProfileDefinition profile.Profile `json:"profile_definition"`
	Settings          Settings        `json:"settings"`
	EvaluationDate    string          `json:"evaluation_date"`
	OutputFilters     []string        `json:"output_filters,omitempty"`
	Hosts             []Host          `json:"hosts"`
}
type Change struct {
	Target string `json:"target"`
	Field  string `json:"field"`
	Kind   string `json:"kind"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}
type Delta struct {
	Changes []Change `json:"changes"`
}

func Read(path string) (Report, error) {
	var report Report
	f, err := os.Open(path)
	if err != nil {
		return report, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	if err = dec.Decode(&report); err != nil {
		return report, fmt.Errorf("%s: %w", path, err)
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return report, fmt.Errorf("%s: expected one JSON object", path)
	}
	if report.SchemaVersion != Version {
		return report, fmt.Errorf("%s: unsupported schema version %d", path, report.SchemaVersion)
	}
	seen := map[string]bool{}
	for _, h := range report.Hosts {
		if h.Target == "" || seen[h.Target] {
			return report, fmt.Errorf("%s: missing or duplicate target %q", path, h.Target)
		}
		seen[h.Target] = true
	}
	return report, nil
}
func Compare(a, b Report) Delta {
	old := map[string]Host{}
	newHosts := map[string]Host{}
	keys := map[string]bool{}
	for _, h := range a.Hosts {
		old[h.Target] = h
		keys[h.Target] = true
	}
	for _, h := range b.Hosts {
		newHosts[h.Target] = h
		keys[h.Target] = true
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	d := Delta{Changes: []Change{}}
	add := func(target, field, kind string, x, y any) {
		if !reflect.DeepEqual(x, y) {
			d.Changes = append(d.Changes, Change{target, field, kind, x, y})
		}
	}
	if a.Profile != b.Profile || !reflect.DeepEqual(a.ProfileDefinition, b.ProfileDefinition) || a.EvaluationDate != b.EvaluationDate {
		d.Changes = append(d.Changes, Change{Target: "", Field: "assessment_context", Kind: "assessment", Before: map[string]any{"profile": a.Profile, "definition": a.ProfileDefinition, "date": a.EvaluationDate}, After: map[string]any{"profile": b.Profile, "definition": b.ProfileDefinition, "date": b.EvaluationDate}})
	}
	for _, name := range names {
		x, xok := old[name]
		y, yok := newHosts[name]
		if !xok {
			kind := "added"
			if len(a.OutputFilters) > 0 {
				kind = "not_in_previous_report"
			}
			d.Changes = append(d.Changes, Change{Target: name, Field: "target", Kind: kind})
			continue
		}
		if !yok {
			kind := "absent_from_scan"
			if len(b.OutputFilters) > 0 {
				kind = "not_in_current_report"
			}
			d.Changes = append(d.Changes, Change{Target: name, Field: "target", Kind: kind})
			continue
		}
		add(name, "status", "observation", x.Status, y.Status)
		if x.Banner != "" && y.Banner != "" {
			add(name, "banner", "observation", x.Banner, y.Banner)
		}
		if x.Status == "open" && y.Status == "open" {
			add(name, "algorithms", "observation", x.Algorithms, y.Algorithms)
			add(name, "findings", "assessment", x.Findings, y.Findings)
		}
		if len(x.HostKeys) > 0 && len(y.HostKeys) > 0 {
			add(name, "host_keys", "observation", x.HostKeys, y.HostKeys)
		} else if (len(x.HostKeys) > 0) != (len(y.HostKeys) > 0) {
			d.Changes = append(d.Changes, Change{Target: name, Field: "host_keys", Kind: "unknown", Before: x.HostKeys, After: y.HostKeys})
		}
	}
	return d
}

// PQAlgorithms returns recognized advertised hybrid key exchanges, not negotiated algorithms.
func PQAlgorithms(kex []string) []string {
	known := map[string]bool{"mlkem768x25519-sha256": true, "mlkem768nistp256-sha256": true, "mlkem1024nistp384-sha384": true, "sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true}
	var out []string
	for _, k := range kex {
		if known[k] {
			out = append(out, k)
		}
	}
	return out
}
