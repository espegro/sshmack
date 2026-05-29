package compliance

import (
	"reflect"

	"sshmack/internal/sshprobe"
)

type Comparison struct {
	BaselineTarget string   `json:"baseline_target,omitempty"`
	Checked        []string `json:"checked,omitempty"`
	Match          bool     `json:"match"`
	Differences    []string `json:"differences,omitempty"`
}

type Baseline struct {
	Target     string
	Algorithms sshprobe.Algorithms
}

func Compare(baselineTarget string, baseline sshprobe.Algorithms, current sshprobe.Algorithms) Comparison {
	return compareOne(baselineTarget, baseline, current)
}

func CompareAny(baselines []Baseline, current sshprobe.Algorithms) Comparison {
	var checked []string
	var best Comparison
	for i, baseline := range baselines {
		checked = append(checked, baseline.Target)
		cmp := compareOne(baseline.Target, baseline.Algorithms, current)
		if cmp.Match {
			cmp.Checked = checked
			return cmp
		}
		if i == 0 || len(cmp.Differences) < len(best.Differences) {
			best = cmp
		}
	}
	best.Checked = checked
	return best
}

func compareOne(baselineTarget string, baseline sshprobe.Algorithms, current sshprobe.Algorithms) Comparison {
	var diffs []string
	compareList := func(name string, a []string, b []string) {
		if !reflect.DeepEqual(a, b) {
			diffs = append(diffs, name)
		}
	}

	compareList("kex", baseline.Kex, current.Kex)
	compareList("server_host_key", baseline.ServerHostKey, current.ServerHostKey)
	compareList("ciphers_client_server", baseline.CiphersClientServer, current.CiphersClientServer)
	compareList("ciphers_server_client", baseline.CiphersServerClient, current.CiphersServerClient)
	compareList("macs_client_server", baseline.MACsClientServer, current.MACsClientServer)
	compareList("macs_server_client", baseline.MACsServerClient, current.MACsServerClient)
	compareList("compression_client_server", baseline.CompressionClientServer, current.CompressionClientServer)
	compareList("compression_server_client", baseline.CompressionServerClient, current.CompressionServerClient)

	return Comparison{
		BaselineTarget: baselineTarget,
		Match:          len(diffs) == 0,
		Differences:    diffs,
	}
}
