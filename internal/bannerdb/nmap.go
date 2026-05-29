package bannerdb

import (
	"regexp"
	"strconv"
	"strings"
)

type NmapRule struct {
	Pattern string
	Product string
	Version string
	Info    string
	OS      string
	Device  string
	CPE     string
}

type compiledNmapRule struct {
	re   *regexp.Regexp
	rule NmapRule
}

var compiledNmapRules []compiledNmapRule

func init() {
	for _, rule := range nmapSnapshotRules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		compiledNmapRules = append(compiledNmapRules, compiledNmapRule{re: re, rule: rule})
	}
}

func matchNmap(banner string) Guess {
	line := banner
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	for _, item := range compiledNmapRules {
		m := item.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		return Guess{
			Product:    expandNmapTemplate(item.rule.Product, m),
			Version:    expandNmapTemplate(item.rule.Version, m),
			OS:         expandNmapTemplate(item.rule.OS, m),
			Info:       expandNmapTemplate(item.rule.Info, m),
			Device:     expandNmapTemplate(item.rule.Device, m),
			CPE:        expandNmapTemplate(item.rule.CPE, m),
			Confidence: "nmap-snapshot",
		}
	}
	return Guess{}
}

func expandNmapTemplate(s string, matches []string) string {
	for i := len(matches) - 1; i >= 1; i-- {
		s = strings.ReplaceAll(s, "$"+strconv.Itoa(i), matches[i])
	}
	return s
}
