package bannerdb

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The embedded tables are a pinned copy of richlamdev/ssh-default-banners.
//
//go:embed data/ssh-default-banners/*
var defaultBannerData embed.FS

// OSCandidate is a possible OS release inferred from a self-reported banner.
type OSCandidate struct {
	OS     string `json:"os"`
	Match  string `json:"match"`
	Source string `json:"source"`
}

var defaultBannerExact, defaultBannerBuild = loadDefaultBanners()
var packageBuildPattern = regexp.MustCompile(`^SSH-[0-9.]+-OpenSSH_([^[:space:]]+)[[:space:]]+(Ubuntu|Debian|Raspbian)-([0-9]+)`)

func buildKey(banner string) string {
	match := packageBuildPattern.FindStringSubmatch(banner)
	if match == nil {
		return ""
	}
	family := match[2]
	// Older Ubuntu releases used Debian-branded package banners.
	if family == "Debian" && strings.Contains(strings.ToLower(banner), "ubuntu") {
		family = "Ubuntu"
	}
	return match[1] + "|" + family + "|" + match[3]
}

func loadDefaultBanners() (map[string][]string, map[string][]string) {
	exact := make(map[string][]string)
	build := make(map[string][]string)
	for _, distro := range []string{"ubuntu", "debian", "raspbian", "freebsd"} {
		path := "data/ssh-default-banners/" + distro + "_tsv.txt"
		data, err := defaultBannerData.ReadFile(path)
		if err != nil {
			panic(fmt.Sprintf("read embedded banner table: %v", err))
		}
		for _, line := range strings.Split(string(data), "\n") {
			var columns []string
			for _, field := range strings.Split(line, "\t") {
				if v := strings.TrimSpace(field); v != "" {
					columns = append(columns, v)
				}
			}
			if len(columns) == 0 {
				continue
			}
			var banner, os string
			switch distro {
			case "ubuntu":
				if len(columns) < 5 {
					panic("invalid Ubuntu banner table")
				}
				os = "Ubuntu " + columns[0] + " " + columns[3]
				banner = columns[4]
			case "debian":
				if len(columns) < 3 {
					panic("invalid Debian banner table")
				}
				os = columns[1]
				banner = columns[2]
			case "raspbian":
				if len(columns) < 3 {
					panic("invalid Raspbian banner table")
				}
				os = "Raspbian (" + columns[1] + ")"
				banner = columns[2]
			case "freebsd":
				if len(columns) < 3 {
					panic("invalid FreeBSD banner table")
				}
				os = "FreeBSD " + columns[0]
				banner = columns[2]
			}
			// Upstream attaches editorial notes to a handful of banner samples.
			banner = strings.TrimSpace(strings.SplitN(banner, " (", 2)[0])
			exact[banner] = appendUnique(exact[banner], os)
			if key := buildKey(banner); key != "" {
				build[key] = appendUnique(build[key], os)
			}
		}
	}
	for _, table := range []map[string][]string{exact, build} {
		for _, values := range table {
			sort.Strings(values)
		}
	}
	return exact, build
}

func appendUnique(values []string, value string) []string {
	for _, v := range values {
		if v == value {
			return values
		}
	}
	return append(values, value)
}

func matchDefaultBanner(banner string) []OSCandidate {
	values := defaultBannerExact[banner]
	kind := "exact"
	if len(values) == 0 {
		if key := buildKey(banner); key != "" {
			values = defaultBannerBuild[key]
			kind = "package-build"
		}
	}
	out := make([]OSCandidate, 0, len(values))
	for _, os := range values {
		out = append(out, OSCandidate{OS: os, Match: kind, Source: "ssh-default-banners"})
	}
	return out
}
