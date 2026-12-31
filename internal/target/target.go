package target

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

type Target struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

const maxExpandedTargets = 65536

func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

func ReadListFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, scanner.Err()
}

func Expand(specs []string, defaultPort int) ([]Target, error) {
	seen := make(map[string]bool)
	var out []Target
	for _, spec := range specs {
		items, err := expandOne(strings.TrimSpace(spec), defaultPort)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			key := item.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, item)
			if len(out) > maxExpandedTargets {
				return nil, fmt.Errorf("target expansion exceeds %d addresses", maxExpandedTargets)
			}
		}
	}
	return out, nil
}

func expandOne(spec string, defaultPort int) ([]Target, error) {
	if spec == "" {
		return nil, nil
	}

	host, port, err := splitHostPort(spec, defaultPort)
	if err != nil {
		return nil, err
	}

	if strings.Contains(host, "/") {
		return expandCIDR(host, port)
	}
	if strings.Contains(host, "-") {
		if items, ok, err := expandRange(host, port); ok || err != nil {
			return items, err
		}
	}
	return []Target{{Host: host, Port: port}}, nil
}

func splitHostPort(spec string, defaultPort int) (string, int, error) {
	if defaultPort <= 0 || defaultPort > 65535 {
		return "", 0, fmt.Errorf("invalid default port %d", defaultPort)
	}
	if strings.Count(spec, ":") == 1 {
		host, p, err := net.SplitHostPort(spec)
		if err == nil {
			port, err := parsePort(p)
			return host, port, err
		}
		parts := strings.Split(spec, ":")
		if parts[0] != "" && parts[1] != "" {
			port, err := parsePort(parts[1])
			return parts[0], port, err
		}
	}
	if strings.HasPrefix(spec, "[") {
		host, p, err := net.SplitHostPort(spec)
		if err != nil {
			return "", 0, err
		}
		port, err := parsePort(p)
		return host, port, err
	}
	return spec, defaultPort, nil
}

func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return port, nil
}

func expandCIDR(spec string, port int) ([]Target, error) {
	ip, network, err := net.ParseCIDR(spec)
	if err != nil {
		return nil, err
	}
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("only IPv4 CIDR expansion is supported: %s", spec)
	}
	ones, bits := network.Mask.Size()
	if bits-ones > 16 {
		return nil, fmt.Errorf("CIDR expansion exceeds %d addresses: %s", maxExpandedTargets, spec)
	}

	var out []Target
	for current := ip.Mask(network.Mask); network.Contains(current); current = nextIPv4(current) {
		cp := append(net.IP(nil), current...)
		out = append(out, Target{Host: cp.String(), Port: port})
	}
	if len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out, nil
}

func expandRange(spec string, port int) ([]Target, bool, error) {
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return nil, false, nil
	}
	start := net.ParseIP(parts[0]).To4()
	end := net.ParseIP(parts[1]).To4()
	if start == nil || end == nil {
		return nil, false, nil
	}
	if ipv4ToUint(start) > ipv4ToUint(end) {
		return nil, true, fmt.Errorf("range start is after end: %s", spec)
	}
	if uint64(ipv4ToUint(end))-uint64(ipv4ToUint(start))+1 > maxExpandedTargets {
		return nil, true, fmt.Errorf("range expansion exceeds %d addresses: %s", maxExpandedTargets, spec)
	}
	var out []Target
	for current := append(net.IP(nil), start...); ipv4ToUint(current) <= ipv4ToUint(end); current = nextIPv4(current) {
		cp := append(net.IP(nil), current...)
		out = append(out, Target{Host: cp.String(), Port: port})
		if ipv4ToUint(current) == ipv4ToUint(end) {
			break
		}
	}
	return out, true, nil
}

func nextIPv4(ip net.IP) net.IP {
	out := append(net.IP(nil), ip.To4()...)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

func ipv4ToUint(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
