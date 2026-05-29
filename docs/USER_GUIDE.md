# sshmack User Guide

## Purpose

`sshmack` helps operators inspect SSH services at scale. It is designed for inventory, configuration drift detection, and basic SSH algorithm hygiene checks. It does not attempt authentication and does not run commands on remote systems.

## Scan Targets

Accepted target forms:

```bash
./sshmack scan host.example
./sshmack scan host.example:2222
./sshmack scan 192.168.1.0/24
./sshmack scan 192.168.1.10-192.168.1.50
./sshmack scan -f targets.txt
```

Target files contain one target per line. Empty lines and lines beginning with `#` are ignored.

IPv4 CIDR and IPv4 ranges are expanded locally. IPv6 single-host targets are supported by the Go network stack, but IPv6 CIDR/range expansion is not currently implemented.

## Scan Flow

For each target, `sshmack` can perform:

1. TCP precheck to identify closed or filtered targets quickly.
2. SSH banner read and KEXINIT parsing.
3. Host key handshake and fingerprint calculation.
4. Banner database match.
5. HASSH server fingerprint calculation.
6. Algorithm advice and optional baseline comparison.

TCP precheck is enabled by default. Disable it when troubleshooting:

```bash
./sshmack scan --no-precheck host.example
```

Verbose mode shows scan phases:

```bash
./sshmack scan -v host.example
```

## Performance Tuning

Default values are conservative:

```text
--timeout 5s
--precheck-timeout 750ms
--concurrency 32
```

For a local `/24`, this is usually faster:

```bash
./sshmack scan --timeout 1s --precheck-timeout 250ms --concurrency 128 192.168.1.0/24
```

The final few targets in a range may appear slower because filtered hosts and slow SSH daemons consume the full timeout.

## Output Formats

Human output is the default:

```bash
./sshmack scan host.example
```

JSON emits one complete array after the scan finishes:

```bash
./sshmack scan --json host.example
```

NDJSON emits one JSON object per line as each target completes:

```bash
./sshmack scan --ndjson 192.168.1.0/24
```

Use `--ndjson` for large ranges and automation pipelines.

Output files are created with `-o`. Existing files are protected by default:

```bash
./sshmack scan --ndjson -o results.ndjson 192.168.1.0/24
./sshmack scan --ndjson -o results.ndjson --force 192.168.1.0/24
```

## Status Values

Each result has a `status`:

- `open`: SSH probing succeeded.
- `closed`: TCP connection was refused.
- `filtered`: TCP connection timed out or was blocked.
- `unreachable`: network or host route failed.
- `non-ssh`: a service answered but did not behave like SSH.
- `timeout`: SSH probing timed out.
- `ssh-error`: SSH probing failed for another reason.

## Baseline Compliance

Use a baseline when you have one or more known compliant systems:

```bash
./sshmack scan --baseline rhel9.example 10.0.0.0/24
```

For multiple approved variants:

```bash
./sshmack scan \
  --baseline rhel8.example \
  --baseline rhel9.example \
  --baseline rhel10.example \
  --mismatch-only \
  --ndjson \
  -o mismatches.ndjson \
  10.0.0.0/24
```

A target matches if its SSH algorithm lists are identical to any baseline, including order. Mismatch results report the closest baseline and categories that differ, such as `kex`, `server_host_key`, or `macs_server_client`.

## Advice Policies

`--policy balanced` is the default. It flags clearly weak algorithms and recommends modern alternatives.

`--policy modern` is stricter and treats SHA-1 MACs as remove-level findings.

`--policy legacy` is quieter and avoids add-preferred recommendations for environments where old hosts are expected.

```bash
./sshmack scan --policy modern host.example
```

## Automation

For CI or scheduled scans:

```bash
./sshmack scan \
  --baseline rhel9.example \
  --mismatch-only \
  --ndjson \
  --fail-on-findings \
  --fail-on-errors \
  -o mismatches.ndjson \
  10.0.0.0/24
```

Exit codes:

- `0`: command completed without requested failure condition.
- `1`: argument, runtime, or output-file error.
- `2`: remove-level finding present when `--fail-on-findings` is set.
- `3`: scan error present when `--fail-on-errors` is set.

## RHEL8 Build Notes

The repository targets Go `1.24.0` because the current `golang.org/x/crypto` dependency requires it. On RHEL8, use Red Hat Go Toolset, an approved internal Go distribution, or an upstream Go tarball that provides Go 1.24 or newer.

Build a static Linux binary:

```bash
make build
file sshmack
./sshmack version
```

The build uses `CGO_ENABLED=0`, so the resulting binary does not depend on the RHEL8 system C library.

The RHEL8-compatible container build has been verified with:

```bash
make rhel8-container
```

## Limitations

- IPv6 CIDR/range expansion is not implemented.
- ICMP discovery is not used by default because raw ICMP usually requires elevated privileges.
- Host key collection records the key selected by the SSH handshake, not every host key type the server can offer.
- The Nmap-derived banner database is useful for identification, but banner strings are self-reported by the server and should not be treated as proof of operating system or patch level.
