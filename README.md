# sshmack

`sshmack` is a single-binary SSH inspection and compliance scanner. It scans SSH services, enumerates negotiated algorithm support, records host key fingerprints, calculates a HASSH server fingerprint, and identifies server software from SSH banners using an embedded Nmap service-probe snapshot.

## Features

- Scan a single host, `host:port`, IPv4 CIDR, IPv4 range, or a target list file.
- Run scans concurrently with configurable timeouts and TCP precheck.
- Enumerate SSH KEX, host key, cipher, MAC, and compression algorithms.
- Calculate OpenSSH-style SHA256 and legacy MD5 host key fingerprints.
- Calculate HASSH server fingerprints.
- Match SSH banners against an embedded Nmap-derived snapshot.
- Compare hosts against one or more known-good baselines.
- Emit human output, JSON, or streaming NDJSON.
- Build as one static Linux binary with `CGO_ENABLED=0`.

## Build

```bash
make build
```

The default build regenerates `internal/bannerdb/nmap_snapshot.go` from the vendored Nmap probe database in `data/nmap-service-probes`, then builds `./sshmack`.

Useful targets:

```bash
make test
make build
make clean
```

To rebuild the embedded banner snapshot from another Nmap probe file:

```bash
make bannerdb BANNERDB_SOURCE=/path/to/nmap-service-probes
make bannerdb BANNERDB_SOURCE=https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes
```

## Quick Start

```bash
./sshmack scan example.com
./sshmack scan example.com:2222
./sshmack scan 192.168.1.0/24
./sshmack scan 192.168.1.10-192.168.1.50
./sshmack scan -f targets.txt
```

For local network scans, start with shorter timeouts and higher concurrency:

```bash
./sshmack scan --timeout 1s --precheck-timeout 250ms --concurrency 128 192.168.1.0/24
```

## Output

Progress and summaries are written to `stderr`. Results are written to `stdout`, or to a file with `-o`.

```bash
./sshmack scan -o results.txt 192.168.1.0/24
./sshmack scan --json -o results.json 192.168.1.0/24
./sshmack scan --ndjson -o results.ndjson 192.168.1.0/24
./sshmack scan --open-only --ndjson -o open.ndjson 192.168.1.0/24
```

Use `--ndjson` for large scans because each target result is streamed as one JSON object per line. Existing output files are not overwritten unless `--force` is supplied.

## Baseline Compliance

Compare a network against one known-good host:

```bash
./sshmack scan --baseline rhel9.example --mismatch-only --ndjson -o mismatches.ndjson 10.0.0.0/24
```

Multiple baselines are supported for approved platform variants:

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

A host is compliant if its SSH algorithm lists match any baseline exactly, including order.

## Policies and Exit Codes

Advice policies:

```bash
./sshmack scan --policy balanced example.com
./sshmack scan --policy modern example.com
./sshmack scan --policy legacy example.com
```

Automation flags:

```bash
./sshmack scan --fail-on-findings --fail-on-errors --json example.com
```

- `--fail-on-findings` exits `2` when remove-level findings are present.
- `--fail-on-errors` exits `3` when any target has a scan error.

## Documentation

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for detailed usage, output fields, compliance workflow, RHEL8 build notes, and operational guidance.

## Data Notice

The embedded banner snapshot is generated from Nmap service-probe data. See [NOTICE.md](NOTICE.md) and the upstream Nmap license terms before redistributing modified versions of this project.
