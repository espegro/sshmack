# Notices

## Nmap Service Probe Data

This repository vendors `data/nmap-service-probes` and generates an embedded SSH banner snapshot from that file.

The file header states that the probe data is copyright 1998-2026 by Insecure.Com LLC and is distributed under the Nmap Public Source License. The upstream license is available at:

https://nmap.org/data/LICENSE

The generated file `internal/bannerdb/nmap_snapshot.go` is derived from SSH `match` rules in `data/nmap-service-probes`.

Before redistributing this project or binaries built from it, review the Nmap license terms and ensure the chosen project license is compatible.
