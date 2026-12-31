# Notices

## Nmap Service Probe Data

This repository vendors `data/nmap-service-probes` and generates an embedded SSH banner snapshot from that file.

The file header states that the probe data is copyright 1998-2026 by Insecure.Com LLC and is distributed under the Nmap Public Source License. The upstream license is available at:

https://nmap.org/data/LICENSE

The generated file `internal/bannerdb/nmap_snapshot.go` is derived from SSH `match` rules in `data/nmap-service-probes`.

Before redistributing this project or binaries built from it, review the Nmap license terms and ensure the chosen project license is compatible.

## ssh-default-banners

The files in `internal/bannerdb/data/ssh-default-banners/` are the four banner sample tables and license from [richlamdev/ssh-default-banners](https://github.com/richlamdev/ssh-default-banners), pinned at commit `f8c0a7e55b76ced1a96f99573653734726a35675` (2026-04-24). Copyright (c) 2022 Richard Lam. The tables are distributed under the MIT license; the complete copyright and permission notice is in `internal/bannerdb/data/ssh-default-banners/LICENSE` and is embedded alongside the tables. The upstream NSE script is not included.
