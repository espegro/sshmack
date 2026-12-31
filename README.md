# sshmack

`sshmack` inventories public SSH negotiation data without credentials. It builds as one Go binary, supports optional JSON assessment profiles and compares saved scans. OS identification is a best guess based on the self-reported SSH banner, not proof of the OS or patch level.

For a step-by-step introduction, complete command examples, profile configuration, output fields, and troubleshooting, see the [user guide](docs/USER_GUIDE.md), including [checking multiple networks for PQ support](docs/USER_GUIDE.md#check-multiple-networks-for-pq-support).

## Build and test

```sh
go build -o sshmack ./cmd/sshmack
go test ./...
```

Some tests start local TCP listeners. No external network is required.

## Scan and compare

Flags must precede positional targets.

```sh
./sshmack scan --json -o first.json 192.168.1.0/24
./sshmack scan --json -o second.json 192.168.1.0/24
./sshmack diff first.json second.json
./sshmack fleet first.json
./sshmack fleet --json first.json > fleet.json
./sshmack diff --json first.json second.json
./sshmack scan --json --profile nist --as-of 2028-01-01 example.com
./sshmack scan --json --config examples/profiles.json --profile site example.com
./sshmack scan --ndjson -f targets.txt
./sshmack scan --ping --ping-timeout 500ms 192.168.1.0/24
./sshmack scan --rate 1 --concurrency 1 192.168.1.0/24
./sshmack scan --json --rate 2 --concurrency 4 -o pq-scan.json 192.168.10.0/24 192.168.20.0/24
./sshmack fleet pq-scan.json
./sshmack scan --findings-only --min-level review 192.168.1.0/24
./sshmack scan --open-only --os ubuntu --pq no 192.168.1.0/24
./sshmack scan --errors-only 192.168.1.0/24
```

Targets can be hosts, `host:port`, IPv4 CIDRs or IPv4 ranges. Target files contain one target per line; empty lines and lines beginning with `#` are ignored. Expansion is limited to 65,536 targets. `--timeout`, `--concurrency`, `--rate`, `--precheck` and `--precheck-timeout` control scanning. `--rate` paces target starts per second, defaults to unlimited, and does not cap individual packets or TCP connections. `--timeout` bounds each target as a whole, including name resolution, TCP connections and the SSH handshake. TCP precheck is disabled by default to avoid an extra connection. Existing output files are protected unless `--force` is specified. Newly created files have mode 0600.

JSON output is a versioned snapshot with scan settings, timestamps, assessment date, full profile definition and per-host observations and findings. The profile definition records precisely which rules were used. NDJSON writes individual host records as they complete; it is not a snapshot accepted by `diff`. The current scanner still retains results in memory, so NDJSON does not yet provide constant-memory scanning. Progress is written to stderr. `--json` must be specified when saving a snapshot for comparison. Use `sshmack scan --help` for all flags.

`diff` reports added and absent targets, status, banner, algorithms, selected host keys and findings. A host absent from the later scan is not necessarily removed from the network. A host key unavailable in one scan is reported as unknown rather than removed. Host key observations depend on successful negotiation and on which key the server selected.

## Fleet report

`sshmack fleet scan.json` summarizes a saved JSON snapshot offline. It groups findings and unclassified advertised names by algorithm and affected hosts, shows status counts and hosts that could not be assessed, and groups advertised PQ hybrid key exchange as `advertised`, `none_recognized` or `unknown`. `none_recognized` is not proof that all PQ support is absent. Host key collection errors are shown separately. Use `--min-level info` to include informational findings, and `--json` for a machine-readable fleet report.

The report uses the findings and profile definition saved in the snapshot; it does not reevaluate old observations with the current profile. If the snapshot was filtered, a warning states that counts cover only hosts in that report. Save an unfiltered scan for an accurate view of the scanned fleet.

## Output and filters

The default human output is one line per target, showing status, possible OS, finding counts and recognized advertised PQ key exchange. Use `--details` for the full human-readable output. Output goes to stdout unless `-o` is provided; progress, warnings and the summary go to stderr. The summary counts the entire scan even when output is filtered, and reports how many hosts were shown. `--quiet` suppresses progress and the summary.

Filters combine with AND and apply consistently to human, JSON and NDJSON output:

- `--open-only`: show SSH targets with an algorithm observation.
- `--findings-only`: show hosts with findings at or above `--min-level` (`info`, `review`, or `remove`; default `review`). The level selects hosts and does not remove lower-severity findings from their records.
- `--errors-only`: show incomplete scans and host key errors; closed TCP ports are excluded.
- `--os ubuntu`: case-insensitive substring match against the guessed OS and any OS candidates.
- `--pq yes|no|unknown`: select hosts with recognized advertised PQ hybrid KEX, hosts with a successful SSH observation but no recognized PQ hybrid KEX, or hosts whose SSH algorithms could not be observed. `no` is not proof that the host lacks all PQ support.

Filtered snapshots record their output filters. When comparing them, `diff` reports a missing host as absent from the report rather than concluding that it was absent from the scan. Snapshots produced by earlier versions might not record whether they were filtered. For the most complete historical comparison, save unfiltered snapshots and filter a separate scan's output. Exit flags evaluate all scanned hosts, not only displayed results.

## Optional ping discovery

On Linux, `--ping` sends an IPv4 ICMP echo before SSH probing. Hosts that do not reply are recorded as `icmp-no-reply`, and SSH is not checked for them. **No reply does not mean the host is down**: firewalls and servers may block ICMP. `icmp-error` indicates a discovery error. Both statuses are included in output and count as errors with `--fail-on-errors`. For a complete SSH inventory, scan without `--ping`.

The implementation uses Linux ICMP datagram sockets, not an external `ping` executable. The operating system must permit the process to create ping sockets; if it does not, the command stops with an error before scanning. Discovery currently supports IPv4 only. For a hostname with multiple IPv4 addresses, it checks the first resolved address, which may differ from the address used by the subsequent SSH connection. The ping timeout is included in the overall per-target `--timeout`.

## Profiles

The built-in `balanced` profile contains practical legacy-algorithm checks and recognizes selected common algorithm and extension names. Its coverage remains incomplete. The `nist` profile contains selected, dated transition indicators based on the [NIST transition timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines). Neither profile is an exhaustive security audit or a certification of NIST or FIPS compliance. A missing finding does not imply that an algorithm is approved or safe. The JSON `unclassified` list shows advertised names with no rule in the chosen profile; protocol extension names can also appear in this list.

Optional JSON configuration supplies a `profiles` object mapping names to descriptions and rules; see [examples/profiles.json](examples/profiles.json). A configured name replaces the built-in profile of the same name. Rules match an exact algorithm in category `kex`, `hostkey`, `cipher`, `mac`, or `compression`; levels are `recognized`, `info`, `review`, or `remove`. `recognized` marks a name as reviewed by the profile without producing a finding; it does not by itself guarantee security or compliance. Optional `from` and `until` dates are inclusive. The evaluation date defaults to the current UTC date. Profiles are evaluated against advertised algorithms, not a proven negotiated configuration. The NIST rules reflect the cited timeline and should not be treated as historical NIST policy when evaluating earlier dates.

## PQ and incomplete results

Recognized advertised hybrid PQ key exchanges appear in `advertised_pq_hybrid_kex`. Advertisement alone does not establish successful negotiation. The SSH library supports `mlkem768x25519-sha256` for host key collection; other algorithms depend on library support. If the server disconnects early, the banner and error are retained. A failed host key handshake is reported in `host_key_error`. Only the host key selected during the handshake is collected.

Banner recognition uses the embedded Nmap-derived snapshot, local patterns, and a pinned copy of the ssh-default-banners sample tables; see [NOTICE.md](NOTICE.md). JSON `software.os_candidates` records possible OS releases and whether the match is an exact banner or a less specific package build. Multiple OS releases can share a banner. Both exact and package-build matches are guesses: banner databases can be incomplete or stale, and package markers can be misleading.
