# sshmack user guide

`sshmack` inventories SSH services and evaluates the algorithms they advertise. It is intended for administrators who need to find SSH services, identify configurations that need review, and compare scans over time. It does not require credentials or execute commands on scanned hosts.

The scanner observes network responses; it cannot prove a host's operating system, patch level, or regulatory compliance. In particular, the built-in profiles do not cover every SSH algorithm. A scan with no findings is not necessarily safe or compliant.

## Contents

- [Install and build](#install-and-build)
- [A first fleet scan](#a-first-fleet-scan)
- [Check multiple networks for PQ support](#check-multiple-networks-for-pq-support)
- [Targets and scan settings](#targets-and-scan-settings)
- [Output formats and filters](#output-formats-and-filters)
- [Understand a result](#understand-a-result)
- [Fleet reports](#fleet-reports)
- [Compare scans](#compare-scans)
- [Baseline comparison](#baseline-comparison)
- [Profiles and custom rules](#profiles-and-custom-rules)
- [Automation and exit codes](#automation-and-exit-codes)
- [Troubleshooting and limitations](#troubleshooting-and-limitations)

## Install and build

Use Go 1.24 or newer. Building may require network access to download Go modules if they are not already cached. The resulting CLI is a single binary; normal scanning does not require credentials, a configuration file, or a cloud service. Hostnames still require whatever DNS resolution your environment uses.

```sh
git clone <repository-url>
cd sshmack
go build -o sshmack ./cmd/sshmack
./sshmack version
```

Replace `<repository-url>` with the URL of your copy of this repository. To run the tests:

```sh
go test ./...
```

Some tests use local TCP listeners and therefore require permission to create loopback sockets. The Linux ICMP loopback test is skipped if the environment does not permit a ping socket. No external hosts are required for the tests.

`make build` is also available. It first regenerates the embedded Nmap-derived banner snapshot, then builds a Linux binary with `CGO_ENABLED=0`. See [NOTICE.md](../NOTICE.md) for the origins and licensing of embedded banner data.

## A first fleet scan

The following example scans an IPv4 `/24`, saves an **unfiltered JSON snapshot**, and generates an offline fleet report:

```sh
./sshmack scan --json --profile balanced -o scan-1.json 192.168.1.0/24
./sshmack fleet scan-1.json
```

Replace the example subnet with the intended network. The scan output goes into `scan-1.json`; progress and the scan summary go to stderr. The fleet report groups findings and unclassified advertised names by algorithm and lists affected hosts. It also reports statuses, host key errors, and observed PQ hybrid key exchanges.

After changes or at a later date, scan the same targets again:

```sh
./sshmack scan --json --profile balanced -o scan-2.json 192.168.1.0/24
./sshmack diff scan-1.json scan-2.json
```

Keep snapshots unfiltered when possible. That preserves the broadest record of what was scanned and makes changes easier to interpret. Output filters are useful for separate interactive scans, but filtered snapshots contain only the hosts that passed the filter.

**Command-line flags must precede positional targets or file arguments.** For example, use `sshmack scan --json host`, not `sshmack scan host --json`.


## Check multiple networks for PQ support

Supply multiple subnets as separate arguments. The following scans both networks, saves an unfiltered snapshot, and groups the results without scanning again:

```sh
./sshmack scan --json --rate 2 --concurrency 4 -o pq-scan.json \
  192.168.10.0/24 192.168.20.0/24
./sshmack fleet pq-scan.json
```

In the fleet report, `advertised` means a host advertised at least one hybrid PQ key exchange from the built-in recognition list; `none_recognized` means an SSH algorithm list was obtained but no recognized hybrid PQ KEX was found; and `unknown` means SSH algorithms were not obtained. `unknown` includes closed ports as well as other unsuccessful or incomplete probes. A successful host key probe can still have a separate `host_key_error`.

The result describes **advertised key exchange**, not whether clients actually negotiate PQ, whether every PQ algorithm is recognized, or whether the host keys and implementation meet a particular compliance standard. Verify changes against your clients and policies.

To display the hosts in the latter two groups from the saved snapshot, using optional `jq`:

```sh
./sshmack fleet --json pq-scan.json | jq '.pq[] | select(.status == "none_recognized" or .status == "unknown") | {status, count, targets}'
```

For a quick interactive view of only successfully probed SSH services with no recognized PQ hybrid KEX:

```sh
./sshmack scan --open-only --pq no --rate 2 --concurrency 4 \
  192.168.10.0/24 192.168.20.0/24
```

That filtered command omits unknown results, so it is not a complete inventory. Avoid `--ping` if you need to include SSH services that may block ICMP. For longer lists, put each network on a separate line in a file and run `./sshmack scan --json -f networks.txt -o pq-scan.json`. Duplicate expanded host-and-port targets are scanned once.

## Targets and scan settings

### Target forms

```sh
./sshmack scan host.example
./sshmack scan host.example:2222
./sshmack scan -p 2222 host.example
./sshmack scan 192.168.1.0/24
./sshmack scan 192.168.10.0/24 192.168.20.0/24
./sshmack scan 192.168.1.10-192.168.1.50
./sshmack scan '[2001:db8::1]:22'
./sshmack scan -f targets.txt
./sshmack scan -f targets.txt extra-host.example
```

The default port is 22. A target file contains one target per line; empty lines and lines beginning with `#` are ignored. For example:

```text
# Web and database servers
web.example:22
db.example:2222
192.168.20.0/24
```

IPv4 CIDRs and inclusive IPv4 ranges are expanded locally. For a CIDR with more than two addresses, the first and last addresses are excluded; `/31` and `/32` retain all addresses. Expansion is limited to 65,536 targets. Individual IPv6 addresses are supported, but IPv6 ranges and CIDR expansion are not.

### Timeouts and concurrency

```sh
./sshmack scan --timeout 3s --concurrency 64 192.168.1.0/24
./sshmack scan --rate 1 --concurrency 1 192.168.1.0/24
```

The defaults are a five-second per-target timeout and 32 concurrent scans. `--timeout` bounds the work on each target, including name resolution, connections, optional discovery, and SSH probing. Slow or filtered hosts may finish after faster hosts; results are emitted in completion order, not IP order.

`--rate` limits the pace of **starting targets** across the scan, including any baseline targets. The value is targets per second and may be fractional: `--rate 0.5` starts at most about one target every two seconds. A value of `0` (the default) disables pacing. Supported positive values range from `0.001` to `1000000` targets per second. Time spent waiting for a start slot is not counted against the per-target `--timeout`.

`--concurrency` limits simultaneous active target scans; `--rate` controls how frequently those scans start. For a conservative scan, combine a low rate with low concurrency, such as `--rate 1 --concurrency 1`. Pacing target starts does not strictly limit TCP connections, packets, or bandwidth: a target can involve multiple connections, an optional precheck, or ping discovery. Baselines are paced as target starts too. A nonzero rate is saved in snapshot `settings.rate_targets_per_second`.

A TCP precheck is optional and disabled by default:

```sh
./sshmack scan --precheck --precheck-timeout 500ms 192.168.1.0/24
```

It makes an additional TCP connection before the SSH probe. That can be useful when experimenting with timeout settings, but it also increases the number of connections to the target. `--no-precheck` disables it.

### Optional ping discovery

On Linux, `--ping` sends an IPv4 ICMP echo request before the SSH probe:

```sh
./sshmack scan --ping --ping-timeout 500ms 192.168.1.0/24
```

A host that does not answer is recorded as `icmp-no-reply` and is **not** SSH-scanned. It may still be reachable: ICMP can be blocked while SSH is open. For the most complete SSH inventory, scan without `--ping`.

The implementation uses Linux ICMP datagram sockets rather than an external `ping` program. The process must be allowed to create such sockets; if not, the command reports an error before scanning. Ping discovery supports IPv4 only. With a hostname that resolves to multiple IPv4 addresses, ping checks the first resolved address, which may differ from the one subsequently used for SSH. The ping timeout is part of the overall per-target timeout.

## Output formats and filters

### Human output

By default, stdout receives one compact line per target. A line includes status, an OS guess if available, finding counts, and recognized advertised PQ support. For the full per-host output, including algorithms, findings, banner and any retrieved host key:

```sh
./sshmack scan --details host.example
```

The default progress and summary go to stderr. `--quiet` suppresses progress and the summary. Use `--verbose` to print scan phases to stderr; it is separate from `--details`.

### JSON snapshot

`--json` emits one versioned JSON document. It is the input format for `fleet` and `diff`:

```sh
./sshmack scan --json -o scan.json 192.168.1.0/24
./sshmack scan --json host.example | jq '.hosts[0]'
```

`jq` is optional and is not required by sshmack. Without `-o`, JSON goes to stdout. `-o` creates a new file with mode `0600` and refuses to overwrite an existing file unless `--force` is supplied:

```sh
./sshmack scan --json --force -o scan.json 192.168.1.0/24
```

The snapshot records the schema version, scan timestamps and settings, assessment date, profile definition, any output filters, and host records. Settings and the profile are saved so that the context of an assessment can be inspected later.

### NDJSON

`--ndjson` emits one JSON object per selected target as results complete:

```sh
./sshmack scan --ndjson 192.168.1.0/24 | jq -c 'select(.status == "open")'
./sshmack scan --ndjson -o hosts.ndjson 192.168.1.0/24
```

NDJSON is useful for processing results as they arrive. It is not a snapshot accepted by `fleet` or `diff`. The scanner currently retains results in memory even when streaming NDJSON, so this mode does not provide constant-memory scanning. `--json` and `--ndjson` are mutually exclusive.

### Filters

Filters combine with AND and apply to human, JSON, and NDJSON results. They select host records; they do not change which hosts are scanned. The summary on stderr still counts the full scan.

| Option | Host records selected |
| --- | --- |
| `--open-only` | SSH services for which the algorithm probe succeeded. |
| `--findings-only` | Hosts with a finding at or above `--min-level`. |
| `--min-level info\|review\|remove` | Threshold for `--findings-only`; default `review`. Lower-level findings remain in a selected host's record. |
| `--errors-only` | Incomplete scans and host key collection errors. Closed ports are excluded. |
| `--os TEXT` | Case-insensitive substring match against the OS guess or any OS candidate. |
| `--pq yes\|no\|unknown` | Recognized PQ hybrid KEX advertised, none recognized in a successful probe, or algorithms not observed. |
| `--mismatch-only` | Targets that do not match an explicitly configured baseline. |

Examples:

```sh
./sshmack scan --findings-only --min-level remove 192.168.1.0/24
./sshmack scan --errors-only 192.168.1.0/24
./sshmack scan --open-only --os ubuntu 192.168.1.0/24
./sshmack scan --open-only --pq no 192.168.1.0/24
./sshmack scan --ndjson --findings-only --min-level review 192.168.1.0/24
```

`--pq no` means no *recognized* hybrid PQ algorithm was advertised in a successful probe. It does not prove that all PQ support is absent. `--pq unknown` includes targets whose algorithms were not observed. Profile coverage and the built-in PQ name list are incomplete.

## Understand a result

### Status and incomplete observations

| Status | Meaning |
| --- | --- |
| `open` | SSH banner and algorithm probing succeeded. Host key collection can still fail separately. |
| `closed` | The connection was refused. |
| `filtered` | The optional TCP precheck timed out or failed in a way classified as filtered. |
| `unreachable` | A network or host route error was reported. |
| `non-ssh` | The response did not match an expected SSH banner or KEXINIT. |
| `timeout` | The SSH probe timed out. |
| `ssh-error` | Another SSH probe error occurred. |
| `icmp-no-reply` | Optional ping received no response; SSH was not checked. |
| `icmp-error` | Optional ping discovery failed. |

Error classification reflects the information available to the scanner and is not proof of a firewall rule or host state. A server may disconnect after sending a banner; when available, that banner is preserved in the result. `host_key_error` records a separate failure to retrieve a host key after algorithm probing.

### Algorithms, findings, and PQ

The `algorithms` object contains the server's advertised SSH KEX, host-key, encryption, MAC, and compression lists. Cipher, MAC, and compression lists are directional. An advertised algorithm is not necessarily one that a real client will negotiate.

`findings` are produced by the selected profile and may have levels `info`, `review`, or `remove`. Read the message and source before making changes, and check client compatibility. `unclassified` contains advertised category/name pairs without an active rule in that profile; it can include SSH extension names as well as algorithm names. It does not mean that a name is unsafe, and an empty finding list does not mean that the host is compliant.

`advertised_pq_hybrid_kex` lists recognized advertised hybrid PQ key exchanges. It records advertisement, not a successful PQ negotiation. The SSH library can use `mlkem768x25519-sha256` when collecting a host key; other combinations depend on library support. Incompatible client and server algorithm lists can prevent host key collection even if a banner and KEXINIT were received.

### Host keys and fingerprints

When a handshake reaches a host key, `host_keys` records its type and SHA256 and legacy MD5 fingerprints. Only the key selected for that handshake is collected, not every key type the server offers. A missing key does not establish that the server has no key. A different selected key across scans can have causes other than a key replacement.

`hassh_server` is a fingerprint derived from advertised algorithm lists. Use it to group similar observations, not as a host identity or proof of security.

### OS guesses

`software` contains the matched SSH product and any OS guess. `software.os_candidates` can contain possible OS releases derived from default banners. Candidate `match` values distinguish `exact` banner matches from the less specific `package-build` match. More than one release can share a banner; all matching candidates are retained.

These are best guesses based on self-reported banners and embedded datasets. Customized banners, package updates, reused packages, and incomplete or stale datasets can make the guess inaccurate. Use your inventory or authenticated configuration management to verify an OS and patch level.

To inspect candidates from a snapshot:

```sh
jq '.hosts[] | select(.software.os_candidates != null) | {target, banner, software}' scan.json
```

## Fleet reports

Generate a report without scanning the network again:

```sh
./sshmack fleet scan.json
./sshmack fleet --min-level info scan.json
./sshmack fleet --json scan.json > fleet.json
```

`fleet` reads a JSON snapshot, groups findings and unclassified names, and lists affected targets. The default finding threshold is `review`; `--min-level info` includes informational findings. It also reports target status counts, host key errors, and PQ groups:

- `advertised`: at least one recognized hybrid PQ KEX was advertised.
- `none_recognized`: SSH algorithms were observed, but none matched the built-in PQ list.
- `unknown`: SSH algorithms were not observed.

The report uses the findings saved in the snapshot; it does **not** reevaluate the observations with a newer profile. It warns when the snapshot records output filters, because its totals then cover only included hosts. Older snapshots might not record whether they were filtered. A missing finding does not establish compliance.

## Compare scans

```sh
./sshmack diff scan-1.json scan-2.json
./sshmack diff --json scan-1.json scan-2.json > changes.json
```

`diff` compares target presence, status, available banners, algorithm lists, available selected host keys, and findings. Algorithm lists are compared including order. A profile, profile definition, or assessment-date change appears as an `assessment_context` change. A change in findings can therefore reflect a changed assessment as well as a changed server.

A target absent from a later snapshot is reported as `absent_from_scan`; it is not proof that the host was removed from the network. If the later snapshot was filtered, the corresponding result is `not_in_current_report`. If the earlier snapshot was filtered, a newly visible target can be `not_in_previous_report` rather than `added`. When a host key is available in only one scan, the difference is `unknown`, not a confirmed removal.

## Baseline comparison

A baseline is a known target whose advertised algorithm lists are captured before the scan. A target matches if its lists match **any** baseline exactly, including order:

```sh
./sshmack scan --baseline reference.example 192.168.1.0/24
./sshmack scan --baseline rhel9.example --baseline rhel10.example \
  --mismatch-only --json -o mismatches.json 192.168.1.0/24
```

`--baseline` may be repeated or contain comma-separated targets. A baseline must be reachable and successfully probed before the scan can proceed. `--mismatch-only` requires at least one baseline. It filters the output, so a saved mismatch-only snapshot is not a complete fleet inventory. A matching baseline shows configuration similarity; it does not establish security or compliance.

## Profiles and custom rules

### Built-in profiles

- `balanced` is the default. It contains selected practical legacy-algorithm checks and recognizes some common names. Coverage is incomplete.
- `nist` contains selected date-sensitive indicators based on the [NIST transition timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines). It is not a complete NIST or FIPS compliance assessment.

```sh
./sshmack scan --profile nist host.example
./sshmack scan --profile nist --as-of 2028-01-01 host.example
```

The assessment date defaults to the current UTC date. `--as-of` evaluates the rules present in the chosen profile for that date; it does not reconstruct historical versions of NIST policy. The NIST profile's source guidance and applicability can change, and an advertised algorithm alone does not establish how an implementation is validated.

### A custom JSON profile

Copy [examples/profiles.json](../examples/profiles.json) or create a file such as:

```json
{
  "profiles": {
    "site": {
      "description": "Example local SSH policy",
      "rules": [
        {
          "category": "kex",
          "algorithm": "diffie-hellman-group1-sha1",
          "level": "remove",
          "message": "Plan removal after checking client compatibility",
          "source": "Internal policy"
        },
        {
          "category": "hostkey",
          "algorithm": "ssh-ed25519",
          "level": "review",
          "message": "Review the host key transition plan",
          "from": "2027-01-01"
        }
      ]
    }
  }
}
```

Use it with:

```sh
./sshmack scan --config profiles.json --profile site --json -o site-scan.json host.example
```

The `profiles` object maps profile names to definitions. A custom profile with the same name as a built-in profile **replaces** it; it does not extend the built-in rules. Each rule matches an exact advertised name and has:

- `category`: `kex`, `hostkey`, `cipher`, `mac`, or `compression`.
- `algorithm`: the exact advertised SSH name.
- `level`: `recognized`, `info`, `review`, or `remove`.
- `message`: a required explanation; `source` is optional.
- `from` and `until`: optional inclusive dates in `YYYY-MM-DD` format.

`recognized` marks an advertised name as covered by the profile without producing a finding. It is not by itself a security or compliance guarantee. Rules with different date ranges can express a change over time. Invalid categories, levels, and dates are rejected before scanning. Client-to-server and server-to-client cipher, MAC, and compression lists are evaluated together by category; findings do not identify the direction.

## Automation and exit codes

```sh
./sshmack scan --json --fail-on-findings --fail-on-errors \
  -o scan.json 192.168.1.0/24
```

| Exit code | Meaning |
| --- | --- |
| `0` | Command completed without a requested failure condition. |
| `1` | Argument, runtime, or output error. |
| `2` | At least one `remove` finding and `--fail-on-findings` was set. |
| `3` | At least one scan or host key error and `--fail-on-errors` was set. |

If both requested failure conditions occur, code `2` takes precedence. Exit flags evaluate all scanned targets, including those hidden by output filters. A refused TCP connection has an error in the result and therefore counts with `--fail-on-errors`; this differs from `--errors-only`, which excludes closed ports from displayed records.

`-o` prevents accidental overwrite by default. Shell redirection such as `> fleet.json` is handled by the shell and does not have that protection. Treat target lists, banners, fingerprints, snapshots, and reports as sensitive operational data.

## Troubleshooting and limitations

- **A scan seems stuck near the end:** results finish out of order and a few slow targets can take the configured timeout. Try `--verbose` and a shorter `--timeout` to see which phase is active.
- **A host answers SSH but is missing with `--ping`:** it may block ICMP. Repeat the scan without `--ping`.
- **`host_key_error` is present:** the SSH algorithm probe may have succeeded even though the subsequent handshake failed. The server and scanner might not share a supported handshake algorithm, or the target might have disconnected or timed out. The key is unknown, not confirmed missing.
- **No OS or several OS candidates:** banners are not a reliable OS inventory. Confirm via an authoritative inventory or authenticated tooling.
- **No findings:** the profile may not cover all advertised names. Inspect `unclassified`, and remember that profile findings are not a complete security assessment.
- **A report has fewer hosts than expected:** check `output_filters`, target input, and ping settings. A filtered snapshot is not a full inventory.
- **A report is too large:** NDJSON streams output but results are still retained in memory. Target expansion is capped at 65,536 addresses.
