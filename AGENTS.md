# Repository Guidelines

## Project Structure & Module Organization

This repository is for one Go CLI tool for SSH inspection. It should scan SSH services, report supported and unsupported algorithms, recommend algorithms to add or remove, calculate the remote host key hash, estimate the remote OS from known SSH banners, and accept a single host, host/port pair, range, or input list.

Recommended layout:

- `cmd/sshmack/`: CLI entry point, argument parsing, and user-facing output.
- `internal/scan/`: connection handling, target expansion, timeouts, and result collection.
- `internal/sshprobe/`: SSH banner, key exchange, host key hash, and algorithm probing.
- `internal/advice/`: policy tables and recommendations for weak, legacy, and preferred algorithms.
- `internal/bannerdb/`: known SSH banner patterns and OS guesses.
- `testdata/`: sample banners, scan lists, and protocol fixtures.

## Build, Test, and Development Commands

Use the Go toolchain:

- `go test ./...`: run all unit and integration-style tests.
- `go build ./cmd/sshmack`: build the CLI.
- `go run ./cmd/sshmack host example.com:22`: scan one host.
- `go run ./cmd/sshmack file targets.txt`: scan targets from a list.
- `gofmt -w .`: format Go files before committing.

## Coding Style & Naming Conventions

Use idiomatic Go and `gofmt`. Keep package names short, lowercase, and descriptive, for example `scan`, `sshprobe`, and `bannerdb`. Export only APIs needed across packages. Prefer structured result types over string parsing.

Avoid external dependencies by default. Optional dependencies must be justified and isolated so the core scanner remains buildable with the standard library.

## Testing Guidelines

Add tests with every behavioral change. Use table-driven tests for target parsing, range expansion, banner matching, host key hash formatting, and recommendation logic. Name tests after behavior, for example `TestParseTargetRange`.

Network tests must be opt-in and skipped by default unless they use local fixtures. Keep deterministic protocol samples in `testdata/`.

## Commit & Pull Request Guidelines

Git history is unavailable in this scaffold, so no existing commit convention can be inferred. Use short, imperative commit subjects such as `Add connection parser` or `Fix config validation`.

Pull requests should include a concise description, the reason for the change, test results, and any relevant issue links. For CLI output changes, include before-and-after command output.

## Security & Configuration Tips

Treat scan targets and results as sensitive. Do not commit private host lists, keys, tokens, or customer banners. Default to conservative timeouts, clear error reporting, and no credential handling. This tool should inspect public SSH negotiation data only.
