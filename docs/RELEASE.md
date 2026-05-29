# Release Process

This document describes the manual release process for `sshmack`.

## Preconditions

- `make test` passes locally.
- `make build` produces a working `./sshmack` binary.
- `make rhel8-container` passes, verifying the project builds on a RHEL8-compatible UBI8 base image.
- GitHub CLI is authenticated with permission to push to `github.com/espegro/sshmack`.

## Versioning

Set the release version through `make`:

```bash
make build VERSION=1.0.0
./sshmack version
```

The build embeds version, commit, and build date through linker flags.

## Build Release Artifact

```bash
mkdir -p dist
make build VERSION=1.0.0 BIN=dist/sshmack-linux-amd64
sha256sum dist/sshmack-linux-amd64 > dist/sshmack-linux-amd64.sha256
```

The binary is built with `CGO_ENABLED=0`, so it is suitable for RHEL8-compatible Linux systems when built for `linux/amd64`.

## Create GitHub Release

```bash
git tag -a v1.0.0 -m "sshmack v1.0.0"
git push origin v1.0.0
gh release create v1.0.0 \
  dist/sshmack-linux-amd64 \
  dist/sshmack-linux-amd64.sha256 \
  --title "sshmack v1.0.0" \
  --notes-file docs/releases/v1.0.0.md
```

## Post-Release Checks

```bash
chmod +x sshmack-linux-amd64
./sshmack-linux-amd64 version
./sshmack-linux-amd64 scan --help
```
