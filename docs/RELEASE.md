# Release Process

This document describes the manual release process for `sshmack`.

## Preconditions

- `make test` passes locally.
- `make build` produces a working `./sshmack` binary.
- `make rhel8-container` passes, verifying the project builds on a RHEL8-compatible UBI8 base image.
- GitHub CLI is authenticated with permission to push to `github.com/espegro/sshmack`.

## Versioning

Set the release version for the following commands and create `docs/releases/v${RELEASE_VERSION}.md` with release notes before publishing:

```bash
RELEASE_VERSION=2.1.0
make build VERSION="$RELEASE_VERSION"
./sshmack version
```

The build embeds version, commit, and build date through linker flags.

## Build Release Artifact

```bash
mkdir -p dist
make build VERSION="$RELEASE_VERSION" BIN=dist/sshmack-linux-amd64
(cd dist && sha256sum sshmack-linux-amd64 > sshmack-linux-amd64.sha256)
cp NOTICE.md dist/NOTICE.md
cp internal/bannerdb/data/ssh-default-banners/LICENSE dist/ssh-default-banners-LICENSE.txt
```

The binary is built with `CGO_ENABLED=0`, so it is suitable for RHEL8-compatible Linux systems when built for `linux/amd64`.

## Create GitHub Release

```bash
git tag -a "v${RELEASE_VERSION}" -m "sshmack v${RELEASE_VERSION}"
git push origin "v${RELEASE_VERSION}"
gh release create "v${RELEASE_VERSION}" \
  dist/sshmack-linux-amd64 \
  dist/sshmack-linux-amd64.sha256 \
  dist/NOTICE.md \
  dist/ssh-default-banners-LICENSE.txt \
  --title "sshmack v${RELEASE_VERSION}" \
  --notes-file "docs/releases/v${RELEASE_VERSION}.md"
```

## Post-Release Checks

```bash
chmod +x sshmack-linux-amd64
./sshmack-linux-amd64 version
./sshmack-linux-amd64 scan --help
```
