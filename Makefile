GO ?= go
BIN ?= sshmack
BANNERDB_SOURCE ?= data/nmap-service-probes
GOCACHE ?= $(CURDIR)/.cache/go-build
GOMODCACHE ?= $(CURDIR)/.cache/go-mod
VERSION ?= 1.0.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: all bannerdb build test clean rhel8-container

all: build

bannerdb:
	GOCACHE=$(GOCACHE) GOMODCACHE=$(GOMODCACHE) $(GO) run ./scripts/update-bannerdb -source $(BANNERDB_SOURCE) -out internal/bannerdb/nmap_snapshot.go

build: bannerdb
	CGO_ENABLED=0 GOCACHE=$(GOCACHE) GOMODCACHE=$(GOMODCACHE) $(GO) build -buildvcs=false -trimpath -ldflags="$(LDFLAGS)" -o $(BIN) ./cmd/sshmack

test: bannerdb
	GOCACHE=$(GOCACHE) GOMODCACHE=$(GOMODCACHE) $(GO) test ./...

clean:
	rm -f $(BIN)

rhel8-container:
	podman build -f Containerfile.rhel8 -t sshmack-rhel8-build .
