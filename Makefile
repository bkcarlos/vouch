VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS    := -s -w \
	-X vouch/internal/version.Version=$(VERSION) \
	-X vouch/internal/version.Commit=$(COMMIT) \
	-X vouch/internal/version.BuildTime=$(BUILD_TIME)

.PHONY: web-install web-build build build-linux dev-api dev-web test clean

web-install:
	cd web && pnpm install

web-build:
	cd web && pnpm build

build: web-build
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o bin/vouch ./cmd/vouch

build-linux: web-build
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o bin/vouch-linux-amd64 ./cmd/vouch

dev-api:
	go run ./cmd/vouch

dev-web:
	cd web && pnpm dev

test:
	go test -v ./...

clean:
	rm -rf bin/ web/dist/
