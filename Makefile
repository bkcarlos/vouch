.PHONY: web-install web-build build dev-api dev-web test clean

web-install:
	cd web && pnpm install

web-build:
	cd web && pnpm build

build: web-build
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/vouch ./cmd/vouch

dev-api:
	go run ./cmd/vouch

dev-web:
	cd web && pnpm dev

test:
	go test -v ./...

clean:
	rm -rf bin/ web/dist/
