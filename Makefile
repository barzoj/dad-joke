# Local build helpers mirroring scripts/build.ps1 ldflags.
# Canonical link package for metadata:
MODULE := github.com/barzoj/dad-joke
PKG := $(MODULE)/internal/buildinfo

VERSION ?= 0.0.1-dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
RELEASE_API_URL ?= https://api.github.com/repos/barzoj/dad-joke/releases/latest

LDFLAGS := -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).ReleaseAPIURL=$(RELEASE_API_URL)

.PHONY: test cover build build-windows build-server vet generate winres

# TypeSpec → OpenAPI 3.0.0 → oapi-codegen. Output under gen/ (gitignored).
generate:
	npm ci
	npm run generate:typespec
	mkdir -p gen/go/agentapi gen/go/controlapi
	go generate ./api

# Windows VERSIONINFO .syso for cmd/dad-joke (gitignored; from VERSION / release tag).
winres:
	go tool go-winres make \
		--in cmd/dad-joke/winres/winres.json \
		--out cmd/dad-joke/rsrc \
		--arch amd64 \
		--file-version "$(VERSION)" \
		--product-version "$(VERSION)"

test:
	CGO_ENABLED=0 go test ./...

# Race + atomic coverprofile (Linux/macOS with CGO). Enforces internal/ floor via scripts/coverage-report.py.
# Set DAD_JOKE_MONGODB_URI to include live MongoDB DAL integration tests in coverage.
cover:
	CGO_ENABLED=1 go test -race -coverprofile=coverage.out -covermode=atomic ./...
	python3 scripts/coverage-report.py --profile coverage.out --internal-min 70

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dad-joke ./cmd/dad-joke

build-windows: winres
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dad-joke.exe ./cmd/dad-joke

build-server:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o server ./cmd/server
