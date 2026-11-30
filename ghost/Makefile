# GHOST build and checks.
#
# The binary is built with CGO disabled on purpose: the engine isolation child
# (docs/ghost/ISOLATION.md) re-executes this same binary, and a pure-Go static
# build is what makes that re-execution portable and free of a dynamic loader
# inside the stripped-down child root. Every target enforces CGO_ENABLED=0, so
# "go build" by hand and "make build" produce the same binary.

GO ?= go
export CGO_ENABLED := 0

BIN ?= bin
PREFIX ?= /usr/local
GOBIN := $(shell $(GO) env GOPATH)/bin

GHOSTD_PKG := ./cmd/ghostd
VERIFY_PKG := ./cmd/ghost-verify
ENFORCE_PKG := ./cmd/ghost-enforce

.PHONY: all build ghostd ghost-verify ghost-enforce check vet test cross race staticcheck gosec vulncheck fuzz tidy install clean

all: check build

build: ghostd ghost-verify ghost-enforce

ghostd:
	$(GO) build -trimpath -o $(BIN)/ghostd $(GHOSTD_PKG)

ghost-enforce:
	$(GO) build -trimpath -o $(BIN)/ghost-enforce $(ENFORCE_PKG)

ghost-verify:
	$(GO) build -trimpath -o $(BIN)/ghost-verify $(VERIFY_PKG)

# The checks run before every push (see CLAUDE.md).
check: vet test

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

# Every package, tests included, must build for the platforms of the
# agents and of a demonstration console (roadmap C9): nftables and the
# other Linux-only code sit behind build tags.
cross:
	GOOS=windows GOARCH=amd64 $(GO) vet ./...
	GOOS=windows GOARCH=arm64 $(GO) build ./...
	GOOS=darwin GOARCH=arm64 $(GO) build ./...

race:
	$(GO) test -race ./...

# Deeper analysis. The tools are installed on demand with GOFLAGS=-mod=mod so
# they do not touch this module's go.mod.
staticcheck:
	GOFLAGS=-mod=mod $(GO) install honnef.co/go/tools/cmd/staticcheck@latest
	$(GOBIN)/staticcheck ./...

gosec:
	GOFLAGS=-mod=mod $(GO) install github.com/securego/gosec/v2/cmd/gosec@latest
	$(GOBIN)/gosec -quiet ./...

vulncheck:
	GOFLAGS=-mod=mod $(GO) install golang.org/x/vuln/cmd/govulncheck@latest
	$(GOBIN)/govulncheck ./...

fuzz:
	./.github/scripts/ghost-fuzz.sh

tidy:
	$(GO) mod tidy

# Install both binaries. ghostd must keep the capabilities the isolation needs
# (see docs/ghost/DEPLOIEMENT.md); install does not set them.
install: build
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BIN)/ghostd $(DESTDIR)$(PREFIX)/bin/ghostd
	install -m 0755 $(BIN)/ghost-verify $(DESTDIR)$(PREFIX)/bin/ghost-verify

clean:
	rm -rf $(BIN)
