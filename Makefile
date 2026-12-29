SHELL := /bin/sh
.DEFAULT_GOAL := check

GO ?= go
PYTHON ?= python3
BUILD_DIR ?= bin
# Use the portable x86-64 baseline even when the local Go toolchain defaults
# to newer CPU instructions. An explicit GOAMD64 environment/make value wins.
GOAMD64 ?= v1
export GOAMD64
PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
INSTALL ?= install
# Embedded release identifier; override with make build VERSION=v1.2.3. Without
# Git it stays empty and the binary falls back to Go module/VCS build metadata.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null)
LDFLAGS = -X github.com/inode64/netbrida/internal/buildinfo.version=$(VERSION)
TOOLS_VENV := $(CURDIR)/bin/tools-venv
export PATH := $(CURDIR)/bin:$(TOOLS_VENV)/bin:$(CURDIR)/bin/node/node_modules/.bin:$(shell $(GO) env GOPATH)/bin:$(PATH)

include tools/versions.mk

# The name of the stamp holds the pins and the Go that built the tools, so check installs them again after a change of
# either instead of checking with old ones.
TOOLS_STAMP := bin/.tools-pnpm-$(shell { cat tools/versions.mk; $(GO) env GOVERSION; } | sha256sum | cut -c1-16)

# The gate runs this many steps at once, and one by one with GATE_JOBS=1. The output of a step comes whole.
GATE_JOBS ?= 4
run_steps = @$(MAKE) --no-print-directory --jobs=$(GATE_JOBS) --output-sync=target

# Propagate package-loading failures; only a genuinely empty module is skipped.
define with_packages
	@set -eu; packages=$$($(GO) list ./...); \
	if [ -z "$$packages" ]; then \
		printf '%s\n' 'SKIP $@: There are no packages in Go yet.'; \
	else \
		$(1); \
	fi
endef

.PHONY: install release
.PHONY: check tools lint-config lint nilaway vuln retracted modules build test test-stress fmt yaml markdown fuzz
.PHONY: check-static check-security tools-go tools-python tools-node
.PHONY: fmt-check deadcode lint-shell lint-workflows secrets secrets-staged secrets-history vuln-binaries publication-check
.PHONY: privacy-check
.PHONY: tools-lab test-lab test-snmpsim test-inspector test-toxiproxy test-netem test-mitmproxy fuzz-smoke

# The tests go first because they take the longest.
check: $(TOOLS_STAMP)
	$(run_steps) test check-static check-security build

check-static: lint-config modules fmt-check lint nilaway deadcode lint-production lint-shell lint-workflows yaml markdown

check-security: publication-check privacy-check vuln retracted vuln-binaries secrets secrets-staged secrets-history

tools: tools-go tools-python tools-node
	@rm -f bin/.tools-*
	@touch $(TOOLS_STAMP)

$(TOOLS_STAMP):
	@$(MAKE) --no-print-directory tools

tools-go:
	GOBIN=$(CURDIR)/bin $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install go.uber.org/nilaway/cmd/nilaway@$(NILAWAY_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install golang.org/x/tools/cmd/deadcode@$(GOTOOLS_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install github.com/google/yamlfmt/cmd/yamlfmt@$(YAMLFMT_VERSION)

tools-python:
	$(PYTHON) -m venv "$(TOOLS_VENV)"
	"$(TOOLS_VENV)/bin/python" -m pip install --disable-pip-version-check \
		yamllint==$(YAMLLINT_VERSION) shellcheck-py==$(SHELLCHECK_PY_VERSION)

tools-node:
	mkdir -p "$(CURDIR)/bin/node"
	pnpm --dir "$(CURDIR)/bin/node" add --ignore-scripts --save-exact markdownlint-cli@$(MARKDOWNLINT_VERSION)

lint-config:
	golangci-lint config verify

modules:
	$(GO) mod tidy -diff
	$(GO) mod verify

lint:
	$(call with_packages,golangci-lint run ./...)

# Test calls can hide unused declarations and constant arguments.
.PHONY: lint-production
lint-production:
	golangci-lint run --tests=false --enable-only=unused,unparam ./...

nilaway:
	$(call with_packages,nilaway -include-pkgs=github.com/inode64/netbrida -exclude-test-files=false ./...)

vuln:
	$(call with_packages,govulncheck -test ./...)

vuln-binaries: build
	govulncheck -mode=binary "$(BUILD_DIR)/netbrida"

# Fail on any required module version its authors retracted. Retraction data comes from each module's
# latest go.mod, so the lookup runs against a scratch copy and never rewrites go.mod or go.sum.
retracted:
	@set -eu; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' 0; \
		cp go.mod go.sum "$$scratch"/; \
		$(GO) list -modfile="$$scratch/go.mod" -mod=mod -m -retracted \
			-f '{{if .Retracted}}{{.Path}} {{.Version}} is retracted: {{join .Retracted "; "}}{{end}}' all \
			> "$$scratch/retracted"; \
		output=$$(sed '/^$$/d' "$$scratch/retracted"); \
		if [ -n "$$output" ]; then printf '%s\n' "$$output" >&2; exit 1; fi

deadcode:
	@sh tools/check-deadcode.sh "$(GO)"

# Every tracked shell script, so a new one is checked without editing this list. OpenRC reads the variables of a
# service script (SC2034) and runs it with a shell its #! line does not name.
lint-shell:
	@set -eu; scripts=$$(git ls-files -- '*.sh'); \
	if [ -z "$$scripts" ]; then \
		printf '%s\n' 'SKIP $@: There are no shell scripts yet.'; \
	else \
		shellcheck $$scripts; \
	fi; \
	services=$$(git ls-files -- '*.openrc'); \
	if [ -n "$$services" ]; then shellcheck --shell=sh --exclude=SC2034 $$services; fi

lint-workflows:
	actionlint

secrets:
	gitleaks dir --redact --no-banner --config .gitleaks.toml .

secrets-staged:
	gitleaks git --pre-commit --staged --redact --no-banner --config .gitleaks.toml .

secrets-history:
	gitleaks git --redact --no-banner --config .gitleaks.toml --log-opts=--all .

# Ignoring a path does not remove an already staged file from a future commit.
publication-check:
	@set -eu; paths=$$(git ls-files -- \
		':(top)AGENTS.md' ':(top)CLAUDE.md' ':(top)hosts' ':(top)docs' ':(top)scripts' \
		':(top)reports' ':(top)bin' \
		':(top).idea' ':(top).vscode' ':(top).history' ':(top).codex' ':(top).claude' \
		':(top).env' ':(top).env.*' ':(top,exclude).env.example'); \
		if [ -n "$$paths" ]; then \
			printf '%s\n' 'Private files or generated artifacts are staged or tracked:' "$$paths" >&2; \
			exit 1; \
		fi

# The repository is public: no file may name a host, client or address of the operator's fleet. The scan has to
# know the fleet, so it lives in the operator's private repository next to this checkout, which also installs it as a
# pre-push hook; without it, as in CI, the scan is skipped.
PRIVACY_CHECK ?= ../herramientas-proyectos/comprobar-privacidad.py
privacy-check:
	@if [ -f "$(PRIVACY_CHECK)" ]; then $(PYTHON) "$(PRIVACY_CHECK)" .; \
		else echo "privacy-check: no $(PRIVACY_CHECK); fleet-name scan skipped"; fi

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o "$(BUILD_DIR)/netbrida" ./cmd/netbrida

# The assets of a release, in $(RELEASE_DIR): a tar.gz and a .deb for each architecture, built for its baseline, and
# their checksums. Building the .deb needs dpkg-deb.
RELEASE_DIR = $(BUILD_DIR)/release
RELEASE_ARCHES ?= amd64 arm64
release:
	@case "$(VERSION)" in \
		''|[!a-zA-Z0-9]*|*[!a-zA-Z0-9._+-]*) \
			echo 'VERSION must start with a letter or digit and hold only letters, digits, dots, _, + or -.' >&2; \
			exit 2 ;; \
		esac
	rm -rf "$(RELEASE_DIR)"
	@set -eu; for arch in $(RELEASE_ARCHES); do \
		build="$(RELEASE_DIR)/build-$$arch"; root="$(RELEASE_DIR)/root-$$arch"; \
		$(MAKE) install BUILD_DIR="$$build" DESTDIR="$$root" PREFIX=/usr GOOS=linux GOARCH="$$arch" GOAMD64=v1 \
			GOARM64=v8.0 VERSION="$(VERSION)"; \
		packaging/release.sh "$(VERSION)" "$(RELEASE_DIR)" "$$arch"; \
		rm -rf "$$build" "$$root"; \
	done
	cd "$(RELEASE_DIR)" && sha256sum netbrida* > SHA256SUMS

# test-lab is not a prerequisite because make would leave the tests behind the other steps of the gate.
test:
	@$(MAKE) --no-print-directory test-lab
	$(call with_packages,mkdir -p bin && $(GO) test -race -shuffle=on -count=1 -timeout=5m -covermode=atomic -coverpkg=./... -coverprofile=bin/coverage.out ./... && $(GO) tool cover -func=bin/coverage.out)

test-lab:
	$(PYTHON) -B -m unittest discover -s tools -p 'test_*.py'

test-stress:
	$(call with_packages,$(GO) test -race -shuffle=on -count=20 -timeout=15m ./...)

fmt:
	$(call with_packages,golangci-lint fmt ./...)

fmt-check:
	@set -eu; output=$$(mktemp); trap 'rm -f "$$output"' 0; \
		golangci-lint fmt --diff ./... > "$$output"; \
		cat "$$output"; test ! -s "$$output"

yaml:
	yamlfmt -lint
	yamllint --strict . .yamlfmt

markdown:
	markdownlint --config .markdownlint.yml '**/*.md' --ignore bin --ignore vendor

# Example: make fuzz FUZZ_PACKAGE=./internal/parser FUZZ_TARGET=FuzzParse
FUZZ_TIME ?= 30s
fuzz:
	@test -n "$(FUZZ_PACKAGE)" -a -n "$(FUZZ_TARGET)" || { echo 'Set FUZZ_PACKAGE and FUZZ_TARGET.'; exit 2; }
	$(GO) test -race -run='^$$' -fuzz='^$(FUZZ_TARGET)$$' -fuzztime=$(FUZZ_TIME) $(FUZZ_PACKAGE)

# Each target needs its own fuzz process. Fail if discovery or any target fails.
fuzz-smoke:
	@set -eu; packages=$$($(GO) list ./...); \
	for package in $$packages; do \
		listed=$$($(GO) test -list '^Fuzz' "$$package"); \
		for target in $$(printf '%s\n' "$$listed" | sed -n '/^Fuzz/p'); do \
			$(GO) test -race -run='^$$' -fuzz="^$$target$$" -fuzztime=$(FUZZ_TIME) -parallel=2 "$$package"; \
		done; \
	done

tools-lab:
	$(PYTHON) -m venv bin/lab-venv
	bin/lab-venv/bin/python -m pip install snmpsim==$(SNMPSIM_VERSION) mitmproxy==$(MITMPROXY_VERSION)
	mkdir -p bin/lab-node
	pnpm --dir bin/lab-node add --ignore-scripts --save-exact @modelcontextprotocol/inspector@$(MCP_INSPECTOR_VERSION)
	GOBIN=$(CURDIR)/bin $(GO) install github.com/Shopify/toxiproxy/v2/cmd/server@$(TOXIPROXY_VERSION)

test-snmpsim test-toxiproxy test-netem test-mitmproxy:
	$(PYTHON) tools/lab.py $(patsubst test-%,%,$@)

test-inspector: build
	$(PYTHON) tools/lab.py inspector

# DESTDIR stages packaging without embedding the staging directory in installed paths.
install: build
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)"
	$(INSTALL) -m 0755 "$(BUILD_DIR)/netbrida" "$(DESTDIR)$(BINDIR)/netbrida"
	$(INSTALL) -d "$(DESTDIR)$(DATADIR)/mcp-programs"
	$(INSTALL) -m 0644 share/mcp-programs/netbrida.yml "$(DESTDIR)$(DATADIR)/mcp-programs/netbrida.yml"
	sed -i 's|^program: .*|program: $(BINDIR)/netbrida|' "$(DESTDIR)$(DATADIR)/mcp-programs/netbrida.yml"
