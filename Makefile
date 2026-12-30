SHELL := /bin/bash

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := pudns
PKG := ./cmd/pudns
CONF_DIR ?= conf
CHINA_LIST_REPO ?= https://github.com/felixonmars/dnsmasq-china-list.git
CHINA_LIST_REF ?= master

.PHONY: all build test vet fmt bench net-test net-bench dist linux darwin windows clean tidy conf

all: build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BIN) $(PKG)

tidy:
	go mod tidy && go mod verify

test:
	go test -race ./...

bench:
	go test -run '^$$' -bench . -benchmem ./...

net-test:
	PUDNS_NETWORK_TEST=1 go test -v -run '^TestNetworkGoogleFilter$$' ./internal/upstream

net-bench:
	PUDNS_NETWORK_TEST=1 go test -run '^$$' -bench '^BenchmarkNetworkGoogleFilter$$' -benchmem -benchtime=10x ./internal/upstream

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

# Cross-compile matrix: add "<os>/<arch>" entries to extend the dist targets.
DIST_BINS := $(BIN)
DIST_PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

platform_os = $(word 1,$(subst /, ,$(1)))
platform_arch = $(word 2,$(subst /, ,$(1)))
arch_label = $(if $(filter amd64,$(1)),x64,$(1))
platform_label = $(call platform_os,$(1))-$(call arch_label,$(call platform_arch,$(1)))
platform_ext = $(if $(filter windows,$(call platform_os,$(1))),.exe,)
platform_targets = $(foreach b,$(DIST_BINS),dist/$(b)-$(call platform_label,$(1))$(call platform_ext,$(1)))
os_targets = $(foreach p,$(filter $(1)/%,$(DIST_PLATFORMS)),$(call platform_targets,$(p)))

DIST_TARGETS := $(foreach p,$(DIST_PLATFORMS),$(call platform_targets,$(p)))

dist: $(DIST_TARGETS)
linux: $(call os_targets,linux)
darwin: $(call os_targets,darwin)
windows: $(call os_targets,windows)

# Target name format: dist/<bin>-<os>-<arch>[.exe].
# Each artifact is an independent target, so `make -j dist` builds every
# OS/arch/binary combination in parallel.
target_os = $(word 2,$(subst -, ,$(1)))
target_arch = $(patsubst x64,amd64,$(basename $(word 3,$(subst -, ,$(1)))))
dist/%: FORCE
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=$(call target_os,$*) GOARCH=$(call target_arch,$*) go build -trimpath -ldflags "$(LDFLAGS)" -o $@ $(PKG)

FORCE:

conf:
	@mkdir -p $(CONF_DIR)
	@tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	git clone --depth=1 --branch $(CHINA_LIST_REF) $(CHINA_LIST_REPO) "$$tmp/list" && \
	$(MAKE) -C "$$tmp/list" raw && \
	cp "$$tmp/list"/accelerated-domains.china.raw.txt "$$tmp/list"/apple.china.raw.txt "$$tmp/list"/google.china.raw.txt $(CONF_DIR)/ && \
	ls -lh $(CONF_DIR)/accelerated-domains.china.raw.txt $(CONF_DIR)/apple.china.raw.txt $(CONF_DIR)/google.china.raw.txt

clean:
	rm -rf bin dist
