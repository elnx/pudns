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

dist: linux darwin windows

linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-x64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-arm64 $(PKG)

darwin:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-darwin-x64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-darwin-arm64 $(PKG)

windows:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-windows-x64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-windows-arm64.exe $(PKG)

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
