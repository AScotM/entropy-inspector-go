# SPDX-License-Identifier: GPL-3.0-or-later
GO ?= go
BINARY ?= entropy-inspector

.PHONY: all build test vet fmt clean
all: build

build:
	$(GO) build -o $(BINARY) .

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w *.go

clean:
	rm -f $(BINARY)
