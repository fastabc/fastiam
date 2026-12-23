.PHONY: check-zero-deps check-no-reverse-deps vet-all test-root test-submodules test-all tidy

GOPROXY ?= https://proxy.golang.org,direct
GOPRIVATE ?= github.com/fastabc/*
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod))

check-zero-deps:
	@mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -m all)"; \
	echo "$$mods"; \
	count="$$(echo "$$mods" | wc -l | tr -d ' ')"; \
	if [ "$$count" -ne 2 ]; then \
		echo "ERROR: root module must have zero third-party deps (expected 2 lines, got $$count)"; \
		exit 1; \
	fi

check-no-reverse-deps:
	@if GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -deps ./... | grep -E 'fastmesh|fastworkq'; then \
		echo "ERROR: forbidden reverse dependency detected"; \
		exit 1; \
	else \
		echo "OK: no reverse deps"; \
	fi

vet-all:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	@for mod in $(SUBMODULES); do \
		echo "=== vet $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...) || exit 1; \
	done

test-root: check-zero-deps check-no-reverse-deps
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...

test-submodules:
	@for mod in $(SUBMODULES); do \
		echo "=== test $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./... && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...) || exit 1; \
	done

test-all: test-root test-submodules

tidy:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go mod tidy
	@for mod in $(SUBMODULES); do \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go mod tidy) || exit 1; \
	done
