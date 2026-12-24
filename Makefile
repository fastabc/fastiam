.PHONY: check-zero-deps check-no-reverse-deps vet-all test-root test-submodules test-all tidy

GOPROXY ?= https://proxy.golang.org,direct
GOPRIVATE ?= github.com/fastabc/*
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod))

check-zero-deps:
	@set -eu; mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -m -f '{{.Path}}' all)"; \
	test "$$(printf '%s\n' "$$mods" | LC_ALL=C sort)" = "$$(printf '%s\n' github.com/fastabc/fastiam github.com/fastabc/fastkit)" || \
	{ printf 'unexpected root module graph:\n%s\n' "$$mods" >&2; exit 1; }

check-no-reverse-deps:
	@set -eu; deps="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -deps ./...)"; \
	if printf '%s\n' "$$deps" | grep -E '^github\.com/fastabc/(fastmesh|fastworkq|fastui|fastcert|fastdash|fastgate)(/|$$)'; then \
		echo "ERROR: forbidden reverse dependency" >&2; exit 1; fi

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
