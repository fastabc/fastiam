.PHONY: check-zero-deps check-no-reverse-deps check-contracts check-release-manifests test-release-dryrun vet-all test-root test-submodules test-all tidy

GOPROXY ?= https://proxy.golang.org,direct
GOPRIVATE ?= github.com/fastabc/*
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod */*/*/*/go.mod))

check-zero-deps:
	@set -eu; \
	mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -mod=readonly -m -f '{{.Path}}{{if .Replace}} => {{.Replace.Path}}{{end}}' all)"; \
	test "$$(printf '%s\n' "$$mods" | LC_ALL=C sort)" = "$$(printf '%s\n' github.com/fastabc/fastiam github.com/fastabc/fastkit)" || \
	{ printf 'unexpected root module graph:\n%s\n' "$$mods" >&2; exit 1; }; \
	vers="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -mod=readonly -m -f '{{if not .Main}}{{.Version}}{{end}}' all)"; \
	if printf '%s\n' "$$vers" | grep -Eq '^v0\.0\.0(-|$$)'; then \
		printf 'ERROR: root module graph contains unpinned v0.0.0 dependency:\n%s\n' "$$vers" >&2; exit 1; fi

check-no-reverse-deps:
	@set -eu; deps="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -mod=readonly -deps -test ./...)"; \
	if printf '%s\n' "$$deps" | grep -E '^github\.com/fastabc/(fastmesh|fastworkq|fastui|fastcert|fastdash|fastgate)(/|$$)'; then \
		echo "ERROR: forbidden reverse dependency" >&2; exit 1; fi

check-contracts:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./httpapi/identity/testdata/fastui
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go build -o /dev/null ./httpapi/identity/testdata/fastui
	python3 -m json.tool api/openapi/v1/identity.json > /dev/null
	python3 -m json.tool api/openapi/v1/pdp.json > /dev/null
	python3 -m json.tool api/openapi/v1/admin.json > /dev/null

check-release-manifests:
	./scripts/check-release-manifests.sh

test-release-dryrun:
	./scripts/test-release-dryrun.sh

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
