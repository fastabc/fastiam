.DEFAULT_GOAL := test-root
.PHONY: check-zero-deps check-no-reverse-deps check-contracts check-release-manifests test-release-dryrun \
	vet-all test-root test-submodules test-all tidy test-tools module-matrix

GO ?= go
PYTHON ?= python3
GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= v0.2.0
CANDIDATE_SOURCE ?= --worktree
RELEASE_TARGET ?=
GOENV = GOWORK=off GOPRIVATE="$(GOPRIVATE)" GOPROXY="$(GOPROXY)" GOTOOLCHAIN=local
GORUN = $(GOENV) "$(GO)"
TOOL = $(GOENV) GO="$(GO)" PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B tools/iam.py

check-zero-deps:
	@set -eu; \
	mods="$$($(GORUN) list -mod=readonly -m -f '{{.Path}}{{if .Replace}} => {{.Replace.Path}}{{end}}' all)"; \
	test "$$(printf '%s\n' "$$mods" | LC_ALL=C sort)" = "$$(printf '%s\n' github.com/fastabc/fastiam github.com/fastabc/fastkit)" || \
	{ printf 'unexpected root module graph:\n%s\n' "$$mods" >&2; exit 1; }; \
	vers="$$($(GORUN) list -mod=readonly -m -f '{{if not .Main}}{{.Version}}{{end}}' all)"; \
	if printf '%s\n' "$$vers" | grep -Eq '^v0\.0\.0(-|$$)'; then \
		printf 'ERROR: root module graph contains unpinned v0.0.0 dependency:\n%s\n' "$$vers" >&2; exit 1; fi

check-no-reverse-deps:
	@set -eu; deps="$$($(GORUN) list -mod=readonly -deps -test ./...)"; \
	if printf '%s\n' "$$deps" | grep -E '^github\.com/fastabc/(fastmesh|fastworkq|fastui|fastcert|fastdash|fastgate)(/|$$)'; then \
		echo "ERROR: forbidden reverse dependency" >&2; exit 1; fi

check-contracts:
	$(GORUN) vet -mod=readonly ./httpapi/identity/testdata/fastui
	$(GORUN) build -mod=readonly -o /dev/null ./httpapi/identity/testdata/fastui
	$(PYTHON) -m json.tool api/openapi/v1/identity.json > /dev/null
	$(PYTHON) -m json.tool api/openapi/v1/pdp.json > /dev/null
	$(PYTHON) -m json.tool api/openapi/v1/admin.json > /dev/null
	@set -eu; log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	$(GORUN) test -mod=readonly -race -count=1 -json ./httpapi/identity -run '^TestMeResponseContract$$' > "$$log"; \
	$(TOOL) assert-tests "$$log" TestMeResponseContract

check-release-manifests:
	$(TOOL) check $(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)") $(if $(filter 1,$(RELEASE_CHECK)),--strict --version "$(VERSION)")

# Local review now verifies each independent SDK target from the worktree;
# branch CI calls the same command against the frozen commit without --worktree.
test-release-dryrun:
	$(TOOL) candidate --target all --version "$(VERSION)" $(CANDIDATE_SOURCE)

test-tools:
	$(GOENV) GO="$(GO)" PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B -m unittest discover -s tools/tests -v

module-matrix:
	@$(TOOL) modules --json

vet-all:
	@set -eu; modules="$$($(TOOL) modules --format dirs)"; test -n "$$modules"; \
	for mod in $$modules; do echo "=== vet $$mod ==="; $(GORUN) -C "$$mod" vet -mod=readonly ./...; done

test-root: check-zero-deps check-no-reverse-deps
	$(GORUN) vet -mod=readonly ./...
	$(GORUN) test -mod=readonly -race -count=1 ./...

test-submodules:
	@set -eu; modules="$$($(TOOL) modules --format dirs)"; test -n "$$modules"; \
	for mod in $$modules; do \
	  if [ "$$mod" = . ]; then continue; fi; \
	  echo "=== test $$mod ==="; \
	  $(GORUN) -C "$$mod" vet -mod=readonly ./...; \
	  $(GORUN) -C "$$mod" test -mod=readonly -race -count=1 ./...; \
	done

test-all: test-root test-submodules

tidy:
	@set -eu; modules="$$($(TOOL) modules --format dirs)"; test -n "$$modules"; \
	for mod in $$modules; do $(GORUN) -C "$$mod" mod tidy; done
