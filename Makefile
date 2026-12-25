.DEFAULT_GOAL := test-root
.PHONY: check-zero-deps check-no-reverse-deps check-contracts release-check \
	vet-all test-root test-submodules test-all tidy test-tools module-matrix \
	fastrelease-check fastrelease-plan fastrelease-status fastrelease-prefetch fastrelease-candidate fastrelease-verify fastrelease-api-check

GO ?= go
PYTHON ?= python3
GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= v0.2.0
RELEASE_TARGET ?=
FASTRELEASE ?= fastrelease
FASTRELEASE_POLICY_PATH ?= tools/release-policy.json
FASTRELEASE_POLICY_REF ?=
FASTRELEASE_VERSION ?= auto
FASTRELEASE_BASE_VERSION ?= latest
FASTRELEASE_API_VERSION ?= next-minor
FASTRELEASE_API_GO ?= $(GO)
GOENV = GOWORK=off GOPRIVATE="$(GOPRIVATE)" GOPROXY="$(GOPROXY)" GOTOOLCHAIN=local
GORUN = $(GOENV) "$(GO)"
ASSERT_TESTS = PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B tools/assert_tests.py
SUBMODULES := $(sort $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod */*/*/*/go.mod)))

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
	$(ASSERT_TESTS) "$$log" TestMeResponseContract

# Read-only release gates via fastrelease (reads committed policy via --policy-path).
release-check: check-zero-deps check-no-reverse-deps fastrelease-check fastrelease-candidate

fastrelease-check:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" check --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)") \
		$(if $(filter 1,$(PUBLISHED)),--published --version "$(VERSION)",$(if $(filter 1,$(RELEASE_CHECK)),--strict --version "$(VERSION)"))

fastrelease-plan:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" plan --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(FASTRELEASE_VERSION)" $(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)")

fastrelease-status:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" status --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(FASTRELEASE_VERSION)" $(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)")

fastrelease-prefetch:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" prefetch --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--base "$(FASTRELEASE_BASE_VERSION)" --network --go "$(GO)"

fastrelease-candidate:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" candidate --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(FASTRELEASE_VERSION)" --target "$(or $(RELEASE_TARGET),all)" --trust-fixtures --go "$(GO)"

fastrelease-verify:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" verify --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(VERSION)" --target "$(or $(RELEASE_TARGET),all)" --published --network --trust-fixtures --go "$(GO)"

fastrelease-api-check:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" api-check --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--base "$(FASTRELEASE_BASE_VERSION)" --version "$(FASTRELEASE_API_VERSION)" \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)") --trust-source --tool-network --go "$(FASTRELEASE_API_GO)"

test-tools:
	PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B -m unittest discover -s tools/tests -v

module-matrix:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" modules --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)"

vet-all:
	@set -eu; test -n "$(SUBMODULES)"; \
	for mod in . $(SUBMODULES); do echo "=== vet $$mod ==="; $(GORUN) -C "$$mod" vet -mod=readonly ./...; done

test-root: check-zero-deps check-no-reverse-deps
	$(GORUN) vet -mod=readonly ./...
	$(GORUN) test -mod=readonly -race -count=1 ./...

test-submodules:
	@set -eu; test -n "$(SUBMODULES)"; \
	for mod in $(SUBMODULES); do \
	  echo "=== test $$mod ==="; \
	  $(GORUN) -C "$$mod" vet -mod=readonly ./...; \
	  $(GORUN) -C "$$mod" test -mod=readonly -race -count=1 ./...; \
	done

test-all: test-root test-submodules

tidy:
	@set -eu; test -n "$(SUBMODULES)"; \
	for mod in . $(SUBMODULES); do $(GORUN) -C "$$mod" mod tidy; done
