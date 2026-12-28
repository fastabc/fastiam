.DEFAULT_GOAL := test-root
.PHONY: help check check-zero-deps check-no-reverse-deps check-imports check-contracts \
	docs-check tools-check tidy-check fmt-check release-check \
	vet-all test-root test-submodules test-minimum test-source test-all tidy test-tools module-matrix \
	fastrelease-check fastrelease-plan fastrelease-status fastrelease-prefetch \
	fastrelease-candidate fastrelease-verify fastrelease-api-check

GO ?= go
PYTHON ?= python3
GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= v0.3.5
RELEASE_TARGET ?=
FASTRELEASE ?= fastrelease
FASTRELEASE_POLICY_PATH ?= tools/release-policy.json
FASTRELEASE_POLICY_REF ?=
FASTRELEASE_VERSION ?= $(VERSION)
FASTRELEASE_BASE ?=
FASTRELEASE_API_VERSION ?= $(VERSION)
FASTRELEASE_BASE_VERSION ?= v0.3.5
# The one-time migration still compares against the previous published cohort;
# never compare the v0.3.5 candidate against itself.
FASTRELEASE_API_COMPARE_BASE = $(if $(and $(filter v0.3.5,$(FASTRELEASE_API_VERSION)),$(filter v0.3.5,$(FASTRELEASE_BASE_VERSION))),v0.3.1,$(FASTRELEASE_BASE_VERSION))
FASTRELEASE_API_GO ?= $(GO)
FASTRELEASE_APIDIFF ?=
FASTRELEASE_EVIDENCE ?=
FASTRELEASE_EVIDENCE_SHA256 ?=
API_PREFETCH ?= 0
API_SKIP_PIN_ONLY ?= 0
API_JOBS ?= 0
GOENV = GOWORK=off GOPRIVATE="$(GOPRIVATE)" GOPROXY="$(GOPROXY)" GOTOOLCHAIN=local
GORUN = $(GOENV) "$(GO)"
ASSERT_TESTS = PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B tools/assert_tests.py
SUBMODULES := $(sort $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod */*/*/*/go.mod)))

help:
	@cat tools/README.md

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

check-imports:
	$(GORUN) run tools/check-imports.go

check-contracts:
	$(GORUN) vet -mod=readonly ./httpapi/identity/testdata/fastui ./httpapi/admin/testdata/fastui
	$(GORUN) build -mod=readonly -o /dev/null ./httpapi/identity/testdata/fastui
	$(PYTHON) -m json.tool api/openapi/v1/identity.json > /dev/null
	$(PYTHON) -m json.tool api/openapi/v1/pdp.json > /dev/null
	$(PYTHON) -m json.tool api/openapi/v1/admin.json > /dev/null
	@set -eu; log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	$(GORUN) test -mod=readonly -race -count=1 -json ./httpapi/identity ./httpapi/admin > "$$log" || { cat "$$log" >&2; exit 1; }; \
	$(ASSERT_TESTS) "$$log" TestMeResponseContract TestIdentityResponseSchemasMatchWireFields TestAdminBFFPolicyVocabulary TestAdminOpenAPIRegistry TestAdminMountsAndCredentialBoundaries TestAdminRealmRoutingAndCommitEvents \
		TestOperationsNativeSecretRotation TestOperationsLastSystemAdminGuard TestOperationsSeparationOfAccountAndRoleAdministration \
		TestCookieOnlySelfServiceHTTP TestAdminInviteToCookieOnlyIdentity TestInviteOnlyRegistrationChecksAuthorityAtRedemption \
		TestAdminPageContracts TestSelfSessionProjection TestLoginEventPageEnrichment

docs-check:
	PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B tools/doc_links.py

tools-check:
	PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B -c 'import pathlib; [compile(p.read_bytes(), str(p), "exec") for p in sorted(pathlib.Path("tools").glob("**/*.py"))]'
	actionlint

tidy-check:
	@set -eu; test -n "$(SUBMODULES)"; \
	for mod in . $(SUBMODULES); do echo "=== tidy-check $$mod ==="; $(GORUN) -C "$$mod" mod tidy -diff; done

fmt-check:
	@files="$$(git ls-files -co --exclude-standard '*.go' ':!:*.pb.go' | xargs "$$(dirname "$$(command -v "$(GO)")")/gofmt" -l)"; \
	if [ -n "$$files" ]; then echo "gofmt needed:" >&2; echo "$$files" >&2; exit 1; fi

check: check-zero-deps check-no-reverse-deps check-imports check-contracts tidy-check fmt-check docs-check test-tools

# Read-only release gates via fastrelease (reads committed policy via --policy-path).
release-check: check-zero-deps check-no-reverse-deps check-imports fastrelease-check fastrelease-candidate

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
		$(if $(FASTRELEASE_EVIDENCE),--version "$(FASTRELEASE_VERSION)" --evidence-out "$(FASTRELEASE_EVIDENCE)") \
		$(if $(FASTRELEASE_BASE),--base "$(FASTRELEASE_BASE)") \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)",--match-go) --network --go "$(GO)"

fastrelease-candidate:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" candidate --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(FASTRELEASE_VERSION)" \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)",--match-go) \
		$(if $(FASTRELEASE_EVIDENCE),--evidence "$(FASTRELEASE_EVIDENCE)" --evidence-sha256 "$(FASTRELEASE_EVIDENCE_SHA256)") \
		--trust-fixtures --go "$(GO)"

fastrelease-verify:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" verify --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--version "$(VERSION)" \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)",--match-go) \
		--published --network --trust-fixtures --go "$(GO)"

fastrelease-api-check:
	@set -eu; \
	if [ "$(API_PREFETCH)" = "1" ]; then \
		GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" prefetch --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
			$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
			--base "$(FASTRELEASE_API_COMPARE_BASE)" $(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)",--target all) \
			--network --go "$(FASTRELEASE_API_GO)"; \
	fi; \
	GOWORK=off GOTOOLCHAIN=local "$(PYTHON)" -B tools/reviewed_api.py "$(FASTRELEASE)" api-check --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_POLICY_REF),--policy-ref "$(FASTRELEASE_POLICY_REF)") \
		--base "$(FASTRELEASE_API_COMPARE_BASE)" --version "$(FASTRELEASE_API_VERSION)" \
		$(if $(RELEASE_TARGET),--target "$(RELEASE_TARGET)") \
		$(if $(filter-out 0,$(API_JOBS)),--jobs "$(API_JOBS)") \
		$(if $(filter 1,$(API_SKIP_PIN_ONLY)),--skip-pin-only) \
		$(if $(FASTRELEASE_APIDIFF),--apidiff "$(FASTRELEASE_APIDIFF)",--tool-network) \
		--trust-source --go "$(FASTRELEASE_API_GO)"

test-tools:
	GO="$(GO)" PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B -m unittest discover -s tools/tests -v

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

# Use the exact supplied Go binary and discover floors from the working tree.
# Includes test-only modules. This tests committed dependency pins, not a go.work.
test-minimum:
	@set -eu; version="$$($(GORUN) env GOVERSION)"; floor="$${version#go}"; count=0; \
	for mod in . $(SUBMODULES); do \
	  required=$$(awk '$$1 == "go" {print $$2}' "$$mod/go.mod"); \
	  test "$$required" = "$$floor" || continue; \
	  echo "=== Go $$floor: $$mod ==="; count=$$((count + 1)); \
	  $(GORUN) -C "$$mod" vet -mod=readonly ./...; \
	  $(GORUN) -C "$$mod" test -mod=readonly -race -count=1 ./...; \
	done; test "$$count" -gt 0 || { echo "no modules declare Go $$floor" >&2; exit 1; }

# Local candidate wiring is an additional gate; never weaken pinned tests.
# The root is already tested in test-root and has no same-repository requirements.
test-source:
	@set -eu; version="$$($(GORUN) env GOVERSION)"; floor="$${version#go}"; \
	for mod in $(SUBMODULES); do \
	  if [ "$(MATCH_GO)" = 1 ] && [ "$$(awk '$$1 == "go" {print $$2}' "$$mod/go.mod")" != "$$floor" ]; then continue; fi; \
	  echo "=== source: $$mod ==="; \
	  $(GOENV) "$(PYTHON)" -B tools/source_go.py --go "$(GO)" "$$mod" check; \
	done

test-all: test-root test-submodules

tidy:
	@set -eu; test -n "$(SUBMODULES)"; \
	for mod in . $(SUBMODULES); do $(GORUN) -C "$$mod" mod tidy; done
