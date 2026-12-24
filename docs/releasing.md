# Releasing `fastiam` (Multi-Module Workflow)

`fastiam` publishes **7 Go modules** from a single repository:

- **Tier A (no internal `fastiam` submodule dependencies)**
  1. `github.com/fastabc/fastiam` (root module — depends only on stdlib + `github.com/fastabc/fastkit`)
  2. `github.com/fastabc/fastiam/api/gen/authzv1` (protobuf / gRPC wire module)
- **Tier B (depend on Tier A modules)**
  3. `github.com/fastabc/fastiam/hasher/argon2`
  4. `github.com/fastabc/fastiam/store/gorm`
  5. `github.com/fastabc/fastiam/coord/redis`
  6. `github.com/fastabc/fastiam/sdk/pdpclient`
  7. `github.com/fastabc/fastiam/pdp/grpcpdp`

Internal test-only modules (such as `store/gorm/internal/sqlitetest`) are never tagged or published.

## Pre-Release Verification (Development Checkout)

Run the full gate and offline external-consumer dry-run before cutting tags:

```bash
export GOWORK=off GOPROXY=direct GOPRIVATE=github.com/fastabc/*
make check-zero-deps check-no-reverse-deps check-contracts check-release-manifests vet-all test-all
./scripts/test-release-dryrun.sh
```

`./scripts/test-release-dryrun.sh` builds synthetic archives for all 7 publishable modules into a local `file://` GOPROXY with every `replace` directive stripped, then verifies a brand-new external consumer module can `go mod tidy`, `go mod verify`, and `go test -mod=readonly -race .`.

## Two-Step Tagging Order

Because Tier B submodules require tagged Tier A versions (with zero `replace` directives in published manifests):

### Step A: Tag Tier A

1. Ensure root `go.mod` and `api/gen/authzv1/go.mod` contain no `replace`, `exclude`, or `v0.0.0` directives.
2. Commit (signed via `git commit -S`) and tag:
   - `vX.Y.Z`
   - `api/gen/authzv1/vX.Y.Z`
3. Push the commit and Tier A tags so Go module resolution can fetch `vX.Y.Z`.

### Step B: Pin & Tag Tier B

1. In each Tier B `go.mod` (`hasher/argon2`, `store/gorm`, `coord/redis`, `sdk/pdpclient`, `pdp/grpcpdp`):
   - Remove local `replace => ../..` directives.
   - Pin internal `github.com/fastabc/fastiam` and `github.com/fastabc/fastiam/api/gen/authzv1` requirements to `vX.Y.Z`.
   - Run `go -C <mod> mod tidy`.
2. Enforce strict release manifest validation:
   ```bash
   RELEASE_CHECK=1 ./scripts/check-release-manifests.sh
   ```
3. Run `make vet-all test-all` and `./scripts/test-release-dryrun.sh`.
4. Commit (signed via `git commit -S`) and tag all 5 Tier B submodules:
   - `hasher/argon2/vX.Y.Z`
   - `store/gorm/vX.Y.Z`
   - `coord/redis/vX.Y.Z`
   - `sdk/pdpclient/vX.Y.Z`
   - `pdp/grpcpdp/vX.Y.Z`
5. Verify SSH signatures (`git show -s --format=raw HEAD`) before pushing.
