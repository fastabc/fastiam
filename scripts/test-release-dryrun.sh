#!/usr/bin/env bash
# Offline multi-module release dry-run: builds synthetic archives for the root
# module and all publishable submodules into a local file:// GOPROXY (with all
# local replace directives stripped) and verifies fresh external consumers can
# resolve, verify checksums, build, and race-test against them.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-go}"
export GOWORK=off GOTOOLCHAIN=local

original_cache="$("$GO" env GOMODCACHE)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/fastiam-release-dryrun.XXXXXXXX")"
cleanup() { chmod -R u+w "$scratch" 2>/dev/null || true; rm -rf "$scratch"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

meta="$(python3 "$repo/scripts/assemble-consumer-proxy.py" "$repo" "$scratch/proxy" "$original_cache")"
version="$(printf '%s' "$meta" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')"
modules="$(printf '%s' "$meta" | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["modules"]))')"

export GOPROXY="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve().as_uri())' "$scratch/proxy")"
export GONOPROXY=none
export GOPRIVATE=""
export GONOSUMDB="github.com/fastabc/fastiam,github.com/fastabc/fastiam/*,github.com/fastabc/fastkit"
export GOMODCACHE="$scratch/modcache"
unset GOFLAGS

# Combine trusted third-party checksums from repo go.sum files into a seed pool.
seed_sums="$scratch/seed.sum"
: > "$seed_sums"
while IFS= read -r sumfile; do
    awk '$1 !~ /^github\.com\/fastabc\/fastiam(\/|$)/ { print }' "$sumfile" >> "$seed_sums"
done < <(find "$repo" -maxdepth 4 -name go.sum | sort)
sort -u "$seed_sums" -o "$seed_sums"

# Verify a fresh external consumer importing the root module + every publishable submodule.
consumer_dir="$scratch/consumer"
mkdir -p "$consumer_dir"
cd "$consumer_dir"
"$GO" mod init example.test/fastiam-consumer
"$GO" mod edit -go=1.25.0

imports=""
checks=""
while IFS= read -r mod; do
    [[ -z "$mod" ]] && continue
    "$GO" mod edit "-require=$mod@$version"
    case "$mod" in
        github.com/fastabc/fastiam)
            imports="${imports}
	fastiam \"github.com/fastabc/fastiam\"
	\"github.com/fastabc/fastiam/store/memory\""
            checks="${checks}
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret: []byte(\"0123456789abcdef0123456789abcdef\"),
	})
	if err != nil {
		t.Fatalf(\"NewSingleRealm: %v\", err)
	}
	_ = rt.Close()"
            ;;
        github.com/fastabc/fastiam/hasher/argon2)
            imports="${imports}
	\"github.com/fastabc/fastiam/hasher/argon2\""
            checks="${checks}
	_, _ = argon2.New(argon2.Params{})"
            ;;
        github.com/fastabc/fastiam/store/gorm)
            imports="${imports}
	gormstore \"github.com/fastabc/fastiam/store/gorm\""
            checks="${checks}
	_ = gormstore.NormalizeDialect(\"postgres\")"
            ;;
        github.com/fastabc/fastiam/coord/redis)
            imports="${imports}
	rediscoord \"github.com/fastabc/fastiam/coord/redis\""
            checks="${checks}
	_ = rediscoord.Options{}"
            ;;
        github.com/fastabc/fastiam/sdk/pdpclient)
            imports="${imports}
	\"github.com/fastabc/fastiam/sdk/pdpclient\""
            checks="${checks}
	var _ *pdpclient.Client"
            ;;
        github.com/fastabc/fastiam/pdp/grpcpdp|github.com/fastabc/fastiam/pdp/grpc)
            imports="${imports}
	grpcpdp \"${mod}\""
            checks="${checks}
	var _ *grpcpdp.Server"
            ;;
        github.com/fastabc/fastiam/api/gen/authzv1)
            imports="${imports}
	authzv1 \"github.com/fastabc/fastiam/api/gen/authzv1\""
            checks="${checks}
	_ = &authzv1.CheckRequest{}"
            ;;
    esac
done <<< "$modules"

cat > consumer_test.go <<EOF
package consumer_test

import (
	"testing"
${imports}
)

func TestConsumerSmoke(t *testing.T) {
${checks}
}
EOF

cp "$seed_sums" go.sum
"$GO" mod tidy
"$GO" mod verify
"$GO" test -mod=readonly -race -count=1 .

if grep -Eq '^[[:space:]]*(replace|exclude)[[:space:]]' go.mod; then
    echo "ERROR: consumer go.mod contains replace or exclude directives" >&2
    exit 1
fi
echo "multi-module release dry-run passed ($version)"
