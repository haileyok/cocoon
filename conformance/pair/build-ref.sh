#!/usr/bin/env bash
# Build the reference PDS from source, in a copy of the audited checkout.
#
#   REF_SRC   checkout to copy (default ~/scratch-ref/atproto-full); not modified
#   REF_SHA   commit it must be at
#   CONF_HOME where the copy goes (default ~/cocoon-perf/conformance)
set -euo pipefail
REF_SRC=${REF_SRC:-$HOME/scratch-ref/atproto-full}
REF_SHA=${REF_SHA:-941254a}
CONF_HOME=${CONF_HOME:-$HOME/cocoon-perf/conformance}
CPUS=${CPUS:-0-11,24-35}
ref=$CONF_HOME/atproto

got=$(git -C "$REF_SRC" rev-parse HEAD)
[[ $got == "$REF_SHA"* ]] || { echo "$REF_SRC is at $got, not $REF_SHA" >&2; exit 1; }
mkdir -p "$CONF_HOME"
if [[ ! -d $ref ]]; then
	rsync -a --exclude=node_modules --exclude=dist "$REF_SRC/" "$ref/"
fi
[[ $(git -C "$ref" rev-parse HEAD) == "$got" ]] || { echo "$ref is at another commit; move it away to rebuild" >&2; exit 1; }
[[ -z $(git -C "$ref" diff --stat HEAD) ]] || { echo "$ref has local changes" >&2; exit 1; }

export COREPACK_ENABLE_DOWNLOAD_PROMPT=0 COREPACK_HOME=$CONF_HOME/corepack PUPPETEER_SKIP_DOWNLOAD=true
mkdir -p "$CONF_HOME/shim"
corepack enable --install-directory "$CONF_HOME/shim" pnpm
export PATH="$CONF_HOME/shim:$PATH"
cd "$ref"
# The same steps as the reference's own Dockerfile takes for its PDS image.
taskset -c "$CPUS" bash -euo pipefail <<'STEPS'
pnpm install --frozen-lockfile --store-dir ../pnpm-store --filter 'pds-service...' --filter '@atproto/dev-env...' --filter atp
pnpm run build:tooling
pnpm run --parallel --workspace-concurrency Infinity --filter-prod 'pds-service...' prebuild
pnpm exec tsc --build services/pds/tsconfig.json
pnpm run --parallel --filter-prod 'pds-service...' build:ui
STEPS
echo "$got" >"$CONF_HOME/ref.built"
echo "REF-BUILD-OK $got"
