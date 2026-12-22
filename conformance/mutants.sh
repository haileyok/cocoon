#!/usr/bin/env bash
# Proves that the differ notices. Builds a throwaway copy of cocoon with one
# small fault per line below, and compares it with the reference. Every fault
# must show up as a difference that the real cocoon doesn't have.
#
#   ./mutants.sh [base.json]
#
# base.json is the report of a full run against the real cocoon. Without it,
# that run is done first.
set -euo pipefail
cd "$(dirname "$0")"
export CONF_NAME="${CONF_NAME:-$(basename "$(cd .. && pwd)")}"
home="${CONF_HOME:-$HOME/cocoon-perf/conformance}"
src="${COCOON_SRC:-$(cd .. && pwd)}"
CPUS="${CPUS:-0-11,24-35}"
base="${1:-}"
if [ -z "$base" ]; then
	base="$home/state/$CONF_NAME/report.json"
	./run.sh || [ $? -eq 1 ] # 1 means differences, which are expected
fi

# file | perl substitution | scenario/step path of a NEW line it must cause | what is wrong
#
# Where code has been rewritten, a substitution covers both forms, so that this
# works on old and new branches. Keep each fault to one endpoint: a wrong content
# type on every CAR would hide the block that is missing from one of them.
mutants=$(
	cat <<'END'
handle_server_create_session.go | s/(json:"status),omitempty"/$1"/ | createSession.* body\.status$|sessions/.* body\.status$ | an absent field is null
handle_sync_get_repo.go | s{"application/vnd.ipld.car"|\bcarType\b}{"application/octet-stream"}g | headers\.content-type$ | a content type
handle_server_get_service_auth.go | s/exp = now \+ 60 /exp = now + 61 / | body\.token\.\$jwt\.lifetime$ | a token lives a second longer
handle_sync_get_record.go | s/range blocks \{/range blocks[:len(blocks)-1] {/ | sync.* body\.blocks\. | a block is missing from a proof
repo.go | s/(\n\s*)(event := &firehose\.Event\{\s*RepoCommit:)/$1prevDataLink = lexLink(newroot)$1$2/ | \.relay$ | prevData is wrong, as a relay sees it
handle_identity_update_handle.go | s/Handle: gt\.Some\(handle\)/Handle: gt.Some("x-" + handle)/ | #identity \d+\.body\.handle$ | an #identity event has the wrong handle
handle_repo_list_records.go | s/records\[len\(records\)-1\]\.Rkey/records[0].Rkey/ | body\.cursor$ | a cursor points at the wrong record
handle_server_resolve_handle.go | s/"Unable to resolve handle"/"Unable to resolve the handle"/ | resolveHandle.* body\.message$|handles/.* body\.message$ | one word of a message
handle_sync_list_blobs.go | s/ORDER BY blob_cid LIMIT/ORDER BY blob_cid DESC LIMIT/ | body\.cids\[\d+\]$ | a list is in the wrong order
handle_repo_describe_repo.go | s/HandleIsCorrect: [^\n]+,/HandleIsCorrect: true,/ | body\.handleIsCorrect$ | a check always says yes
handle_repo_delete_record.go | s/repo\.Repo\.Did != req\.Repo/false/; s/s\.checkWriteRepo\(ctx, req\.Repo, repo\)/error(nil)/ | deleteRecord.* status$|another account.* status$ | any account may delete in any other
method_limits.go | s/("com\.atproto\.identity\.updateHandle":\s*\{\{5 \* time\.Minute, )10\}/${1}11}/ | updateHandle.* headers\.ratelimit-limit$ | an accepted limit has another number
handle_server_describe_server.go | s/PhoneVerificationRequired: false/PhoneVerificationRequired: true/ | body\.phoneVerificationRequired$ | an accepted field has another value
handle_server_check_account_status.go | s/(\tdid := urepo\.Repo\.Did\n)/$1\tif urepo.Deactivated {\n\t\treturn accountTakedownError(e)\n\t}\n/ | checkAccountStatus/deactivated status$ | a deactivated account is refused as a taken-down one is
unauth_limits.go | s/\{time\.Hour, 60\}/{time.Hour, 61}/ | reserve(Signing|Kem)Key.* headers\.ratelimit-limit$ | a limit that only cocoon has is another number
handle_repo_list_repos.go | s/listReposCursorSep \+ last\.Did/listReposCursorSep + last.Did + "x"/ | body\.cursor\.did$ | an opaque cursor names the wrong account
handle_proxy_get_feed.go | s/"User-Agent", ""/"User-Agent", "cocoon"/ | upstream\[\d\]\.headers\.user-agent$ | a request to the AppView has a header of cocoon's own
handle_well_known.go | s/"id": s\.config\.Did,/"id": "did:web:other.zz",/ | did\.json status$ | an accepted document is wrong
handle_server_reset_password.go | s/"Invalid password length\."/"Password is empty."/ | empty new password status$ | an accepted refusal has other words
repo_read.go | s/\t\tif operator \{/\t\tif operator || takenDown && !isSyncRead(e) {/ | describeRepo/takendown status$ | everybody reads a taken-down account, not only the admin
../internal/repocore/commit.go | s/nodes, err := coveringNodes\(/nodes, _, err := PathNodes(/ | #commit \d+\.body\.blocks\.blocks\.node from [\w.]+/\w+$ | a node is missing from a commit's proof
../internal/repocore/commit.go | s/range append\(records, newCommit\)/range append([]cbor.CID{newCommit}, records...)/ | #commit \d+\.body\.blocks\.order$ | a commit comes before its records
END
)

work="$home/state/$CONF_NAME-mutants-src"
rm -rf "${work:?}"
mkdir -p "$work"
(cd "$src" && git ls-files -z --cached --others --exclude-standard -- . ':!conformance' | tar --null -cT -) | tar -xC "$work"
while IFS= read -r m; do
	file=$(awk -F' [|] ' '{print $1}' <<<"$m") edit=$(awk -F' [|] ' '{print $2}' <<<"$m")
	before=$(sha256sum "$work/server/$file")
	perl -0pi -e "$edit" "$work/server/$file"
	[ "$before" != "$(sha256sum "$work/server/$file")" ] || { echo "mutants.sh: this edit of $file changes nothing; the code has moved on: $edit" >&2; exit 2; }
done <<<"$mutants"
(cd "$work" && CGO_ENABLED=1 taskset -c "$CPUS" go build -ldflags "-X main.Version=conformance" -o "$work/mutant" ./cmd/cocoon)

log="$home/state/$CONF_NAME-mutants.log"
status=0
CONF_NAME="$CONF_NAME-mutants" CONF_PORT=$((${CONF_PORT:-27100} + 20)) COCOON_BIN="$work/mutant" ./run.sh -compare "$base" >"$log" 2>&1 || status=$?
# 2 is also what an unused allow.yaml entry gives, and a fault in what an entry
# accepts leaves it unused.
if [ "$status" -gt 2 ] || ! grep -q '^details: ' "$log" || grep -q 'HARNESS ERRORS' "$log"; then
	tail -30 "$log"
	echo "mutants.sh: the run itself failed" >&2
	exit 2
fi
CONF_NAME="$CONF_NAME-mutants" ./pair.sh stop >/dev/null
rm -rf "${work:?}"

missed=0
while IFS= read -r m; do
	want=$(awk -F' [|] ' '{print $3}' <<<"$m") what=$(awk -F' [|] ' '{print $NF}' <<<"$m")
	n=$(grep -cP "^NEW .*($want)" "$log" || true)
	if [ "$n" -gt 0 ]; then
		printf 'caught  %4d new  %s\n' "$n" "$what"
	else
		printf 'MISSED            %s\n' "$what"
		missed=$((missed + 1))
	fi
done <<<"$mutants"
echo "details: $log"
[ "$missed" -eq 0 ] && echo MUTANTS-PASS || { echo "MUTANTS-FAIL: $missed missed"; exit 1; }
