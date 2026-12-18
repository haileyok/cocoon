# Conformance

Runs the reference PDS (TypeScript) and cocoon side by side, sends both the same
requests, and reports every difference a client could see.

```bash
./run.sh              # the reference and cocoon, about 2 minutes
./run.sh self-test    # the reference and itself: must find nothing
./run.sh mutants      # broken copies of cocoon: every fault must be found
```

The first run builds the reference, which takes longer. You need docker, go,
node from `/nix/store`, and a checkout of atproto (see `pair/build-ref.sh`).

The last line is the verdict, and the exit code matches it:

| Line | Exit | Meaning |
|---|---|---|
| `CONFORMANCE-PASS` | 0 | No difference that `allow.yaml` doesn't list |
| `CONFORMANCE-DIFFERENCES` | 1 | Differences; see `report.txt` |
| `CONFORMANCE-INCOMPLETE` | 2 | The run can't be trusted: a step was skipped, an expectation about the reference was wrong, or an `allow.yaml` entry matched nothing |

`report.txt` groups differences by endpoint. It also says which endpoints never
had a successful call compared, and lists the routes only one server has.
`report.json` has every single finding.

## While working on cocoon

```bash
./run.sh                                   # before: keep the report
cp ~/cocoon-perf/conformance/state/<pair>/report.json /tmp/before.json
./run.sh -compare /tmp/before.json         # after: prints GONE and NEW
./run.sh -run 'server/sessions'            # only some scenarios
```

`-run` takes a regular expression; `-list` prints the names. The pair is named
after the worktree (`CONF_NAME`), and one run uses it at a time. If someone else
has the ports, set `CONF_PORT` to the first of four free ones. `COCOON_SRC` tests
another worktree. `pair.sh` starts, stops and inspects a pair; see its header.
With `S3STUB=<program>` both servers keep their blobs in an S3 server that runs beside
them, instead of on the disk and in SQLite.

## How it works

`pair.sh` puts both servers in one container that has no way out. `cmd/confnet`
is their internet: DNS, HTTPS with a throwaway CA, mail, an AppView that echoes
what it receives, and a real PLC directory shared by both.

A scenario is a list of steps. Each server's own values (DIDs, tokens, CIDs)
are kept apart and filled into the next request.

- **Generated** (`endpoints.go`, `table.go`): one valid request per endpoint,
  then variations of it. `params/` comes from the reference's lexicons: missing,
  repeated, malformed and out of range. `auth/` tries every kind of credential,
  `transport/` methods, content types and broken bodies, `status/` deactivated,
  taken-down and deleted accounts.
- **Hand-written** (`sequences.go`, `sequences_net.go`): anything that needs a
  story, such as swaps, refreshes, migration, OAuth, spaces and the firehose.

Answers are decoded before they are compared: JSON, CARs (by the role of each
block), DAG-CBOR frames, STAR archives, JWTs. Every `#commit` also goes through
indigo's verifier, the check relays make.

**What is hidden** is listed in one place, at the top of `normalize.go`. A value
is replaced by a placeholder, never dropped: `<now ms Z>` still shows precision
and zone, and `<did first:step.path>` still shows which DID it is. Absent, null
and empty stay different.

**What is accepted** is in `allow.yaml`, each with a reason. Only a decision
belongs there; "harmless" isn't one. An entry that matches nothing is an error.
Pin down what both sides send, so that an entry hides nothing else, and plant a
fault beside it in `mutants.sh`. With every difference accepted or gone, a new one
is a regression.

**What keeps it honest** is `reference-status.txt`: the status the reference
gives to each hand-written step. Two refusals compare as equal, so without it a
scenario with a broken setup would pass. After changing scenarios, run
`./run.sh self-test -update` and read the diff.

## Adding a case

For a new endpoint, add a line to `endpoints.go`. For a sequence, add a function
to `sequences.go` and register it at the bottom of `endpoints.go`. Then run
`self-test`. A difference there is noise in the harness, not a finding.

Things that went wrong before:
- cocoon limits requests per address. Call `r.FreshIP()` before logins.
- cocoon ends a session's access tokens when it is refreshed. Give a step that
  refreshes a session of its own, or everything after it fails.
- Use fixed record keys. Random ones change the shape of the tree.

## Limits

Not covered: invite-only mode, `ratelimit-*` headers with the reference's limits
switched on, replaying real events from a cursor, two-factor login, push
registration, space imports, and browsers.
