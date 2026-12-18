# cocoon perf harness

Runs cocoon locally against synthetic data so it can be profiled (for example
with microscope) under repeatable load. Nothing here is linked into the
cocoon binary.

- `run-cocoon.sh`: builds and runs cocoon with sqlite, blobs in the database
  (no S3), no relays, and `plcstub` as its PLC directory.
- `run-ref.sh`: the same for the reference PDS (bluesky-social/atproto), to
  compare with. Both scripts share `lib.sh`.
- `net.sh`: runs a command where only its own loopback can be reached.
- `plcstub/`: an in-memory, unauthenticated PLC directory. It persists operations to
  `state/plc-ops.jsonl` so snapshots keep DIDs resolvable.
- `seed/`: creates accounts, records, blobs and spaces, and writes `state/seed.json`.
- `loadgen/`: the workloads.
- `appviewstub/`, `s3stub/`, `pt.sh`: an AppView and an S3 that answer at once, or as late as told, and `ab.sh` with both.
- `baseline.sh`: runs each workload once from a fresh snapshot restore.
- `ab.sh`: compares builds or settings with alternating runs; `abstat/`
  summarises what it wrote.
- `ideal/`: the same writes as one `createRecord` in SQLite and nothing else,
  as a floor to compare the server with.

## Quick start

```bash
cd ~/worktrees/cocoon/perf
perf/run-cocoon.sh build
perf/run-cocoon.sh start            # pidfile: /tmp/cocoon-perf/cocoon.pid
/tmp/cocoon-perf/bin/seed           # ~3 min: 200 accounts (200-1500 records each),
                                    # repos of 50k and 200k records, 20 spaces
perf/run-cocoon.sh save base        # snapshot (stops cocoon); ~0.7 GB
```

Each profiling run starts from the snapshot:

```bash
perf/run-cocoon.sh restore base && perf/run-cocoon.sh start
/tmp/cocoon-perf/bin/loadgen -workload writes -duration 90s &   # writes | sync-reads | firehose | spaces | mixed
sleep 10   # let it warm up
sudo -n ~/personal/microscope/target/release/microscope record --attach $(cat /tmp/cocoon-perf/cocoon.pid) \
  --preset dev --off-cpu on --duration 45s -o writes.usprof
wait       # loadgen prints its summary and writes /tmp/cocoon-perf/results/<workload>-<time>.json
```

Go's pprof is also served at `http://127.0.0.1:2584/debug/pprof/` (the
metrics listener), which is handy for a quick cross-check.

## Workloads

All of them use `-duration` (default 90s, so a 45s recording fits) and
`-concurrency` (request workers, default 32).

| workload | what it does |
| --- | --- |
| `writes` | `createRecord` 40%, `applyWrites` of 1-10 creates/updates/deletes 25%, `putRecord` 15%, `deleteRecord` 20%. 10% of writes go to 3 hot repos, so writes to one repo contend (`-hot-frac`). 2% go to the 50k and 200k repos (`-big-frac`). |
| `sync-reads` | Unauthenticated: `sync.getRecord`, `repo.getRecord`, paged `listRecords`, `getBlocks`, `getLatestCommit`, `describeRepo`, `getBlob`, and `getRepo`, 10% of which are of the 50k and 200k repos. |
| `firehose` | `-consumers` subscribeRepos clients (default 32). Half replay from cursor 1 (`-replay-frac`). `-writers` goroutines (default 8) create records, optionally capped by `-write-rate`. Reports events/s, live delivery lag (receive time minus the commit's `time`), and how long replayers take to catch up. `-verify` makes consumers verify commits against the stub PLC, as a relay would. |
| `spaces` | Mirrors the production server's traffic: `space.listRecords` is about 60% (own repo with a session, other members' repos with a space credential), then `getDelegationToken`, `putRecord`, `authorizeSpaceSync`, `getRecord`, `listRepoOps` and `getLatestCommit`. The last three ask for a MAC, as a syncer does. Each request with a credential is signed anew; with `-sign-once` the signature for a repo is made once and sent again, as the reference's client does. |
| `mixed` | 30% writes, 40% sync reads and 30% spaces, with 2 live firehose consumers. |
| `creates` | `createRecord` only, spread evenly over the normal repos. |
| `cold-creates` | One `createRecord` for each of `-n` accounts, those with more weight earlier. After a fresh start with `-warmup 0` it is the first write to each. |
| `same-creates` | The creates number `-from` to `-from` + `-n` of a list of accounts, drawn by weight, that is always the same. Use it for data that isn't in memory: in a fixed time a slower server gets more accounts' first writes, which cost more. |
| `cold-gets`, `cold-lists`, `cold-exports` | One `getRecord` for each line of `-keys FILE` (DID, collection, rkey), the last 50 posts of `-n` accounts (many have fewer; `-keys FILE` names the collections to list instead), or the repos of `-n` accounts, every tenth of them a very large one. The accounts are evenly drawn and always the same. The run ends when all are answered, so two servers do the same work. |
| `prod` | Production's shape: 80% spaces, 17% sync reads, 3% creates, with 20 live firehose consumers. Use it with a low `-rate`. |
| `op:NAME` | One operation only, such as `op:createRecord` or `op:getRepo.big` (the names are in `loadgen/ops.go`). With `-concurrency 1` it gives a request's own latency. |
| `pt:NAME` | What clients ask for besides records; see "AppView, sessions, blobs and many consumers". |

Each run prints per-operation count, rate, p50/p90/p99/max latency, MB/s and
errors, plus any firehose stats. `-warmup` leaves the start of a run out of
them. `-rate N` starts N operations a second at random times however slow the
server is, instead of keeping `-concurrency` workers busy; latencies then
include the queueing a real client would see. `-server-pid` adds what the
server used: CPU, disk writes and allocations per operation, GC share, peak
RSS and peak WAL size.

## Comparing builds

```bash
go build -o /tmp/old ./cmd/cocoon   # in a worktree at the older commit
go build -o /tmp/new ./cmd/cocoon
CPUS=18-21 LOAD_CPUS=12-17 perf/ab.sh mytag 5 "writes spaces" new=/tmp/new old=/tmp/old same=/tmp/new
```

`same` is `new` again: the difference between those two is the noise. A
difference between `new` and `old` no larger than that means nothing. If the
builds have different schemas, give each its own snapshot (`old=/tmp/old@old`).

## Comparing with the reference

`conformance/pair/build-ref.sh` builds the reference once, into
`~/cocoon-perf/conformance/atproto`. It starts only under `net.sh`, with the same
commands as cocoon. Seed each server through its API: `seed` uses fixed random
numbers, so the accounts and records have the same sizes (DIDs, keys, TIDs and
blob contents differ).

```bash
perf/net.sh perf/run-ref.sh start
perf/net.sh $PERF_DIR/bin/seed -pds http://127.0.0.1:$PORT -out $PERF_DIR/state/seed.json
perf/net.sh perf/run-ref.sh save ref
perf/net.sh perf/ab.sh ratio 3 "creates sync-reads" ref=ref@ref new=$PERF_DIR/bin/cocoon@base ref2=ref@ref
```

`REF_ENV` adds to its environment as `COCOON_ENV` does. Its answers to
`-metrics` questions (allocations, GC) are missing; CPU, disk and memory come
from /proc for both.

## AppView, sessions, blobs and many consumers

The `pt:` workloads need an AppView, and an S3 if blobs are to go there.
`pt.sh` takes `ab.sh`'s arguments and starts both (`appviewstub`, `s3stub`):

```bash
perf/net.sh perf/pt.sh mytag 3 "pt:timeline pt:app" ref=ref@ref new=$PERF_DIR/bin/cocoon@base ref2=ref@ref
S3=1 LOADGEN_FLAGS="-blob-bytes 50000000" perf/net.sh perf/pt.sh video 3 pt:post-image ref=ref@ref new=...
```

| workload | what it does |
|---|---|
| `pt:timeline` | getTimeline, passed on. `-limit` sets the size, `-gzip` asks for it compressed, `-stub-delay` makes the AppView slow. With `-concurrency 10000 -stub-delay 2s` there are 10,000 requests waiting. |
| `pt:timeline.merge` | The same with `-behind` new posts in each account that the AppView hasn't seen, so the server puts them in. |
| `pt:app` | A guess at an open app's requests: notification counts, chat log, timelines, feeds, profiles. No measurement of a real app is behind the shares. |
| `pt:unread` | getUnreadCount: the smallest answer, so the cost of passing on itself. |
| `pt:login`, `pt:login.app`, `pt:refresh` | createSession with the account's password or with one of its `-app-passwords`, refreshSession. |
| `pt:oauth.par`, `.refresh`, `.getSession`, `.timeline` | OAuth with DPoP proofs, on `-sessions` sessions opened through the sign-in page. |
| `pt:comeback` | All clients reconnect, refresh and load an app's first screen `-within` a minute, as after a restart. A client that waits longer than a minute for an answer gives up. |
| `pt:upload`, `pt:post-image`, `pt:getblob` | Blobs of `-blob-bytes`; `post-image` also makes the post. More than 900 KB is a video. |
| `pt:prefs.get`, `pt:prefs.put`, `pt:serviceauth` | getPreferences, putPreferences and getServiceAuth. `-prefs-bytes` gives each account that many bytes of preferences first, for any `pt:` workload; without it `pt:prefs.put` writes the shortest list. |
| `pt:fanout` | `-consumers` firehose consumers that only count, while `-writers` write (at `-write-rate`, or as fast as they can). `-stalled` more never read, or no more than `-stalled-read` bytes a second. |
| `pt:replay` | The same from the first event on. Use `-warmup 0s`. `replay.s` is how long it took until a consumer had an event newer than its connection, so something has to be written (`-write-rate 20`). |
| `pt:probe` | Only the probe below. |

Each can also take `-active N` (that many accounts send the load),
`-idle-conns N` (that many more connections stay open) and `-probe-rate N`
(other clients, on connections of their own, send N getSession and N/10
createRecord a second; `probe.*` is what they notice).

cocoon connects only to public addresses. Inside `net.sh` the stubs have such
addresses on the loopback interface, so the server needs no switch for it.

## As many accounts as a large server

`perf/scale.sh` writes the same accounts straight into both servers' stores: same
DIDs, keys, records, commits and password (`perf-password-1`), as two snapshots.

    export PERF_DIR=/a/disk/with/room
    perf/scale.sh make 2k -accounts 2000      # 1.5 minutes, 2.3 GB
    perf/scale.sh spaces 2k                   # needs perf/net.sh, as all below
    perf/scale.sh finish 2k                   # index for the quick restore, read-only
    perf/scale.sh check 2k                    # both servers have to serve the same repos
    perf/net.sh perf/ab.sh TAG 3 "creates" ref=ref@ref-2k new=/path/cocoon@cocoon-2k

Assumptions about the population are flags of `scalegen make`, and are stored in
each snapshot's `scale.json`. By default the records of an account are lognormal,
with a median of 10 and a mean of about 280: 1% of the accounts have more than half
of all records, the largest 200,000. They signed up over 900 days, half of those
with fewer than 100 records have stopped writing, and 10% of those with 5 records
or more moved here with their records. The mix of likes, follows, posts and reposts
depends on the size. These are guesses, not numbers from a real server.

The stores are as a server leaves them after all of this history, not packed. Each
commit is replayed, with the tree nodes that it adds and removes, in the order of
time across all accounts. `scalegen replay` sends a small set's history through the
API instead, to compare: page counts and fill came within 2%.

Access and refresh tokens in `seed.json` last 90 days, and both servers send the
events of the last 72 hours. A set has 48 hours of them when it is made.
`perf/scale.sh retime NAME` brings an old set to the present.

`restore` of a set with an index writes only the pages that the last run changed, in
a directory of its own under `$PERF_DIR/live`, and leaves nothing in the page cache:
every run starts cold. Those who take turns can share a `LIVE_DIR`. `MEM_LIMIT=12G` limits the server together with its page
cache. Use it with large sets, or everything is in memory.

## Settings that matter

- **CPU share:** `CPUS=0-3 perf/run-cocoon.sh start` pins cocoon with
  taskset. Go then sets GOMAXPROCS to 4. The production server has 32 cores but
  shares them with other containers.
- **Disk:** `/tmp` on penguin is tmpfs, so sqlite fsyncs cost nothing. For
  write profiles closer to production, put the state on NVMe:
  `PERF_DIR=/data/cocoon-perf perf/run-cocoon.sh ...`, and pass
  `-seed /data/cocoon-perf/state/seed.json` to loadgen (or export
  `PERF_DIR`). The pidfiles and logs stay in `/tmp/cocoon-perf` either way.
- **Logging:** the default `LOG_LEVEL=info` matches production. gorm prints
  `SLOW SQL >= 200ms` lines into `/tmp/cocoon-perf/cocoon.log`, which is a
  useful signal in its own right.

## Network isolation

cocoon listens on 127.0.0.1 and talks only to `plcstub`. It has no relays and
no S3. The space notifications it sends to itself are delivered in process.
During runs `ss -tnp` shows cocoon and the load generator connected only to
127.0.0.1.

One exception: cocoon resolves handles with real DNS. `createAccount`
checks that a new handle doesn't already resolve, and `describeRepo` checks
the handle on every call. Those `_atproto.<name>.perf.test` TXT lookups go to
the system resolver and come back NXDOMAIN. They are DNS queries only; no
connection follows.

## Known noise

- `error validating request ... 'Did' failed on the 'atproto-did' tag` on
  every `createAccount` without a DID. This is a pre-existing cocoon bug: the
  request carries on regardless.
- `error requesting crawls: a crawl request has already been made` each
  time a firehose consumer connects. It is pre-existing; subscribeRepos
  triggers a crawl request.
- A few `context canceled` 500s right when a run ends.
