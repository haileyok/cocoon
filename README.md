# Cocoon

Cocoon is a PDS implementation in Go.

## Quick Start with Docker Compose

### Prerequisites

- Docker and Docker Compose installed
- A domain name pointing to your server (for automatic HTTPS)
- Ports 80 and 443 open in i.e. UFW

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/haileyok/cocoon.git
   cd cocoon
   ```

2. **Create your configuration file**
   ```bash
   cp .env.example .env
   ```

3. **Edit `.env` with your settings**

   Required settings:
   ```bash
   COCOON_DID="did:web:your-domain.com"
   COCOON_HOSTNAME="your-domain.com"
   COCOON_CONTACT_EMAIL="you@example.com"
   COCOON_RELAYS="https://bsky.network"

   # Generate with: openssl rand -hex 16
   COCOON_ADMIN_PASSWORD="your-secure-password"

   # Generate with: openssl rand -hex 32
   COCOON_SESSION_SECRET="your-session-secret"
   ```

4. **Start the services**
   ```bash
   # Pull pre-built image from GitHub Container Registry
   docker-compose pull
   docker-compose up -d
   ```

   Or build locally:
   ```bash
   docker-compose build
   docker-compose up -d
   ```

   **For PostgreSQL deployment:**
   ```bash
   # Add POSTGRES_PASSWORD to your .env file first!
   docker-compose -f docker-compose.postgres.yaml up -d
   ```

5. **Get your invite code**

   On first run, an invite code is automatically created. View it with:
   ```bash
   docker-compose logs create-invite
   ```

   Or check the saved file:
   ```bash
   cat keys/initial-invite-code.txt
   ```

   **IMPORTANT**: Save this invite code! You'll need it to create your first account.

6. **Monitor the services**
   ```bash
   docker-compose logs -f
   ```

### What Gets Set Up

The Docker Compose setup includes:

- **init-keys**: Automatically generates cryptographic keys (rotation key and JWK) on first run
- **cocoon**: The main PDS service running on port 8080
- **create-invite**: Automatically creates an initial invite code after Cocoon starts (first run only)
- **caddy**: Reverse proxy with automatic HTTPS via Let's Encrypt

### Data Persistence

The following directories will be created automatically:

- `./keys/` - Cryptographic keys (generated automatically)
  - `rotation.key` - PDS rotation key
  - `jwk.key` - JWK private key
  - `initial-invite-code.txt` - Your first invite code (first run only)
- `./data/` - SQLite database and blockstore
- Docker volumes for Caddy configuration and certificates

### Optional Configuration

#### Database Configuration

By default, Cocoon uses SQLite which requires no additional setup. For production deployments with higher traffic, you can use PostgreSQL:

```bash
# Database type: sqlite (default) or postgres
COCOON_DB_TYPE="postgres"

# PostgreSQL connection string (required if db-type is postgres)
# Format: postgres://user:password@host:port/database?sslmode=disable
COCOON_DATABASE_URL="postgres://cocoon:password@localhost:5432/cocoon?sslmode=disable"

# Or use the standard DATABASE_URL environment variable
DATABASE_URL="postgres://cocoon:password@localhost:5432/cocoon?sslmode=disable"
```

For SQLite (default):
```bash
COCOON_DB_TYPE="sqlite"
COCOON_DB_NAME="/data/cocoon/cocoon.db"
# Optional: fsync on every commit (SQLite synchronous=FULL). The default,
# NORMAL, is what the reference PDS runs. With it a power loss or OS crash can
# take the newest writes with it, but never corrupts the database. On ext4 and
# XFS (Linux 5.12 or newer) Cocoon has the disk store them about a second later,
# and nobody waits for that: so it can cost about the last second, or two to three
# seconds under constant full load. On others, like btrfs, ZFS and FUSE (Unraid's
# user shares), writes might have to wait for it. There it's up to the system,
# which stores them after about half a minute, ZFS after 5 to 10 seconds.
# With FULL, writers wait now and then while the write-ahead log is copied into
# the database, for up to 2.5 seconds on a slow disk. On one that proves fast enough
# that happens in the background.
COCOON_SQLITE_SYNCHRONOUS_FULL=true
# Optional: don't read the database through a memory mapping. Cocoon does that by
# default, which takes less of the CPU, if all of the file is in memory once the server
# has read it after its start: see the second note below. It needs 64-bit Linux and a
# file system that allows it. If the system needs the memory for other things later,
# Cocoon goes back to system calls until all of the file is in memory again. It looks
# after a minute, then less and less often, but at least once an hour, and reads the
# file again if there is room for it. The log says all of that. The
# process looks larger (RSS) with a mapping, by the parts of the database that it has
# read, but that is the system's page cache. On ZFS it is a copy of what ZFS keeps
# itself, so there false can be the better choice.
COCOON_SQLITE_MMAP=false
```

> **Note**: SQLite writes to a log next to the database first (`cocoon.db-wal`), and Cocoon copies it into the database in the background. Leave room for it: under constant full load it grows to about 400 MB, or 600 MB on a very slow disk, and while a backup runs it grows by everything that is written meanwhile. From 225 MB on, writes may have to wait for the disk if it can't keep up. On a slow one they wait longer and longer under constant full load, in the end for half a minute or more. That is what keeps the log from growing. SQLite uses the file again but never shrinks it, not even at a restart. `sqlite3 /data/cocoon/cocoon.db 'PRAGMA wal_checkpoint(TRUNCATE)'` gives the space back, also while Cocoon runs; writes may wait for a moment. Do that when no backup is running: during one it gives nothing back, and if the program that runs it has a busy timeout, all writes stand still for that long. The same goes for `FULL` and `RESTART`.

> **Note**: When Cocoon starts, and some minutes before each backup, it reads the database file once from front to back (on Linux), so that the system has it in memory. On a spinning disk that makes a great difference: otherwise each request waits for one place on the disk after the other, and a backup of 1 GB takes a quarter of an hour or more instead of half a minute. It only does this if the file is smaller than the available memory, and a container's limit counts. So give the server, or its container, more memory than `cocoon.db` has, plus some for Cocoon itself. Twice as much is better: the copy for a backup is as large, and pushes parts of the database out otherwise. The log says at each start whether the file was read. That memory isn't taken away from other programs: the system gives it up when they need it.

> **Note**: When using PostgreSQL, database backups to S3 are not handled by Cocoon. Use `pg_dump` or your database provider's backup solution instead.

#### Listener Configuration

`COCOON_ADDR` (or `--addr`) selects the HTTP listener. By default it is the TCP address `:8080`. To serve on a Unix domain socket instead, prefix the path with `unix:` — this replaces the TCP listener rather than adding to it, which is useful when a reverse proxy runs on the same host:

```bash
COCOON_ADDR="unix:/run/cocoon/cocoon.sock"
```

The socket's parent directory must exist and be writable, and the reverse proxy must have permission to connect to the socket. A stale socket left behind by an unclean shutdown is replaced on startup. A socket that is still in use and an existing regular file at the path are errors.

A process connecting over the socket has no IP address, so Cocoon treats whatever connects as a trusted reverse proxy and takes each request's client address from `X-Forwarded-For`. It reads the header from the right and uses the first entry that isn't a loopback, link-local or private address, the same rule it applies to a proxy that connects over TCP from such an address. Anything that can connect to the socket can therefore claim any client IP, so the socket's file permissions are the trust boundary: only the reverse proxy should be able to connect. Cocoon logs a warning saying this at startup.

The proxy must set `X-Forwarded-For` or append to it. A proxy that passes a client's header through unchanged lets each request choose its own client IP, which defeats the per-IP rate limits, including the limit on password guesses. `X-Real-IP` is not used.

- Caddy's `reverse_proxy` sets the header by default.
- HAProxy's `option forwardfor` appends to it, but not with `if-none`, which keeps a header the client sent.
- nginx passes the client's header through unless told otherwise. Add `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. nginx only inherits `proxy_set_header` lines into a block that sets none of its own, so repeat this line in every `location` that has its own `proxy_set_header` lines.

Over TCP, Cocoon believes the header only from a proxy that connects from a loopback, link-local or private address. From any other address, such as a public one or one of Tailscale's (`100.64.0.0/10`), all users have the proxy's address: they share the per-IP rate limits, and someone who sends many passwords at once makes everybody else who signs in wait for them. No setting changes that, so let the proxy connect over a private network or run it on Cocoon's host.

If a CDN stands in front of your proxy, the address at the right end of the header is the CDN's, which many users share as well. Your proxy has to put the client's there instead, and must believe only the CDN about it:

- nginx: `set_real_ip_from` with each of the CDN's ranges, and `real_ip_header` with the header the CDN sends, beside the line above.
- Caddy: the global `servers` options `trusted_proxies` with those ranges and `client_ip_headers` with that header, and `header_up X-Forwarded-For {client_ip}` in `reverse_proxy`.

Some requests have no client IP:

- requests that reach the socket without `X-Forwarded-For`;
- requests where, reading from the right, the first entry that isn't a proxy address isn't an IP address at all. Unusable entries further left don't matter: `junk, 203.0.113.7` gives `203.0.113.7`, but `203.0.113.7, junk` gives no client IP.

All such requests share one key in every per-IP rate limit. For them, those limits (password sign-in attempts per account, wrong admin passwords, OAuth requests, password resets, account deletion, key reservations, documents fetched for requests that need no login) apply to the whole server rather than to each client, and an OAuth sign-in made that way shows its IP address as unknown.

Cocoon counts these requests in `cocoon_unix_socket_no_client_ip_total`, by `reason`:

- `header_absent`: no header. A health check that connects to the socket directly shows up here.
- `header_unusable`: an unusable entry, which points at the proxy setup.

It also logs a warning for each reason at most every ten minutes, with the number of such requests since the last warning.

An address that sends 30 wrong admin passwords within five minutes, or 300 within a day, gets a `429` until that time is over, even for the right password. Requests with the right password are never counted. The addresses are kept in memory, so a restart forgets them. If your proxy doesn't pass on client addresses, anyone can lock you out this way.

For one address Cocoon accepts at most 3,000 starts of an OAuth sign-in in five minutes, with 12 MB of data in all, and 30 a minute by apps without a key of their own, and it fetches the documents of at most 60 unknown apps a minute. A sign-in that takes longer than ten minutes stays valid while its page is opened again, which works 3,000 times in five minutes for all such sign-ins from one address. The reference PDS only limits the starts, and only with `PDS_RATE_LIMITS_ENABLED`. Here these limits always apply, because anyone can make the server store and fetch things this way.

Each request that the admin password was accepted for is logged as `admin password used`, with its `method`, the `accounts` it named, the client's `ip` and the response's `status`.

Each request of an OAuth app carries a proof that is good for one use. Cocoon remembers used proofs for up to three minutes, in at most a sixteenth of the memory that is free when it starts (never less than 16 MB or more than 96, and only as much as it needs; after a busy time it gives that memory back with the next such request). Of 1 GB that is enough for about 16,000 such requests a second. Beyond that they get a `503`, and a line in the log says so once a minute. Used proofs are only kept in memory, so after a restart no proof from before is accepted: each app is told so once and repeats its request.

> **Upgrading with `unix:` from v0.16.0 or later**: those versions gave every request on the socket the same, empty client IP, so the per-IP limits applied to the whole server whatever the proxy sent. Cocoon now trusts the proxy's `X-Forwarded-For`, so check the proxy configuration before upgrading. A proxy that passes a client's header through unchanged now lets each request choose its own client IP.

> **Note**: The bundled Docker Compose files set `COCOON_ADDR` to `:8080` and proxy and health-check over TCP. To use a socket there, override `COCOON_ADDR`, share a socket directory between the Cocoon and Caddy containers, point Caddy at `unix//path/to/socket`, and change the health check.

#### Handle Domains

By default, handles live under the hostname (`alice.your-domain.com`). To use a separate domain for handles:

```bash
# Comma-separated, each starting with a dot (default: .<hostname>)
COCOON_HANDLE_DOMAINS=".example.social"
```

> **Note**: The bundled Caddyfiles cover the hostname and `*.<hostname>`. For another handle domain, add it to the site address (`*.example.social`) and point a wildcard DNS record for it at the server.

> **Note**: Handles are verified over HTTPS at `https://<handle>/.well-known/atproto-did`, so each handle domain needs a wildcard DNS record pointing at the server, including the default `*.<hostname>`. The bundled Docker Compose files don't pass `COCOON_HANDLE_DOMAINS` through; add it to the `cocoon` service's `environment` when you set it.

#### Session Tokens

An app that signs in with a password, or an app password, gets tokens signed with ES256. Cocoon can sign them with HS256 instead, as the reference PDS does, which takes much less work each time an app renews them:

```bash
COCOON_SESSION_HS256=true
```

Cocoon accepts both kinds either way. So you can turn this on and off again, and nobody has to sign in anew. The key for HS256 is made from `jwk.key`, so that file is still all that a backup needs besides the database. If you lose or replace it, everybody has to sign in again, as before. Tokens of OAuth apps stay as they are.

> **Going back**: Versions that don't have this setting don't accept tokens signed with HS256. Before you go back to one, turn the setting off and let Cocoon run for some days. An app gets tokens that the older version accepts when it is used and its last ones are more than two hours old. Whoever hasn't used theirs by then has to sign in again, and so does nearly everybody if you go back without turning it off first. Their apps may show errors until then. No data is lost. If several servers share a database, turn this on only when none of them runs such a version.

#### SMTP Email Settings
```bash
COCOON_SMTP_USER="your-smtp-username"
COCOON_SMTP_PASS="your-smtp-password"
COCOON_SMTP_HOST="smtp.example.com"
COCOON_SMTP_PORT="587"
COCOON_SMTP_EMAIL="noreply@example.com"
COCOON_SMTP_NAME="Cocoon PDS"
```

#### Blob Upload Limit

`com.atproto.repo.uploadBlob` accepts at most 300 MiB (314,572,800 bytes) per
file by default, including requests without a Content-Length header. This
matches the limit the official PDS installer configures, which leaves room for
video uploads forwarded by the video service. Set `COCOON_BLOB_UPLOAD_LIMIT` or `--blob-upload-limit`
to a positive byte count to change it; zero uses the default and negative values
are rejected. Larger uploads return `PayloadTooLarge`. This setting does not apply
to Spaces uploads or repository imports.

An upload of more than 1 MB is kept in a temporary file until all of it has
arrived, and with S3 until it is stored there, so allow temporary disk space for
concurrent uploads. Smaller ones stay in memory, or also go to a file when many
arrive at the same time. Database-backed blob metadata and parts commit
together. S3 objects are not deleted on failure: a lost upload or commit
acknowledgment could otherwise cause a successful upload to be deleted.
Failed S3 publication can therefore leave an unreferenced object. This is not
crash-safe cleanup, a total storage quota, or a rate limit.

#### Repository Imports

`com.atproto.repo.importRepo` accepts CARs of up to 100 MB and stores one at a
time; other imports wait for their turn. Several for one account replace one
another in the order they came. If a record is written after an import has begun to
arrive, the import gets HTTP 409 `InvalidSwap` and changes nothing.

An import is written in many short transactions, so that other accounts can write
meanwhile. The importing account's own reads and writes wait until it ends. That
takes seconds for most repositories, and minutes for one that is full of references
to blobs. On a spinning disk a large repository takes minutes too, because the
import waits for the disk, so that the others don't have to.

An import that has begun to change the repository goes on if its client leaves. If
it fails or the server stops, the old repository is put back, after a stop when
the server starts again. Until then requests for that repository get HTTP 503
`RepoUnavailable`. Importing again also ends this state, and is the only way out of
it if the old repository had lost blocks before. If the server stops when the new
repository is in place already, the next start only removes what is left of the old
one. Until then `getRepo` and `getBlocks` wait, and everything else works. The table
`unfinished_imports` lists these accounts too. It should be empty before an older
build is started, which would serve a mix of both repositories.

#### Signing Key Reservations

`com.atproto.server.reserveSigningKey` accepts JSON bodies up to 150 KiB, matching
the reference PDS's JSON limit, and validates the optional DID. There is no
dedicated key-generation rate limit. Unlike the reference PDS, Cocoon caps stored
reservations at 10,000 per database. At capacity, new reservations return HTTP 503;
existing reservations for a DID remain reusable.

Reservations for a DID do not expire or get evicted: a migration may already have
published the key. Failed account creation retains the reservation; successful
creation removes only the consumed key after an identical account copy is stored.
This protects keys but means abandoned reservations for a DID can fill the pool and
block new migrations. Account creation only uses reservations made for a DID, so
reservations made without one expire after 24 hours, and at capacity the oldest of
them is removed to make room. SQLite and PostgreSQL coordinate the capacity check across processes;
all writers must run this version for that bound to hold. These limits do not
apply to Spaces KEM key reservations.

The reference PDS can apply a shared IP limit of 3,000 requests per five minutes.
Cocoon does not currently have that server-wide limiter; these reservation
controls do not provide equivalent request-rate protection.

#### Public Blob Listings and Index Upgrade

`com.atproto.sync.getBlob` now serves a file or redirects to it only while a
public record in that account references it. For unattached uploads and
Space-only files, it returns `BlobNotFound`. Clients should preview the local
file before publishing and use `com.atproto.space.getBlob` for Space attachments.

`com.atproto.sync.listBlobs` lists distinct files referenced by public records,
including references whose payload has not arrived yet during migration. Unused
uploads and Space-only files are excluded. Pages use ascending CID cursors,
default to 500 entries and accept limits from 1 to 1,000. Restart an in-progress
listing without its old timestamp cursor after upgrading. An optional `since`
repository revision lists files referenced by records written strictly after
that revision, including updates that keep the same file. Malformed `since`
values return HTTP 400. Imports stamp all public references with a new revision
after both the source and any valid destination revision. Source revisions more
than five minutes ahead of the server clock are rejected, matching Indigo's
relay drift tolerance. An account already carrying a far-future revision from
an older build keeps that ordering; relays may reject its commits until the
server clock catches up. An already exhausted destination revision cannot be
advanced; writes and imports fail without changing the repository.

References with unknown history, including those indexed during an upgrade,
are always included rather than risking an incomplete migration. Updating their
record or importing the repository gives them a known revision. Versions that
maintain public references but do not stamp revisions recreate changed references
with unknown history; returning to this version safely re-lists those files.
Startup does not invent revisions for old references.

Do not import repositories on an older build after upgrading: those imports can
move revisions backwards and invalidate incremental listing boundaries. Plan
rollback with matching database and blob backups before accepting new writes;
account for later writes before restoring backups. Older builds may recreate two
redundant blob indexes that this version removes on startup, and an index of the
events by DID that it removes while it serves, so allow extra startup time when
moving between versions on a large database.

Before you start an older version on this database, see "Going back to an older version".

The first startup builds a persistent public-reference index before accepting
traffic. Allow extra startup time and database space for large accounts. Progress
commits in batches of 2,048 records; a failed upgrade resumes at the last completed
batch. Malformed legacy records stop startup with the affected account in the
error rather than serving an incomplete list. Stop other database writers during
the upgrade and take a database backup before starting this version. The index
records the repository revision it matches. Older versions do not maintain it, so
if one runs after this version and changes an account's records, the next startup
of this version finds the revision mismatch and rebuilds that account's index
before serving. Normal listings do not take a repository write lock, and uploads
no longer rescan all public records.

#### Deleting an account

A deleted account is gone at once: nobody can read or sign in to it, and its past events
are no longer replayed. Its rows are removed after that, in small steps that let other
requests through. The request is answered after 10 seconds at the latest, and the rest
goes on in the background. A restart continues it. For a small account that takes a
moment, but for a very large one on a slow, busy disk it can take hours. Until then, an account
with the same DID can't be created on this server again, for example to move it back:
`createAccount` answers 503. The log says "removed what a deleted account left" once that
works.

The past events are hidden at once, but stay in the database for a while, and so do the
records in them. To remove them, the server has to read the whole event log, so it does that
for several deleted accounts together. If that takes less than a minute, they are gone after
about 10 minutes. With a very long log it can be hours, but never more than the 72 hours
after which all events expire. The log says "removed the past events of deleted accounts".

#### Going back to an older version

Some work that this version has left unfinished isn't known to older ones. So go back in
these steps:

1. Start this version, or let it run on, and wait until its log says "Any version can be
   started now". It does so once after each start, mostly within seconds, but later if it
   has a large deleted account or many accounts' last blocks to finish.
2. Stop it. If the log then says "don't start an older version now", something new was
   unfinished at that moment, for example an import. Go back to step 1. Do that too if the
   server was killed rather than stopped.
3. Start the older version. What "Public Blob Listings and Index Upgrade" says about older
   builds holds for it too.

This is what the log waits for, and what an older version does otherwise:

- **An import that was cut off** when the server stopped. This version goes back to the
  repository as it was before the import. Until then the account's records can be a mix
  of both, and an older version serves them like that: some are missing in `listRecords`
  and `getRecord`, though the repository itself is whole. If that has happened, start this
  version again, which puts the records right. On the older version it helps to import
  the repository once more; what an import there does to incremental listings is the
  lesser harm.
- **A deleted account whose data isn't all gone** (see "Deleting an account"). An older
  version leaves what it doesn't know of. And if an account with the same DID has been
  created again while the past events of the deleted one were still there, an older version
  replays them. This one removes them soon after each start. All other past events of
  deleted accounts are no reason to wait: an older version removes them itself.
- **The last blocks of accounts, after a later version.** Later versions may keep them
  together in the table `recent_blocks`, where versions that don't know it don't find
  them: writes, exports and proofs of these accounts would fail there. This version reads
  that table, doesn't add to it, and moves what it has to `blocks` while it serves. So to
  go back from such a version to one before this, start this one in between. Until it is
  done, it logs every minute how many accounts are left. On a spinning disk it can take
  hours. Or, with the server stopped, run `cocoon unpack-recent-blocks --confirm`;
  without `--confirm` it only says how many accounts are left. A row that is damaged and
  belongs to no account stays there, as nobody can tell whose it was. If the log says
  that no repo needs it, it doesn't keep you from going back. It can still have records
  of an account that is deleted; remove it by hand if that matters.

#### S3 Storage

Cocoon can use S3-compatible storage for SQLite backups, blobs, or both.

> **Warning**: Keep the bucket private. When both features are enabled, SQLite
> backups share the bucket with blobs. Backups contain account private keys and
> password hashes. Even a CDN that only serves `blobs/` can expose Space-only
> attachments, which share that path with public files.

```bash
# Enable S3 backups (SQLite databases only - hourly backups)
COCOON_S3_BACKUPS_ENABLED=true

# Enable S3 for blob storage (images, videos, etc.)
# When enabled, blobs are stored in S3 instead of the database
COCOON_S3_BLOBSTORE_ENABLED=true

# S3 configuration (works with AWS S3, MinIO, Cloudflare R2, etc.)
COCOON_S3_REGION="us-east-1"
COCOON_S3_BUCKET="your-bucket"
COCOON_S3_ENDPOINT="https://s3.amazonaws.com"
COCOON_S3_ACCESS_KEY="your-access-key"
COCOON_S3_SECRET_KEY="your-secret-key"
```

Hourly SQLite backups stream from a private temporary file. Leave enough space
in the system temporary directory for one database snapshot, and next to the
database for what is written meanwhile: at 46 GB on an NVMe disk the snapshot
took 8.5 minutes, and with 50 new posts a second the log (`cocoon.db-wal`) grew
to 3 GB. Cocoon runs one backup at a time, and after it a break at least as long
as it took, so backups that take more than half an hour come less often. Cocoon
cancels an upload if it makes no progress for an hour. Only a successful upload
updates the last backup time.

Each backup is one object, `cocoon-backup-<time>.db`, and a complete SQLite
database. Above 5 GB, which is the most that S3 takes at once, Cocoon uploads it
in parts. That needs `s3:PutObject`, as before. Grant
`s3:AbortMultipartUpload` on `cocoon-backup-*` as well, so that Cocoon can
remove the parts of an upload that failed. If Cocoon is killed during such an
upload, its parts stay in the bucket. They are in no list of objects, but cost
as much as one. A lifecycle rule that aborts incomplete multipart uploads
after two days removes them.

Cocoon logs an error for each backup that fails, with the time of the last
good one. Watch for that, or have Prometheus do it:

- `cocoon_backup_last_success_timestamp_seconds` is the time of the last good
  backup, or 0 if there has been none. An alert on
  `time() - cocoon_backup_last_success_timestamp_seconds > 3 * 3600` goes off
  after three hours without one. Choose more if your uploads take longer.
- `cocoon_backup_failures_total` counts the failures since the start.

Servers that don't make backups themselves, such as those on PostgreSQL, don't
have these metrics.

If Cocoon is killed during a backup, its temporary file stays. The next backup
removes it. Files that versions before this one left
(`cocoon-backup-<number>.db` in the temporary directory) are removed when they
are a day old.

On shutdown, Cocoon cancels the backup and waits for SQLite to finish any
pending disk sync before removing the temporary file. If you run Cocoon in a
container, allow enough time for that cleanup before forcing it to stop.

**Blob Storage Options:**
- `COCOON_S3_BLOBSTORE_ENABLED=false` (default): Blobs stored in the database
- `COCOON_S3_BLOBSTORE_ENABLED=true`: Blobs stored in S3 bucket under `blobs/{did}/{cid}`

**Blob downloads:** Leave `COCOON_S3_CDN_URL` unset to serve files through
Cocoon. This keeps Cocoon's access checks in place. Some versions of Cocoon
serve unattached uploads through public sync to anyone who knows the DID and
CID. See the [Spaces documentation](docs/spaces.md) for your version.

If you set `COCOON_S3_CDN_URL`, `com.atproto.sync.getBlob` returns a 302
redirect to `{CDN_URL}/blobs/{did}/{cid}` for S3 blobs. Cocoon sets no expiry
on this URL. A public CDN can keep serving the file directly even after Cocoon
stops serving it.

If you previously allowed public access, also disable it on the bucket and CDN,
purge cached copies and review what was exposed. Unsetting the URL alone does
not revoke old links or recall downloaded copies.

**Cleanup:** With S3 blob storage enabled, Cocoon asks S3 to delete a file
after a record change removes its last public or Space reference in that
account. If a batch attaches a file and then removes the link, Cocoon keeps
the upload. Importing a public repository also keeps existing uploads, even
if the imported records no longer use them. Space imports check for files
that are no longer in use.

When you delete an account, Cocoon asks S3 to delete all known files for
that account, including unattached uploads. Cocoon waits up to 30 seconds
per batch of 500 files and continues with the next batch if one fails.
Grant `s3:DeleteObject` only for `blobs/`, not backups.

Cleanup is best effort. Failures and restarts can leave files behind. Cocoon
does not sweep old uploads or legacy nested keys. Versioned buckets may keep
older copies.

Re-uploading the same file uses the same key. While a delete of that key is
still in progress, `com.atproto.repo.uploadBlob` returns HTTP 503
`BlobPendingDeletion` so the delete cannot remove the new upload. Retry the
upload after a moment.

Back up S3 files alongside the database. A database snapshot alone cannot
restore deleted S3 files. Do not expire `blobs/` by age alone: older files
may still be in use.

#### Default services

A request that Cocoon doesn't answer itself is proxied to the service its `atproto-proxy` header names. These settings say where it goes without that header. Each is a DID and a service ID, and the service's address comes from its DID document:

```bash
# The AppView. Almost everything goes here.
COCOON_FALLBACK_PROXY="did:web:api.bsky.app#bsky_appview"
# The moderation service, for tools.ozone.* methods.
COCOON_MOD_PROXY="did:web:mod.example.com#atproto_labeler"
# The moderation service that reports (com.atproto.moderation.createReport)
# go to. Defaults to COCOON_MOD_PROXY.
COCOON_REPORT_PROXY="did:web:mod.example.com#atproto_labeler"
```

Without the setting it needs, a request gets `400 No service configured for <method>`. Versions before the two moderation settings existed sent those requests to the AppView, which has no handlers for them. Apps that name a moderation service themselves don't need them.

#### Reading your own writes

An AppView takes a moment to pick up what an account writes. Until it has, Cocoon adds the account's newest posts and profile to its own timeline, author feed, threads and profile itself. Their images come from this server, unless you say where the AppView's CDN has them. For Bluesky's:

```bash
COCOON_APPVIEW_CDN_URL_PATTERN="https://cdn.bsky.app/img/%s/plain/%s/%s@jpeg"
```

The three `%s` stand for the preset (`avatar`, `banner`, `feed_thumbnail` or `feed_fullsize`), the DID and the CID.

#### Outbound proxy requests

Requests forwarded to AppViews, chat services and feed generators must use public destinations. Cocoon blocks private and loopback addresses, including DNS answers and redirect targets, and refuses HTTPS-to-HTTP redirects. Service credentials are removed for the rest of a redirect chain once it changes scheme, host or port.

These requests connect directly, ignoring `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`. Private-network AppViews are not supported. The configured PLC directory is separate and unchanged. Proxy timeouts remain 20 seconds for response headers and two minutes for the whole request.

#### Lexicon lookups

OAuth permission-set and Spaces type lookups fetch identity documents and lexicon records directly, without environment proxies. Public fetches require HTTPS, a DNS hostname and port 443; private addresses are blocked even when returned by DNS or reached through a redirect. Identity-document redirects are not followed. Each HTTP request has a ten-second timeout, and a document of more than 512 KiB is refused, as in the reference PDS. One lookup has thirty seconds, and all of one sign-in request a minute.

Cocoon keeps the permission sets and space types that tokens were issued with (`lexicons` table, at most 1,000 and 16 MB). As in the reference PDS, it uses the last good one while a lookup fails, also if the lexicon was deleted, and looks it up again after five minutes. To withdraw a permission set, publish one without permissions under the same name.

Lexicon records must be returned by `com.atproto.sync.getRecord` with a signed repository commit and an inclusion proof for the requested record. Cocoon checks the signature against the authority's DID signing key, verifies the record's content and NSID, and bounds proof decoding. Unsigned `com.atproto.repo.getRecord` responses are no longer accepted. A valid proof authenticates a published record; it does not establish that the record is the latest version.

The configured PLC directory remains trusted for direct DID-document requests, so a local PLC still works. This exception does not extend to redirects or the PDS endpoints listed in its documents. Lexicons hosted on private, HTTP, IP-literal or custom-port PDS endpoints cannot be resolved.

#### PLC Directory

Cocoon uses the public PLC directory (`https://plc.directory`) to create, update, and resolve `did:plc` identities. You can point it at a different directory, such as a local PLC instance for integration testing, so that test accounts are never registered with the real directory:

```bash
COCOON_PLC_URL="http://localhost:2582"
```

> **Warning**: Accounts created against a non-default PLC directory only exist in that directory and will not be resolvable by the wider network. Leave this unset for production deployments.

#### YubiKeys

Accounts can turn on two-factor sign-in with an authenticator app or a YubiKey from `/account/2fa`. To let people add a YubiKey just by touching it, get a free client ID and API key from [Yubico](https://upgrade.yubico.com/getapikey/) and set:

```bash
COCOON_YUBICO_CLIENT_ID="12345"
COCOON_YUBICO_API_KEY="base64-secret-key-from-yubico"
```

YubiKey codes are then checked with Yubico's YubiCloud service at `api.yubico.com`. If it can't be reached, YubiKey sign-in fails until it's back; authenticator codes and backup codes still work.

Without these settings, a YubiKey must first have a slot programmed with a secret key that the server stores (the setup page gives the `ykman` command).

#### Alpine based image

The default image is based on Debian. You can use the Alpine-based image if you prefer.

> [!NOTE]
> Currently, we do not have pre-built Alpine-based image on the GitHub Container Registry. You have to build them locally.

In the compose file, replace every `dockerfile: Dockerfile` by `dockerfile: Dockerfile.alpine`, e.g.
```yml
services:
  cocoon:
    build:
      context: .
      dockerfile: Dockerfile.alpine
```

You can also build the image locally with
```bash
docker build -f Dockerfile.alpine -t cocoon:alpine .
```

### Management Commands

Create an invite code:
```bash
docker exec cocoon-pds /cocoon create-invite-code --uses 1
```

Reset a user's password:
```bash
docker exec cocoon-pds /cocoon reset-password --did "did:plc:xxx"
```

### Updating

```bash
docker-compose pull
docker-compose up -d
```

The old server has to stop before the new one starts, as it does with these commands. If
both use the database for a while, a version from before this one can break a repository
that it is still importing, as the new one undoes that import at its start, and overwrite
what the new one has just written to another. A sign-out at the old one may not count at
the new one, and a blob that one of them is deleting from S3 is lost if it is uploaded to
the other again in these seconds.

## Implemented Endpoints

> [!NOTE]
Just because something is implemented doesn't mean it is finished. Tons of these are returning bad errors, don't do validation properly, etc. I'll make a "second pass" checklist at some point to do all of that.

### Identity

- [x] `com.atproto.identity.getRecommendedDidCredentials`
- [x] `com.atproto.identity.requestPlcOperationSignature`
- [x] `com.atproto.identity.resolveHandle`
- [x] `com.atproto.identity.signPlcOperation`
- [x] `com.atproto.identity.submitPlcOperation`
- [x] `com.atproto.identity.updateHandle`

### Repo

- [x] `com.atproto.repo.applyWrites`
- [x] `com.atproto.repo.createRecord`
- [x] `com.atproto.repo.putRecord`
- [x] `com.atproto.repo.deleteRecord`
- [x] `com.atproto.repo.describeRepo`
- [x] `com.atproto.repo.getRecord`
- [x] `com.atproto.repo.importRepo` (Works "okay". Use with extreme caution.)
- [x] `com.atproto.repo.listRecords`
- [x] `com.atproto.repo.listMissingBlobs`

### Server

- [x] `com.atproto.server.activateAccount`
- [x] `com.atproto.server.checkAccountStatus`
- [x] `com.atproto.server.confirmEmail`
- [x] `com.atproto.server.createAccount`
- [x] `com.atproto.server.createAppPassword`
- [x] `com.atproto.server.createInviteCode`
- [x] `com.atproto.server.createInviteCodes`
- [x] `com.atproto.server.deactivateAccount`
- [x] `com.atproto.server.deleteAccount`
- [x] `com.atproto.server.deleteSession`
- [x] `com.atproto.server.describeServer`
- [ ] `com.atproto.server.getAccountInviteCodes`
- [x] `com.atproto.server.getServiceAuth`
- [x] `com.atproto.server.listAppPasswords`
- [x] `com.atproto.server.refreshSession`
- [x] `com.atproto.server.requestAccountDelete`
- [x] `com.atproto.server.requestEmailConfirmation`
- [x] `com.atproto.server.requestEmailUpdate`
- [x] `com.atproto.server.requestPasswordReset`
- [x] `com.atproto.server.reserveSigningKey`
- [x] `com.atproto.server.resetPassword`
- [x] `com.atproto.server.revokeAppPassword`
- [x] `com.atproto.server.updateEmail`

### Sync

- [x] `com.atproto.sync.getBlob`
- [x] `com.atproto.sync.getBlocks`
- [x] `com.atproto.sync.getLatestCommit`
- [x] `com.atproto.sync.getRecord`
- [x] `com.atproto.sync.getRepoStatus`
- [x] `com.atproto.sync.getRepo`
- [x] `com.atproto.sync.listBlobs`
- [x] `com.atproto.sync.listRepos`
- ~~[ ] `com.atproto.sync.notifyOfUpdate`~~ - BGS doesn't even have this implemented lol
- [x] `com.atproto.sync.requestCrawl`
- [x] `com.atproto.sync.subscribeRepos`

### Spaces (permissioned data, alpha)

Cocoon implements the ATProto Spaces alpha. See [docs/spaces.md](docs/spaces.md).

- [x] `com.atproto.space.createRecord`, `putRecord`, `deleteRecord`, `applyWrites`, `clearRecords`
- [x] `com.atproto.space.getRecord`, `listRecords`, `listRepoOps`, `getLatestCommit`, `getRepo`, `listSpaces`
- [x] `com.atproto.space.getBlob`, `listBlobs`
- [x] `com.atproto.space.getDelegationToken`, `authorizeSpaceSync`, `notifyCredentialsRevoked`
- [x] `com.atproto.space.notifyRepoUpdate`, `listWriters`, `removeWriter`
- [x] `com.atproto.space.createSpace`, `getSpace`, `updateSpace`, `deleteSpace`
- [x] `com.atproto.space.exportSpaceMeta`, `importSpaceMeta`, `importRepo`
- [x] `com.atproto.memberspace.putMembers`, `removeMembers`, `listMembers`

### Other

- [x] `com.atproto.label.queryLabels` (proxied, not implemented in the PDS)
- [x] `com.atproto.moderation.createReport` (Note: this should be handled by proxying, not actually implemented in the PDS)
- [x] `app.bsky.actor.getPreferences`
- [x] `app.bsky.actor.putPreferences`
- [x] `app.bsky.notification.registerPush`
- [x] `app.bsky.notification.unregisterPush`

## License

This project is licensed under MIT license. `server/static/pico.css` is also licensed under MIT license, available at [https://github.com/picocss/pico/](https://github.com/picocss/pico/).
