# Spaces (permissioned data)

Cocoon implements ATProto Spaces: permissioned data that never reaches the
firehose. It tracks the reference PDS 0.6.0 (`@atproto/pds@0.6.0`), the first
release with spaces. The lexicons are vendored unmodified in
`lexicons/com/atproto/{space,memberspace,managedspace,personalspace}` (see
`lexicons/SOURCE`).

## What a space is

A space is a group's private data, addressed as
`at:space/{authority}/{spaceType}/{skey}`. Its authority (a DID) decides who
may read and write. Each member who writes keeps a space repo for it on their
own PDS, and the space is the union of those repos. A record in a space is
addressed as `at:space/{authority}/{spaceType}/{skey}/{author}/{collection}/{rkey}`.

Records are checked as the account's public ones are: a record of a type whose
lexicon this PDS has must match it (`validationStatus` is `valid`), and one of
any other type is accepted as `unknown`, unless the app asked for validation.

A space repo is a flat set of records rather than an MST. Its commit names the
repo, space and rev and carries the digest of an LtHash set hash (`data`), but
no signature. Instead the repo host authenticates each commit or record it
serves with a MAC (an HTTP message signature keyed by a per-request HPKE
secret), so a leaked response proves nothing to a third party. Syncers pull a
repo's changes with `listRepoOps` and its full state with `getRepo` (a STAR
archive: the commit as metadata, then each record in path order).

Uploading a blob does not make it public. Once a space record references it,
authorized readers can fetch it with `com.atproto.space.getBlob`. If a public
record in the same account also references the blob, anyone can fetch it through
`com.atproto.sync.getBlob` while that public reference exists.

## Roles Cocoon plays

- **Repo host**: an account's own space repos. The account writes with
  `com.atproto.space.createRecord`, `putRecord`, `deleteRecord`, `applyWrites`
  and `clearRecords`, and reads its own repo with `getRecord`, `listRecords`,
  `listRepoOps`, `getLatestCommit`, `getRepo`, `getBlob` and `listBlobs`.
  Reading another member's repo takes a space credential. The server's admin
  reads any space repo here with the admin password, also that of a taken-down
  or deactivated account, through `getRecord`, `listRecords`, `listRepoOps`,
  `getLatestCommit`, `getRepo`, `listBlobs` and `getBlob`. No other space method
  accepts that password. After each commit the PDS sends `notifyRepoUpdate` to
  the space authority.
- **Space host**: spaces an account governs, anchored on its own DID. The
  lifecycle methods are `com.atproto.space.createSpace`, `getSpace`,
  `updateSpace`, `deleteSpace` and `removeWriter`. A space is governed by one
  policy, an open union discriminated by `$type`. Cocoon supports the three
  baseline policies:
  - `com.atproto.personalspace.policy`: only the authority's own account may
    read, and no other writers are tracked.
  - `com.atproto.memberspace.policy`: a member list (`putMembers`,
    `removeMembers`, `listMembers`), with `publicRead`, `publicWrite`, an
    `allowedApps` allow-list judged against client attestations, and
    `publishPolicy` / `publishMembers`, which publish the configuration as
    `com.atproto.space.policy` and `com.atproto.memberspace.member` records in
    the authority's own repo in the space (refused as direct writes).
  - `com.atproto.managedspace.policy`: every account decision is deferred to a
    managing app (`did#serviceId`) through `com.atproto.managedspace.checkAccess`.
    An app that does not answer fails the request with `UpstreamFailure`
    rather than denying access.

  Removing a writer (`removeWriter`, `removeMembers`, or `putMembers` revoking
  write access) advances the space revision, is announced to registered
  syncers, and is listed by `listWriters` as a `repoRemoved` entry until the
  repo writes again.
- **Credentials**: `getDelegationToken` mints a 60-second token on the
  member's own PDS. A caller asks the authority's `authorizeSpaceSync` for a
  10-minute credential bound to a P-256 key it names (`credentialKey`),
  sending the delegation token and a client attestation in the request body
  when the space requires them. The response carries the space's current
  `spaceRev`. A `memberspace` with `publicRead` issues a credential without a
  delegation token. Reads then present the credential
  (`Authorization: Atproto-Space-Credential ...`) with an HTTP message
  signature (tag `atproto-space-credential`, found under any label) naming the
  audience repo. `notifyCredentialsRevoked` lets an authority revoke
  credentials at repo hosts.
- **Notifications**: a syncer registers an endpoint by including
  `notify: {endpoint, token}` in `authorizeSpaceSync`. Before creating a
  registration the host calls `confirmRegistration` on the endpoint and
  requires its challenge back. A registration stays active while the credential
  from its latest authorization is valid, so a syncer keeps reauthorizing.
  The host sends `notifySpaceUpdate` with a `repoWrite`, `repoRemoved`,
  `spaceDeleted` or `registrationExpired` update, authenticated by the token in
  the body. Writes and removals are best effort. Deletion and expiry notices
  are retried with backoff from 1 minute to 12 hours for at least 72 hours, and
  a syncer that rejects its expiry notice, or can't be reached in that time, is
  unregistered. Cocoon does not act as a syncer: it does not serve
  `confirmRegistration` or `notifySpaceUpdate`.
- **MACs**: each account has a dedicated P-256 `#atproto_kem` key, published
  in its genesis PLC operation. A syncer reading with a credential sends
  `Accept-Signature: mac=("atproto-space-commit";sf);keyid="<ephemeral did:key>";tag="atproto-space-commit"`
  (the record profile for `getRecord`). `getLatestCommit`, `getRepo`,
  `listRepoOps` and `getRecord` answer with an `Atproto-Space-Commit` or
  `Atproto-Space-Record` header and an `hmac-sha256` signature over it, keyed by
  the HPKE secret export (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, export-only
  AEAD, info `atproto-mac`). Accounts created before KEM keys existed, and
  accounts that bring their DID, get theirs from the spaces migration (below).
- **Migration**: `exportSpaceMeta` and `importSpaceMeta` carry a space's
  policy, member list and writer set between hosts as a STAR archive
  (`atproto-space-meta`), and `getRepo` / `importRepo` carry an account's repo,
  all as `application/vnd.dasl.star`. An account migrating in can reserve its
  KEM key with `com.atproto.server.reserveKemKey` and name it in its DID
  document before it moves.

## Spaces migration

Every account needs its `#atproto_kem` key in its DID document. A new account
publishes it in its genesis operation. For every other account, a background
publisher adds it to PLC, one account at a time, starting at a random time
within a window and backing off when PLC answers 429 or 5xx. Deactivated
accounts wait until they're activated. An account it can't publish for (a
did:web, a tombstoned DID, or a rotation or signing key this PDS doesn't hold)
publishes the key itself, from `getRecommendedDidCredentials`. Progress is in
`/xrpc/_health` under `spacesMigration`.

Settings:

| Setting | Default | |
| --- | --- | --- |
| `COCOON_SPACES_MIGRATION` | `enabled` | `enabled`, `disabled`, or `complete` once every key is published. When complete, `submitPlcOperation` refuses every operation without the key (`IncorrectKemKey`), and activation requires the document to name it. Before that, it refuses one only when the current document lists the key. |
| `COCOON_SPACES_MIGRATION_PUBLISH_INTERVAL` | `4.5s` | Pause between two accounts. |
| `COCOON_SPACES_MIGRATION_JITTER_WINDOW` | `24h` | Window the first publish starts within. |
| `COCOON_SPACE_WRITE_LIMITS` | `false` | Limit each account's space writes, as the reference does with `PDS_RATE_LIMITS_ENABLED`: 5,000 points an hour and 35,000 a day. Creating a record costs 3, putting one or a member 2, and anything else 1. |

## OAuth

Apps reach space data through `space:` scopes, for example
`space:com.example.group?authority=self&collection=*`. An omitted authority
means the user's own spaces. A grant with no collection permits no writes,
and `read` covers whole-space reads while `read_self` covers only the user's
own repo. When a token is issued, a bare `space:<type>` grant gains the
collections the type's lexicon declaration lists, so a sign-in that asks for
one is refused when that declaration can't be resolved. A grant that names its
collections needs no published declaration. The consent page describes space
grants in plain language.

Password sessions can also write and read the account's own space repos, as in
the reference. Sessions begun with an app password can't use spaces at all.

## Takedowns

A takedown ends the account's sessions. The account can then sign in with
`allowTakendown` to list its spaces (`listSpaces`) and export its own records
and blobs, including those in spaces someone else governs. It can export
metadata only for spaces it governs. It can't browse records, write, manage
spaces or mint delegation tokens. Other members can't read the account's space
repos.

A taken-down or deactivated space authority stops issuing credentials and
listing writers (`RepoTakendown`, `RepoDeactivated`), but keeps accepting
repo update notifications.

## Where Cocoon differs from the reference

- **One retry worker.** The reference elects a notification retry worker and
  leases spaces migration rows to several publishers. Cocoon runs each once in
  process. The worker also resends syncer notices (deletion and registration
  expiry).
- **Rate limits.** `notifyRepoUpdate` and `notifyCredentialsRevoked` are
  always limited per sender, with the reference's numbers. Space writes are
  limited only if `COCOON_SPACE_WRITE_LIMITS` is set. In the reference one
  setting, off by default, turns on every limit. Its limit on public repo
  writes isn't here.
- **No import settings.** The reference's `acceptingImports` and
  `maxImportSize` settings aren't here. Space imports take the same size
  limit as `com.atproto.repo.importRepo`.
- **No garbage collection.** Like the reference, Cocoon does not yet discard
  empty space repos or drop empty and removed repos from the writer set.
- **Syncer registrations.** The reference keeps them in the authority's actor
  store; Cocoon keeps them in `space_notify_registrations`, keyed by space,
  endpoint and token.
- **Stored field names.** The protocol renamed a commit's `hash` to `data`.
  Cocoon's `space_writers.hash` and `space_notification_retries.hash` columns
  keep their names, so no data migration was needed.
- **Outbound requests.** Managing-app checks and notifications go to
  endpoints that DID documents name or that syncers register. Cocoon sends
  them with its SSRF-guarded client, which refuses private and loopback
  addresses; the reference uses `safeFetch`. Both send only over https, to the
  endpoint's origin: a path in the endpoint is ignored. No request to another
  server is made while an account's writes or the database are held up, so a
  slow or dead space host delays only the request that needs it.
- **Client metadata must be JSON.** To check a client attestation, Cocoon
  fetches the app's metadata from its `client_id` and refuses a response that
  isn't `application/json`, so that a file or page one of a site's users
  uploaded can't attest as an app of that site. The reference checks this only
  for OAuth sign-in. Neither follows redirects. Both keep an app's metadata
  and keys for up to an hour, so a key the app removed is accepted that long.
- **`getRepo` is never torn.** The reference reads the records in pages while
  it sends them, so a write during a large export makes an archive that does
  not match its commit. Cocoon completes the archive first and starts over if
  the repo changed. Past 4 MB it is kept in a temporary file (in `TMPDIR`),
  not in memory.
- **One process per database.** Like Cocoon's public repo writes, space writes
  and blob cleanup are serialized per account within one process. Running
  several Cocoon instances on one Postgres database could let blob cleanup race
  a space write that references the same blob.
- **Unresolvable space type.** The reference refuses to issue a token when a
  bare `space:<type>` grant's declaration can't be resolved. Cocoon issues the
  grant unchanged, which permits no writes.

## Upgrading from the November 12 alpha

- Space URIs changed from `at://{authority}/space/{spaceType}/{skey}` to
  `at:space/{authority}/{spaceType}/{skey}`. Stored URIs are rewritten when the
  PDS starts, and the old form is refused afterwards, as in the reference.
- The KEM key backfill is replaced by the spaces migration (above).

Syncers, managing apps and other repo hosts must be upgraded too: a host on
the old URI format can't name the same space.

## Upgrading from the October 22 alpha

Space tables migrate when the PDS starts (`server/space_migrate.go`):

- Each `simplespace_configs` row becomes a policy in `space_policies`, as the
  reference's migration does: a managing app on either side becomes a
  `managedspace` (which now asks the app about both reads and writes, and
  drops any app allow-list and member list), anything else becomes a
  `memberspace` (`publicRead`, `publicWrite`, `allowedApps`). A space whose
  managing app was stored as a bare DID can't reach its app (it must be a
  `did#serviceId` reference), so update its policy.
  A warning is logged for each space whose access changed this way.
  `simplespace_members` is renamed `memberspace_members`.
- Syncer registrations made with `registerNotify` name a service rather than
  an endpoint and have no token, so they are dropped, along with the pending
  deletion notices queued for them. Syncers re-register by including `notify`
  in their next `authorizeSpaceSync`.
- Space meta archives exported before this release no longer import, and STAR
  archives from earlier releases (no control bytes) don't parse. Re-export
  them from an upgraded host.

Back up the database before upgrading. Syncers, managing apps, account
migration peers and other repo hosts must be upgraded too: the old and new MAC
and signature formats are incompatible in both directions.

## Tests

The reference's Spaces test suites are ported case by case. Each Go test names
the reference case it ports.

| Reference suite | Go tests |
|---|---|
| `packages/space` unit tests (set hash, commits, MACs, KEM, tokens, HTTP signatures, STAR, space meta archives) | `space/*_test.go`, plus reference-generated vectors, an exported repo and space meta archive in `space/testdata`, and the DASL-STAR interop fixtures |
| `oauth-scopes` `space-permission.test.ts` | `oauth/scopes/space_test.go` |
| `pds/tests/space/records.test.ts` | `server/space_records_test.go`, `server/space_blobs_test.go` |
| `pds/tests/space/auth.test.ts` | `server/space_auth_test.go`, `server/space_admin_read_test.go` |
| `pds/tests/space/policy.test.ts` (policies, members, publishing, managed spaces, deletion) | `server/space_policy_test.go` |
| `pds/tests/space/policy.test.ts` (notify registration), `notifications.test.ts` | `server/space_notifications_test.go` |
| `pds/tests/space/sync.test.ts` | `server/space_sync_test.go` |
| `pds/tests/space/migration.test.ts` | `server/space_migration_test.go` |
| `pds/tests/space-scope.test.ts` | `server/space_scope_test.go` |
| `pds/tests/client-attestation.test.ts` | `server/space_attestation_test.go` |
| `pds/tests/plc-operations.test.ts` (KEM keys) | `server/kem_key_test.go` |
| `pds/src/spaces-migration/*.test.ts`, `pds/tests/kem-key-*.test.ts` | `server/spaces_migration_test.go` |

The server tests run on a network of in-process PDSes sharing one in-memory DID
directory (`server/space_net_test.go`, `server/space_net_creds_test.go`), the
counterpart of the reference's `tests/_space.ts`. `server/space_migrate_test.go`
covers the startup migration of older space tables, including the October 22
simplespace configs.

The app-password cases are in `server/app_password_test.go`. Cases that don't
apply, each noted in its test file: the cases that mock the clock or a
background queue, the retry-worker and publisher leases, and the upstream
`it.todo` for oplog pruning.
