package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// sqlBudget is the most database work one inventory case may do, at scale 1.
type sqlBudget struct {
	// stmts is round trips, transaction control included. See countedStmts.
	stmts int
	// locks is how often SQLite's one write lock is taken: transactions,
	// which all start IMMEDIATE, plus writes outside one. Each can wait behind
	// every other writer, and more than one means the request is not atomic.
	locks int
	// loops is how many different statements run more than maxSQLRepeats
	// times: queries made once per row.
	loops int
}

// maxSQLRepeats is how often a request may run one statement before it counts
// as a loop.
const maxSQLRepeats = 4

// blockStmts run once per MST node on a record's path (the DELETE only on
// Postgres, the UPDATE for nodes that come out as they were), or once per level
// for a batch of writes. How many that is depends on the hashes of the keys, so
// a run of them counts as one.
var blockStmts = []string{
	"SELECT value FROM blocks WHERE did = ? AND cid = ?",
	normalizeSQL(blockQueries[0].SQL()),
	normalizeSQL(blockQueries[1].SQL()),
	normalizeSQL(renewBlockSQL),
	"DELETE FROM blocks WHERE did = ? AND cid IN ( ?) AND NOT EXISTS (SELECT 1 FROM repeated_records r WHERE r.did = blocks.did AND r.cid = blocks.cid)",
}

// countedStmts is what counts against a budget. getBlocks reads the blocks it
// is asked for, not a path, so its reads all count.
func countedStmts(stmts []recordedStmt) []recordedStmt {
	var out []recordedStmt
	for i, s := range stmts {
		onPath := slices.Contains(blockStmts, s.Norm) && !strings.Contains(strings.Join(s.Site, " "), "handleGetBlocks")
		if onPath && i > 0 && slices.Contains(blockStmts, stmts[i-1].Norm) && s.Kind == stmts[i-1].Kind {
			continue
		}
		out = append(out, s)
	}
	return out
}

func measureSQL(stmts []recordedStmt) sqlBudget {
	counted := countedStmts(stmts)
	b := sqlBudget{stmts: len(counted)}
	seen := map[string]int{}
	for _, s := range counted {
		if s.Kind == "begin" || s.isWrite() && s.Tx == 0 {
			b.locks++
		}
		if s.Kind != "begin" && s.Kind != "commit" {
			seen[s.Norm]++
		}
	}
	for n := range maps.Values(seen) {
		if n > maxSQLRepeats {
			b.loops++
		}
	}
	return b
}

func checkSQLBudget(t *testing.T, name string, stmts []recordedStmt) {
	t.Helper()
	for _, s := range stmts {
		if s.Tx == 0 && s.isWrite() && strings.Contains(strings.ToUpper(s.Norm), "RETURNING") {
			t.Errorf("%s writes and returns rows outside a transaction, where db.SQLitePool gives it no turn: %s", name, s.Norm)
		}
	}
	want, ok := sqlBudgets[name]
	got := measureSQL(stmts)
	if !ok {
		t.Errorf("%s has no SQL budget; it uses %+v", name, got)
		return
	}
	if got.stmts > want.stmts || got.locks > want.locks || got.loops > want.loops {
		var b strings.Builder
		for _, s := range stmts {
			site := ""
			if len(s.Site) > 0 {
				site = s.Site[0]
			}
			fmt.Fprintf(&b, "\n  tx%-3d %.120s  %s", s.Tx, s.Norm, site)
		}
		t.Errorf("%s is over its SQL budget: used %+v, allowed %+v. Lower the cost, or raise the budget in sqlBudgets and say why.%s", name, got, want, &b)
	}
}

// sqlBudgets holds what each case costs today. Lower an entry when a change
// makes its case cheaper.
var sqlBudgets = map[string]sqlBudget{
	"GET /":                                                       {stmts: 0, locks: 0, loops: 0},
	"GET /xrpc/_health":                                           {stmts: 5, locks: 0, loops: 0},
	"GET /.well-known/did.json":                                   {stmts: 0, locks: 0, loops: 0},
	"GET /.well-known/atproto-did":                                {stmts: 2, locks: 0, loops: 0},
	"GET /tls-check":                                              {stmts: 1, locks: 0, loops: 0},
	"GET /.well-known/oauth-protected-resource":                   {stmts: 0, locks: 0, loops: 0},
	"GET /.well-known/oauth-authorization-server":                 {stmts: 0, locks: 0, loops: 0},
	"GET /robots.txt":                                             {stmts: 0, locks: 0, loops: 0},
	"GET /oauth/jwks":                                             {stmts: 0, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.server.describeServer":                 {stmts: 0, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.identity.resolveHandle":                {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.repo.describeRepo":                     {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.listRepos":                        {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.repo.listRecords":                      {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.repo.listRecords (by handle)":          {stmts: 3, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.repo.getRecord":                        {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getRecord":                        {stmts: 3, locks: 0, loops: 0}, // the first block, with the recent ones, and the others
	"GET /xrpc/com.atproto.sync.getBlocks":                        {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getHead":                          {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getCheckout":                      {stmts: 3, locks: 0, loops: 0}, // as getRepo
	"GET /xrpc/com.atproto.sync.getLatestCommit":                  {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getRepoStatus":                    {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getRepo":                          {stmts: 3, locks: 0, loops: 0}, // one only until it is known that recent_blocks has no rows
	"GET /xrpc/com.atproto.sync.listBlobs":                        {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.getBlob":                          {stmts: 3, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.sync.subscribeRepos":                   {stmts: 3, locks: 0, loops: 0}, // it asks for the lengths of a page of events first
	"GET /xrpc/com.atproto.server.getSession":                     {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.server.getSession (OAuth)":             {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.actor.getPreferences":                     {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.ageassurance.getState":                    {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.identity.getRecommendedDidCredentials": {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.server.getServiceAuth":                 {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.server.checkAccountStatus":             {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.repo.listMissingBlobs":                 {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/*":                                            {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/*":                                           {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.feed.getFeed":                        {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.actor.getProfile":                    {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.actor.getProfiles":                   {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.feed.getActorLikes":                  {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.feed.getAuthorFeed":                  {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.feed.getPostThread":                  {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/app.bsky.feed.getTimeline":                    {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.label.queryLabels":                {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/app.bsky.notification.registerPush":          {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/app.bsky.notification.unregisterPush":        {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.repo.createRecord":               {stmts: 14, locks: 1, loops: 0}, // 11, reading nodes, keeping nodes
	"POST /xrpc/com.atproto.repo.createRecord (OAuth)":       {stmts: 16, locks: 1, loops: 0}, // and the record has the content of another: see storeBlocks
	"POST /xrpc/com.atproto.repo.createRecord (with a blob)": {stmts: 20, locks: 1, loops: 0}, // 19 most times, 20 if a node comes back
	"POST /xrpc/com.atproto.repo.putRecord (create)":         {stmts: 16, locks: 1, loops: 0}, // also with the content of another
	"POST /xrpc/com.atproto.repo.putRecord (update)":         {stmts: 16, locks: 1, loops: 0}, // reads and drops the count of the old record's links
	"POST /xrpc/com.atproto.repo.putRecord (no change)":      {stmts: 5, locks: 0, loops: 0},  // and are there recent blocks, or is the head there without
	"POST /xrpc/com.atproto.repo.deleteRecord":               {stmts: 16, locks: 1, loops: 0}, // reads nodes and the count of the record's links
	"POST /xrpc/com.atproto.repo.deleteRecord (with a blob)": {stmts: 20, locks: 1, loops: 0}, // is it named elsewhere, and its rows
	"POST /xrpc/com.atproto.repo.deleteRecord (missing)":     {stmts: 5, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.repo.applyWrites":                {stmts: 34, locks: 1, loops: 2}, // one of the records has the content of another
	"POST /xrpc/com.atproto.repo.uploadBlob":                 {stmts: 6, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.repo.uploadBlob (again)":         {stmts: 6, locks: 3, loops: 0},
	"POST /xrpc/com.atproto.repo.importRepo":                 {stmts: 46, locks: 7, loops: 1}, // in steps: see storeImport. Each asks first whether the import is still its own
	"POST /xrpc/app.bsky.actor.putPreferences":               {stmts: 5, locks: 1, loops: 0},
	"GET /xrpc/com.atproto.space.listSpaces":                 {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getSpace":                   {stmts: 3, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.memberspace.listMembers":          {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.exportSpaceMeta":            {stmts: 5, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getDelegationToken":         {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getRecord":                  {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listRecords":                {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listRepoOps":                {stmts: 5, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getLatestCommit":            {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getRepo":                    {stmts: 6, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listBlobs":                  {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getBlob":                    {stmts: 6, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getRecord (credential)":     {stmts: 5, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listRecords (credential)":   {stmts: 4, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listRepoOps (credential)":   {stmts: 6, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.getRepo (credential)":       {stmts: 7, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.space.listWriters (credential)":   {stmts: 5, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.space.createRecord":              {stmts: 28, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.createRecord (OAuth)":      {stmts: 29, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.putRecord":                 {stmts: 30, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.deleteRecord":              {stmts: 30, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.applyWrites":               {stmts: 55, locks: 2, loops: 3},
	"POST /xrpc/com.atproto.space.createSpace":               {stmts: 9, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.space.updateSpace":               {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.memberspace.putMembers":          {stmts: 16, locks: 1, loops: 2},
	"POST /xrpc/com.atproto.memberspace.removeMembers":       {stmts: 26, locks: 1, loops: 4},
	"POST /xrpc/com.atproto.space.authorizeSpaceSync":        {stmts: 16, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.notifyRepoUpdate":          {stmts: 14, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.space.notifyCredentialsRevoked":  {stmts: 10, locks: 3, loops: 0},
	"POST /xrpc/com.atproto.space.removeWriter":              {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.space.importSpaceMeta":           {stmts: 9, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.space.importRepo":                {stmts: 59, locks: 1, loops: 2},
	"POST /xrpc/com.atproto.space.clearRecords":              {stmts: 37, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.space.deleteSpace":               {stmts: 17, locks: 1, loops: 0},
	"POST /oauth/par":                                              {stmts: 3, locks: 1, loops: 0}, // with the BEGIN and COMMIT of its group
	"GET /oauth/authorize":                                         {stmts: 3, locks: 1, loops: 0},
	"POST /oauth/authorize":                                        {stmts: 3, locks: 1, loops: 0},
	"POST /oauth/authorize (reject)":                               {stmts: 2, locks: 1, loops: 0},
	"POST /oauth/token (code)":                                     {stmts: 9, locks: 2, loops: 0}, // with a BEGIN and COMMIT of the group that uses up the code
	"POST /oauth/token (refresh)":                                  {stmts: 6, locks: 1, loops: 0},
	"POST /oauth/revoke":                                           {stmts: 2, locks: 1, loops: 0},
	"GET /account":                                                 {stmts: 3, locks: 0, loops: 0},
	"GET /account/signin":                                          {stmts: 1, locks: 0, loops: 0},
	"POST /account/signin":                                         {stmts: 2, locks: 0, loops: 0},
	"POST /account/switch":                                         {stmts: 0, locks: 0, loops: 0},
	"POST /account/revoke":                                         {stmts: 2, locks: 1, loops: 0},
	"GET /account/2fa":                                             {stmts: 3, locks: 0, loops: 0},
	"GET /account/2fa/totp":                                        {stmts: 2, locks: 0, loops: 0},
	"GET /account/2fa/yubikey":                                     {stmts: 2, locks: 0, loops: 0},
	"POST /account/2fa/email-code":                                 {stmts: 2, locks: 0, loops: 0},
	"POST /account/2fa/totp":                                       {stmts: 9, locks: 3, loops: 0},
	"POST /account/2fa/backup-codes":                               {stmts: 8, locks: 4, loops: 0},
	"POST /account/signin (TOTP)":                                  {stmts: 2, locks: 0, loops: 0},
	"GET /account/signin/verify":                                   {stmts: 2, locks: 0, loops: 0},
	"POST /account/signin/verify":                                  {stmts: 3, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.createSession (TOTP)":           {stmts: 8, locks: 2, loops: 0},
	"POST /account/2fa/remove":                                     {stmts: 7, locks: 4, loops: 0},
	"POST /account/2fa/yubikey":                                    {stmts: 2, locks: 0, loops: 0},
	"POST /account/signout":                                        {stmts: 0, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.admin.getAccountInfo":                   {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.admin.getAccountInfos":                  {stmts: 1, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.admin.getInviteCodes":                   {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.admin.disableInviteCodes":              {stmts: 3, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.disableAccountInvites":           {stmts: 1, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.enableAccountInvites":            {stmts: 1, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.sendEmail":                       {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.admin.updateAccountEmail":              {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.updateAccountHandle":             {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.updateAccountPassword":           {stmts: 9, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.admin.deleteAccount":                   {stmts: 126, locks: 29, loops: 3}, // a transaction for each step, the first of each table for one row
	"POST /xrpc/com.atproto.server.createAppPassword":              {stmts: 2, locks: 1, loops: 0},
	"GET /xrpc/com.atproto.server.listAppPasswords":                {stmts: 2, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.server.revokeAppPassword":              {stmts: 6, locks: 1, loops: 0},
	"GET /xrpc/com.atproto.server.getAccountInviteCodes":           {stmts: 2, locks: 0, loops: 0},
	"GET /xrpc/com.atproto.temp.checkSignupQueue":                  {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.server.createSession":                  {stmts: 7, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.refreshSession":                 {stmts: 6, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.deleteSession":                  {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.createAccount":                  {stmts: 19, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.server.createAccount (invite)":         {stmts: 22, locks: 2, loops: 0},
	"POST /xrpc/com.atproto.server.createInviteCode":               {stmts: 3, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.createInviteCodes":              {stmts: 3, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.reserveSigningKey":              {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.reserveKemKey":                  {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/at.hailey.cocoon.createAgent":                      {stmts: 31, locks: 3, loops: 1},
	"POST /xrpc/com.atproto.server.requestEmailConfirmation":       {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.confirmEmail":                   {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.requestEmailUpdate":             {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.updateEmail":                    {stmts: 5, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.identity.requestPlcOperationSignature": {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.identity.signPlcOperation":             {stmts: 2, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.identity.submitPlcOperation":           {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.identity.updateHandle":                 {stmts: 8, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.requestPasswordReset":           {stmts: 5, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.resetPassword":                  {stmts: 10, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.deactivateAccount":              {stmts: 6, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.activateAccount":                {stmts: 13, locks: 1, loops: 0},
	"GET /xrpc/com.atproto.admin.getSubjectStatus":                 {stmts: 1, locks: 0, loops: 0},
	"POST /xrpc/com.atproto.admin.updateSubjectStatus":             {stmts: 11, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.requestAccountDelete":           {stmts: 4, locks: 1, loops: 0},
	"POST /xrpc/com.atproto.server.deleteAccount":                  {stmts: 164, locks: 41, loops: 3},
	"timer: event retention, hourly":                               {stmts: 4, locks: 1, loops: 0}, // reads the pages first, then a transaction that measures how long it has the lock
	"timer: OAuth tokens, hourly":                                  {stmts: 9, locks: 2, loops: 0}, // three queries for each 1000 sessions, a transaction for each step
	"timer: OAuth authorization requests, hourly":                  {stmts: 1, locks: 1, loops: 0},
	"timer: space notification retries, every 10s":                 {stmts: 2, locks: 0, loops: 0},
	"timer: spaces migration, every minute":                        {stmts: 2, locks: 0, loops: 0},
	"timer: a start, until it listens":                             {stmts: 344, locks: 7, loops: 3}, // most of them gorm's, which looks at every table
	"timer: unchecked repos, once":                                 {stmts: 11, locks: 2, loops: 0},
}
