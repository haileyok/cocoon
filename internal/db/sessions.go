package db

import "context"

// EndPasswordSessions ends every session an account has from signing in with a
// password. Run it in the transaction that makes the change it goes with, such
// as a new password or a takedown.
func (db *DB) EndPasswordSessions(ctx context.Context, did string) error {
	for _, query := range EndPasswordSessionsSQL {
		if err := db.Exec(ctx, query, nil, did).Error; err != nil {
			return err
		}
	}
	return nil
}

// EndPasswordSessionsSQL is EndPasswordSessions for code that runs its own
// statements. Each takes the account's DID. Sessions go first: a refresh locks
// its session's row, so once they are gone no more refresh tokens can appear.
// The last two tables belong to earlier versions; see models.Token.
var EndPasswordSessionsSQL = []string{
	"DELETE FROM sessions WHERE did = ?",
	"DELETE FROM session_refresh_tokens WHERE did = ?",
	"DELETE FROM tokens WHERE did = ?",
	"DELETE FROM refresh_tokens WHERE did = ?",
}
