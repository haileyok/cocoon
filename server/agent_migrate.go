package server

import (
	"gorm.io/gorm"
)

// markAgentRepos sets the Agent column on accounts created as agents before
// the column existed, which were marked only by their placeholder email. The
// domain is reserved and agents can't change their email, so this only ever
// matches agents; once they are marked it finds nothing to do.
func markAgentRepos(db *gorm.DB) error {
	return db.Exec("UPDATE repos SET agent = ? WHERE agent = ? AND lower(email) LIKE ?", true, false, "%@"+agentEmailDomain).Error
}
