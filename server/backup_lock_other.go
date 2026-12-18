//go:build !unix

package server

import (
	"errors"
	"os"
)

// lockBackupDir can't lock a directory here, so the leftovers of killed backups stay.
func lockBackupDir(string) (*os.File, error) { return nil, errors.ErrUnsupported }
