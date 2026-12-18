//go:build !linux

package server

import "os"

// fileSpace isn't known here.
func fileSpace(*os.File) (free int64, inMemory, ok bool) { return 0, false, false }
