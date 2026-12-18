//go:build !linux

package db

import (
	"errors"
	"os"
)

const canPreload = false

func askFor(*os.File) func(at, n int64)                       { return nil }
func readerOf(*os.File) func(p []byte, at int64) (int, error) { return nil }

func memoryRoom(string) (int64, error) { return 0, errors.ErrUnsupported }
