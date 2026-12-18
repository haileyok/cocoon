//go:build unix

package yield

import "syscall"

func readFile(fd uintptr, b []byte) (int, error) { return syscall.Read(int(fd), b) }
