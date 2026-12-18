//go:build !unix

package yield

import "syscall"

// Go doesn't wait for pipes here, so it never comes to this.
func readFile(uintptr, []byte) (int, error) { return 0, syscall.EINVAL }
