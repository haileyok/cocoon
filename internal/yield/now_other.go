//go:build !unix

package yield

import "runtime"

// Now lets all goroutines go on that can. Those whose requests have just arrived may wait
// for up to 10 ms: Go doesn't wait for a pipe here as it does for a connection, see now_unix.go.
func Now() { runtime.Gosched() }
