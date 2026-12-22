package server

import (
	"runtime"
	"testing"
	"time"
	"weak"
)

// The tests make thousands of servers, each with megabytes of caches. If
// something started with a server still runs when its test is over, they stay
// in memory, and CI runs out of it.
func TestServerIsFreedAfterItsTest(t *testing.T) {
	for name, use := range map[string]func(*testing.T) *Server{
		"started": func(t *testing.T) *Server { return newServerFromArgs(t, "test") },
		"signed with an account's key": func(t *testing.T) *Server {
			s, acct := localLexiconTestServer(t)
			putLocalLexicon(t, s, acct, "com.example.lexicon", "Original")
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			var server weak.Pointer[Server]
			t.Run("test", func(t *testing.T) { server = weak.Make(use(t)) })
			for range 200 {
				runtime.GC()
				if server.Value() == nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("something still holds the server")
		})
	}
}
