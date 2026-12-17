package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

func TestCLIProcess(t *testing.T) {
	if os.Getenv("COCOON_TEST_CLI_PROCESS") != "1" {
		return
	}
	Version = "test-release" // Use embedded templates in the isolated directory.
	os.Args = append([]string{"cocoon"}, os.Args[3:]...)
	main()
}

func TestCLILifecycle(t *testing.T) {
	for _, mode := range []string{"sigterm", "sigint", "bind-failure"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			rotation, err := atcrypto.GenerateK256()
			if err != nil {
				t.Fatal(err)
			}
			private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key, err := jwk.FromRaw(private)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(key)
			if err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{"rotation": rotation.Bytes(), "jwk": encoded} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			addr := listener.Addr().String()
			if mode != "bind-failure" {
				listener.Close()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIProcess$", "--",
				"--addr", addr, "--db-name", filepath.Join(dir, "test.db"), "--db-type", "sqlite",
				"--did", "did:web:pds.test", "--hostname", "pds.test", "--contact-email", "admin@pds.test",
				"--admin-password", "synthetic-admin-password", "--session-secret", "synthetic-session-secret",
				"--rotation-key-path", filepath.Join(dir, "rotation"), "--jwk-path", filepath.Join(dir, "jwk"),
				"--spaces-migration", "disabled", "--metrics-listen-address", "", "run")
			cmd.Dir = dir
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "COCOON_") && !strings.HasPrefix(entry, "DATABASE_URL=") {
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "COCOON_TEST_CLI_PROCESS=1")
			output, err := os.Create(filepath.Join(dir, "output"))
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()
			cmd.Stdout, cmd.Stderr = output, output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			if mode != "bind-failure" {
				// Wait for the process to say it listens. Dialing addr is not
				// enough: another process can take the port first, and then the
				// signal arrives before anything handles it.
				for {
					logs, err := os.ReadFile(output.Name())
					if err != nil {
						t.Fatal(err)
					}
					if strings.Contains(string(logs), "listening for HTTP") {
						break
					}
					select {
					case err := <-done:
						logs, _ := os.ReadFile(output.Name())
						t.Fatalf("CLI exited before listening: %v\n%s", err, logs)
					case <-time.After(10 * time.Millisecond):
					}
				}
				signal := syscall.SIGTERM
				if mode == "sigint" {
					signal = syscall.SIGINT
				}
				if err := cmd.Process.Signal(signal); err != nil {
					t.Fatal(err)
				}
			}
			err = <-done
			logs, _ := os.ReadFile(output.Name())
			if mode == "bind-failure" {
				if err == nil || !strings.Contains(string(logs), "address already in use") {
					t.Fatalf("bind failure must exit unsuccessfully: %v\n%s", err, logs)
				}
			} else if err != nil || !strings.Contains(string(logs), "shut down") {
				t.Fatalf("signal must gracefully stop CLI: %v\n%s", err, logs)
			}
		})
	}
}
