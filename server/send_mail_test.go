package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSMTP is a plain-text SMTP server that records one session. With
// dropQuit it closes the connection instead of answering QUIT.
type fakeSMTP struct {
	addr string
	mu   sync.Mutex
	cmds []string
	data string
	done chan struct{}
}

func startFakeSMTP(t *testing.T, dropQuit bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String(), done: make(chan struct{})}
	go func() {
		defer close(f.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		r := bufio.NewReader(conn)
		say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
		say("220 fake ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			f.mu.Lock()
			f.cmds = append(f.cmds, line)
			f.mu.Unlock()
			verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
			switch verb {
			case "EHLO":
				say("250-fake")
				say("250 AUTH PLAIN")
			case "AUTH":
				say("235 ok")
			case "MAIL", "RCPT":
				say("250 ok")
			case "DATA":
				say("354 go on")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				f.mu.Lock()
				f.data = b.String()
				f.mu.Unlock()
				say("250 queued")
			case "QUIT":
				if dropQuit {
					return
				}
				say("221 bye")
				return
			default:
				say("502 no")
			}
		}
	}()
	return f
}

func smtpTestServer(t *testing.T, addr string) *Server {
	t.Helper()
	s := newTestServer(t)
	s.config.SmtpEmail = "pds@test.invalid"
	auth := smtp.PlainAuth("", "user", "secret", "127.0.0.1")
	s.smtpAddr = addr
	s.smtpAuth = auth
	s.smtpTimeout = 5 * time.Second
	return s
}

// sendMail speaks SMTP as mailyak did: AUTH, MAIL, RCPT, then DATA with the
// message mailyak builds.
func TestSendMailDelivers(t *testing.T) {
	f := startFakeSMTP(t, false)
	s := smtpTestServer(t, f.addr)
	if err := s.sendPasswordReset("victim@test.invalid", "victim.test", "AAAAA-BBBBB"); err != nil {
		t.Fatal(err)
	}
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	want := []string{"EHLO", "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00user\x00secret")), "MAIL FROM:<pds@test.invalid>", "RCPT TO:<victim@test.invalid>", "DATA", "QUIT"}
	if len(f.cmds) != len(want) {
		t.Fatalf("commands %q, want %q", f.cmds, want)
	}
	for i, w := range want {
		if !strings.HasPrefix(f.cmds[i], w) {
			t.Fatalf("command %d: %q, want %q", i, f.cmds[i], w)
		}
	}
	for _, part := range []string{"To: victim@test.invalid", "Subject: Password reset for " + testHostname, "AAAAA-BBBBB"} {
		if !strings.Contains(f.data, part) {
			t.Fatalf("message lacks %q:\n%s", part, f.data)
		}
	}
}

// Once the server has accepted the message, a failed QUIT is not a failure
// to send.
func TestSendMailIgnoresQuitAfterAcceptance(t *testing.T) {
	f := startFakeSMTP(t, true)
	s := smtpTestServer(t, f.addr)
	if err := s.sendPasswordReset("victim@test.invalid", "victim.test", "AAAAA-BBBBB"); err != nil {
		t.Fatalf("accepted message reported as failed: %v", err)
	}
}

// One deadline covers dialling and the conversation, so a slow dial leaves
// less time for the rest rather than adding to it.
func TestSendMailDeadlineCoversDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() }) // accept, then say nothing
		}
	}()
	s := smtpTestServer(t, ln.Addr().String())
	const timeout, dialDelay = 400 * time.Millisecond, 300 * time.Millisecond
	s.smtpTimeout = timeout
	s.smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		time.Sleep(dialDelay)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	start := time.Now()
	if err := s.sendPasswordReset("victim@test.invalid", "victim.test", "AAAAA-BBBBB"); err == nil {
		t.Fatal("a silent server accepted the mail")
	}
	if elapsed := time.Since(start); elapsed > timeout+150*time.Millisecond {
		t.Fatalf("send took %v with a %v timeout", elapsed, timeout)
	}
}

// A mail that the server is slow to take delays no other. They shared one
// message object, and so waited for each other.
func TestSlowMailDelaysNoOther(t *testing.T) {
	f := startFakeSMTP(t, false)
	s := smtpTestServer(t, f.addr)
	stalled, release, slow := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var dials atomic.Int32
	s.smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			close(stalled)
			<-release
			return nil, errors.New("gave up")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	go func() { slow <- s.sendOperatorMail("slow@test.invalid", "For slow", "<p>only for slow</p>") }()
	<-stalled

	sent := make(chan error, 1)
	go func() { sent <- s.sendEmailUpdate("quick@test.invalid", "quick.test", "AAAAA-BBBBB") }()
	select {
	case err := <-sent:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the second mail waits for the first")
	}
	close(release)
	if err := <-slow; err == nil {
		t.Error("the first mail was sent without a connection")
	}
	if t.Failed() {
		return
	}
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(f.data, "To: quick@test.invalid") || !strings.Contains(f.data, "AAAAA-BBBBB") || strings.Contains(f.data, "slow") || strings.Contains(f.data, "text/html") {
		t.Errorf("the second mail:\n%s", f.data)
	}
}
