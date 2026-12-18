package server

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// The tests ask nobody outside of this machine: there is no name that can be looked up.
// Some of them have a server without a PLC directory of its own, which would ask the
// real one.
func init() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go answerNoSuchName(server)
		return client, nil
	}
}

// answerNoSuchName answers each question that comes over c as DNS does over TCP.
func answerNoSuchName(c net.Conn) {
	defer c.Close()
	for {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, msg); err != nil || len(msg) < 12 {
			return
		}
		end := 12 // of the question: its name, type and class
		for end < len(msg) && msg[end] != 0 {
			end += 1 + int(msg[end])
		}
		if end += 5; end > len(msg) {
			return
		}
		msg = msg[:end]
		msg[2], msg[3] = 0x81, 0x83               // an answer: no such name
		copy(msg[6:12], []byte{0, 0, 0, 0, 0, 0}) // with nothing but the question
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(end)), msg...)); err != nil {
			return
		}
	}
}

func TestNoNameCanBeLookedUp(t *testing.T) {
	start := time.Now()
	for _, look := range []func(string) error{
		func(name string) error { _, err := net.DefaultResolver.LookupTXT(t.Context(), name); return err },
		func(name string) error { _, err := net.DefaultResolver.LookupHost(t.Context(), name); return err },
	} {
		var dns *net.DNSError
		if err := look("plc.directory"); !errors.As(err, &dns) || !dns.IsNotFound {
			t.Errorf("got %v", err)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}
