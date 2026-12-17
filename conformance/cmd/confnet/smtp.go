package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// serveSMTP accepts all mail and keeps it. Just enough of RFC 5321 for
// nodemailer and net/smtp.
func (w *world) serveSMTP(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go w.smtpSession(c)
	}
}

func (w *world) smtpSession(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(c)
	say := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	angle := func(s string) string {
		if i, j := strings.IndexByte(s, '<'), strings.IndexByte(s, '>'); i >= 0 && j > i {
			return s[i+1 : j]
		}
		return s
	}
	var m Mail
	say("220 confnet ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch verb := strings.ToUpper(line); {
		case strings.HasPrefix(verb, "EHLO"):
			say("250-confnet")
			say("250-8BITMIME")
			say("250 AUTH PLAIN LOGIN")
		case strings.HasPrefix(verb, "HELO"):
			say("250 confnet")
		case strings.HasPrefix(verb, "AUTH"):
			say("235 ok")
		case strings.HasPrefix(verb, "MAIL FROM"):
			m = Mail{From: angle(line)}
			say("250 ok")
		case strings.HasPrefix(verb, "RCPT TO"):
			m.To = append(m.To, angle(line))
			say("250 ok")
		case verb == "DATA":
			say("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.Data, m.At = b.String(), time.Now().UTC()
			w.mu.Lock()
			w.mails = append(w.mails, m)
			w.mu.Unlock()
			say("250 queued")
		case verb == "QUIT":
			say("221 bye")
			return
		case verb == "RSET", verb == "NOOP":
			say("250 ok")
		default:
			log.Printf("smtp: unexpected %q", line)
			say("502 not implemented")
		}
	}
}
