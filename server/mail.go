package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"time"

	"github.com/domodwyer/mailyak/v3"
)

// message is one mail. html is empty for a plain one.
type message struct {
	to, subject, text, html string
}

// sendsMail reports whether there is a mail server. Without one sendMail does
// nothing.
func (s *Server) sendsMail() bool { return s.smtpAddr != "" }

func (s *Server) sendWelcomeMail(email, handle string) error {
	return s.sendMail(message{
		to:      email,
		subject: "Welcome to " + s.config.Hostname,
		text:    fmt.Sprintf("Welcome to %s! Your handle is %s.", email, handle),
	})
}

func (s *Server) sendPasswordReset(email, handle, code string) error {
	return s.sendMail(message{
		to:      email,
		subject: "Password reset for " + s.config.Hostname,
		text:    fmt.Sprintf("Hello %s. Your password reset code is %s. This code will expire in fifteen minutes.", handle, code),
	})
}

func (s *Server) sendPlcTokenReset(email, handle, code string) error {
	return s.sendMail(message{
		to:      email,
		subject: "PLC token for " + s.config.Hostname,
		text:    fmt.Sprintf("Hello %s. Your PLC operation code is %s. This code will expire in fifteen minutes.", handle, code),
	})
}

func (s *Server) sendEmailUpdate(email, handle, code string) error {
	return s.sendMail(message{
		to:      email,
		subject: "Email update for " + s.config.Hostname,
		text:    fmt.Sprintf("Hello %s. Your email update code is %s. This code will expire in fifteen minutes.", handle, code),
	})
}

func (s *Server) sendEmailVerification(email, handle, code string) error {
	return s.sendMail(message{
		to:      email,
		subject: "Email verification for " + s.config.Hostname,
		text:    fmt.Sprintf("Hello %s. Your email verification code is %s. This code will expire in fifteen minutes.", handle, code),
	})
}

func (s *Server) sendTwoFactorCode(email, handle, code string) error {
	return s.sendMail(message{
		to:      email,
		subject: "2FA code for " + s.config.Hostname,
		text:    fmt.Sprintf("Hello %s. Your 2FA code is %s. This code will expire in ten minutes.", handle, code),
	})
}

// defaultSMTPTimeout bounds one message's whole SMTP conversation, from
// dialling to QUIT, so a server that stalls can't hold a request, or the reset
// mail queue's one sender, for good. mailyak dials and talks with no deadline
// of its own.
const defaultSMTPTimeout = 30 * time.Second

// sendMail delivers m as mailyak's STARTTLS sender would, but under one
// deadline for the whole exchange. As in the reference, each message has a
// connection of its own and waits for no other.
func (s *Server) sendMail(m message) error {
	if !s.sendsMail() {
		return nil
	}
	mail := mailyak.New(s.smtpAddr, nil) // builds the message; sends nothing
	mail.From(s.config.SmtpEmail)
	mail.FromName(s.config.SmtpName)
	mail.To(m.to)
	mail.Subject(m.subject)
	mail.Plain().Set(m.text)
	mail.HTML().Set(m.html)
	body, err := mail.MimeBuf()
	if err != nil {
		return err
	}

	timeout := s.smtpTimeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	deadline := time.Now().Add(timeout)
	host, _, err := net.SplitHostPort(s.smtpAddr)
	if err != nil {
		host = s.smtpAddr
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	dial := s.smtpDial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", s.smtpAddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}
	if s.smtpAuth != nil {
		if err := c.Auth(s.smtpAuth); err != nil {
			return err
		}
	}
	if err := c.Mail(s.config.SmtpEmail); err != nil {
		return err
	}
	if err := c.Rcpt(m.to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := body.WriteTo(w); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server has accepted the message; a failed QUIT doesn't unsend it.
	_ = c.Quit()
	return nil
}
