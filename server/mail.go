package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"time"
)

func (s *Server) sendWelcomeMail(email, handle string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("Welcome to " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Welcome to %s! Your handle is %s.", email, handle))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

func (s *Server) sendPasswordReset(email, handle, code string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("Password reset for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your password reset code is %s. This code will expire in fifteen minutes.", handle, code))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

func (s *Server) sendPlcTokenReset(email, handle, code string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("PLC token for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your PLC operation code is %s. This code will expire in fifteen minutes.", handle, code))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

func (s *Server) sendEmailUpdate(email, handle, code string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("Email update for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your email update code is %s. This code will expire in fifteen minutes.", handle, code))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

func (s *Server) sendEmailVerification(email, handle, code string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("Email verification for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your email verification code is %s. This code will expire in fifteen minutes.", handle, code))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

func (s *Server) sendTwoFactorCode(email, handle, code string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("2FA code for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your 2FA code is %s. This code will expire in ten minutes.", handle, code))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}

// defaultSMTPTimeout bounds one message's whole SMTP conversation, from
// dialling to QUIT, so a server that stalls can't hold mailLk, and the reset
// mail queue's one sender, for good. mailyak dials and talks with no deadline
// of its own.
const defaultSMTPTimeout = 30 * time.Second

// sendMail delivers s.mail, already addressed to to, as mailyak's STARTTLS
// sender would, but under one deadline for the whole exchange. Callers hold
// mailLk.
func (s *Server) sendMail(to string) error {
	if s.smtpAddr == "" {
		return errors.New("smtp is not configured")
	}
	timeout := s.smtpTimeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	deadline := time.Now().Add(timeout)
	body, err := s.mail.MimeBuf()
	if err != nil {
		return err
	}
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
	if err := c.Rcpt(to); err != nil {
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
