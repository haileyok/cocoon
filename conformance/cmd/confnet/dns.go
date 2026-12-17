package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Names with special behaviour, in every zone. Labels may precede them, so a
// scenario can use a fresh name each time (a1.refused.zz) and dodge resolver
// caches.
const (
	nxdomain = ".nx"       // NXDOMAIN for everything
	servfail = ".servfail" // SERVFAIL for everything
	refused  = ".refused"  // resolves to an address nothing listens on
	private  = ".private"  // resolves to a private address (SSRF)
	loopback = ".loopback" // resolves to 127.0.0.1 (SSRF)
	badTLS   = ".badtls"   // presents a certificate for another name
)

// cutZone splits name into the labels before its zone, with a leading dot,
// and reports whether it is in one of confnet's zones.
func (w *world) cutZone(name string) (string, bool) {
	for _, z := range w.zones {
		if rest, ok := strings.CutSuffix("."+name, "."+z); ok {
			return rest, true
		}
	}
	return "", false
}

func (w *world) serveDNS() error {
	pc, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", ":53")
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var n uint16
					if binary.Read(c, binary.BigEndian, &n) != nil {
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					out := w.answerDNS(buf)
					if out == nil {
						return
					}
					_ = binary.Write(c, binary.BigEndian, uint16(len(out)))
					_, _ = c.Write(out)
				}
			}()
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if out := w.answerDNS(buf[:n]); out != nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}

func (w *world) answerDNS(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	rh := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 0}
	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: h.ID, Response: true, Authoritative: true,
			RecursionDesired: h.RecursionDesired, RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{question},
	}
	local, ours := w.cutZone(name)
	has := func(suffix string) bool { return strings.HasSuffix(local, suffix) }
	txts, hasTXT := w.txt(name)
	switch {
	case !ours:
		out.RCode = dnsmessage.RCodeNameError
		log.Printf("dns: %s %s is outside every zone: NXDOMAIN", question.Type, name)
	case has(nxdomain):
		out.RCode = dnsmessage.RCodeNameError
	case has(servfail):
		out.RCode = dnsmessage.RCodeServerFailure
	case question.Type == dnsmessage.TypeA:
		ip := w.ip
		switch {
		case has(refused):
			ip = netip.MustParseAddr("1.2.3.5")
		case has(private):
			ip = netip.MustParseAddr("10.0.0.1")
		case has(loopback):
			ip = netip.MustParseAddr("127.0.0.1")
		}
		rh.Type = dnsmessage.TypeA
		out.Answers = append(out.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: ip.As4()}})
	case question.Type == dnsmessage.TypeTXT && hasTXT:
		rh.Type = dnsmessage.TypeTXT
		for _, t := range txts {
			out.Answers = append(out.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.TXTResource{TXT: []string{t}}})
		}
	case question.Type == dnsmessage.TypeTXT:
		// As a real zone would: the name has no such record.
		out.RCode = dnsmessage.RCodeNameError
	}
	b, err := out.Pack()
	if err != nil {
		log.Printf("dns: pack: %v", err)
		return nil
	}
	return b
}
