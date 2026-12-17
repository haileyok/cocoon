// Command confnet is the whole outside world of a conformance pair. The two
// servers under test run in a container whose only network is confnet, so both
// can run unmodified, with their SSRF protection on and real https names, and
// neither can reach anything on the internet.
//
// It provides:
//
//   - DNS on :53. Every name under .test resolves to one address, except a few
//     with special behaviour (see dns.go). Everything else is NXDOMAIN.
//   - HTTP on :80 and HTTPS on :443, with certificates from a throwaway CA.
//     Requests for a PDS's hostname, or a handle under it, are forwarded to
//     that PDS, as a reverse proxy in production would. plc.test is forwarded
//     to the PLC directory. Every other host is a programmable upstream that
//     records what it was sent and echoes it back.
//   - SMTP on :1025, keeping every message.
//   - A control API (see control.go) that the differ uses to program
//     responses and to read back captured requests and mail.
package main

import (
	"flag"
	"log"
	"strings"
)

func main() {
	addr := flag.String("ip", "1.2.3.4", "address that names under .test resolve to")
	control := flag.String("control", ":9000", "control API listen address")
	caPath := flag.String("ca", "ca.pem", "where to write the CA certificate")
	backends := flag.String("backends", "", "host=url pairs to forward to, comma separated")
	flag.Parse()

	fwd := map[string]string{}
	for _, kv := range strings.Split(*backends, ",") {
		if host, url, ok := strings.Cut(kv, "="); ok {
			fwd[host] = url
		}
	}

	w := newWorld(*addr, fwd)
	ca, err := newCA(*caPath)
	if err != nil {
		log.Fatal(err)
	}
	errs := make(chan error)
	go func() { errs <- w.serveDNS() }()
	go func() { errs <- w.serveHTTP(ca) }()
	go func() { errs <- w.serveSMTP(":1025") }()
	go func() { errs <- w.serveControl(*control) }()
	log.Fatal(<-errs)
}
