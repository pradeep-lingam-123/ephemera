// tlscheck proves a server negotiates the hybrid post-quantum TLS group.
//
// It offers X25519MLKEM768 and nothing else, so a completed handshake means
// the server selected it. A server without the hybrid group must fail.
//
//	go run deploy/tlscheck/main.go chat.example.org:443
//	go run deploy/tlscheck/main.go -ca root.crt localhost:443   (local CA)
//
// Standard library only (Go 1.24 or later).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	caFile := flag.String("ca", "", "PEM root to trust instead of the system pool")
	classical := flag.Bool("classical", false, "offer X25519 only (expects the fallback to work)")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: tlscheck [-ca root.pem] [-classical] host:port")
		os.Exit(2)
	}
	addr := flag.Arg(0)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		fail(err)
	}

	cfg := &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	want := "X25519MLKEM768"
	if *classical {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		want = "X25519"
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fail(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			fail(fmt.Errorf("no certificates in %s", *caFile))
		}
		cfg.RootCAs = pool
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		fail(fmt.Errorf("handshake offering only %s failed: %w", want, err))
	}
	defer conn.Close()
	st := conn.ConnectionState()
	fmt.Printf("ok: %s negotiated %s with %s, certificate for %v\n",
		addr, tls.VersionName(st.Version), want, st.PeerCertificates[0].DNSNames)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "FAIL:", err)
	os.Exit(1)
}
