package upstream

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func newTestCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"test.local"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startDoTTestResponder(t *testing.T, cert tls.Certificate) (addr string, accepts, queries *atomic.Int64, resumes <-chan bool) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	accepts = new(atomic.Int64)
	queries = new(atomic.Int64)
	resumeCh := make(chan bool, 8)
	acceptDone := make(chan struct{})
	var handlers sync.WaitGroup

	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			handlers.Add(1)
			go func(tc *tls.Conn) {
				defer handlers.Done()
				defer tc.Close()
				if err := tc.Handshake(); err != nil {
					return
				}
				resumeCh <- tc.ConnectionState().DidResume
				co := &dns.Conn{Conn: tc}
				for {
					req, err := co.ReadMsg()
					if err != nil {
						return
					}
					queries.Add(1)
					resp := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
					if err := co.WriteMsg(resp); err != nil {
						return
					}
				}
			}(conn.(*tls.Conn))
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		handlers.Wait()
	})
	return ln.Addr().String(), accepts, queries, resumeCh
}

func recvBool(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TLS handshake result")
		return false
	}
}

func TestDoTConnectionReuseAndResumption(t *testing.T) {
	cert, pool := newTestCertificate(t)
	addr, accepts, queries, resumes := startDoTTestResponder(t, cert)

	up, err := NewDoTClient(&Config{
		Name: "dot-reuse",
		Type: "dot",
		Addr: addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	if c.c.TLSConfig.ClientSessionCache == nil {
		t.Fatal("DoT TLS config missing ClientSessionCache")
	}
	c.c.TLSConfig.ServerName = "test.local"
	c.c.TLSConfig.RootCAs = pool
	defer c.Close()

	for range 2 {
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answer))
		}
	}
	if accepted := accepts.Load(); accepted != 1 {
		t.Fatalf("DoT accepts = %d, want 1 reused TLS connection", accepted)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("DoT queries = %d, want 2", got)
	}
	if recvBool(t, resumes) {
		t.Fatal("first TLS handshake should not resume a session")
	}

	// Close idle pooled connections to force a reconnect; the session cache
	// should resume the previous TLS session.
	c.Close()
	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("answers after reconnect = %d, want 1", len(m.Answer))
	}
	if accepted := accepts.Load(); accepted != 2 {
		t.Fatalf("DoT accepts after reconnect = %d, want 2", accepted)
	}
	if got := queries.Load(); got != 3 {
		t.Fatalf("DoT queries after reconnect = %d, want 3", got)
	}
	if !recvBool(t, resumes) {
		t.Fatal("reconnect did not resume TLS session")
	}
}
