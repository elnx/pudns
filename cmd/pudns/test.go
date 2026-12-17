package main

import (
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/server"
)

func runTest(cfg *config.Config, domain string) error {
	name := dns.Fqdn(domain)
	if _, ok := dns.IsDomainName(name); !ok {
		return fmt.Errorf("invalid domain name: %s", domain)
	}

	s, err := server.New(cfg)
	if err != nil {
		return err
	}

	// Start a real UDP listener on an ephemeral loopback port so the test
	// query follows the normal DNS server request path.
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer pc.Close()

	started := make(chan struct{})
	serveErr := make(chan error, 1)
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           s,
		NotifyStartedFunc: func() { close(started) },
	}
	go func() {
		serveErr <- srv.ActivateAndServe()
	}()

	select {
	case <-started:
	case serr := <-serveErr:
		return fmt.Errorf("start test server: %w", serr)
	}

	addr := pc.LocalAddr().String()
	slog.Debug("test server listening", "addr", addr)

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	m, _, err := client.Exchange(q, addr)
	_ = srv.Shutdown()
	if err != nil {
		return err
	}

	fmt.Print(m.String())
	if m.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("resolution failed with rcode %s", dns.RcodeToString[m.Rcode])
	}
	return nil
}
