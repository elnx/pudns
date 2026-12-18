package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	pudns "github.com/elnx/pudns"
	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/server"
)

var version = "dev"

type verbosityFlag int

func (v *verbosityFlag) String() string {
	return strconv.Itoa(int(*v))
}

func (v *verbosityFlag) Set(string) error {
	*v++
	return nil
}

func (v *verbosityFlag) IsBoolFlag() bool {
	return true
}

// expandVerboseFlags rewrites clustered flags such as -vv into repeated -v
// flags because the standard flag package does not support clustering.
func expandVerboseFlags(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if len(arg) > 2 && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			rest := arg[1:]
			if strings.Trim(rest, "v") == "" {
				for range rest {
					out = append(out, "-v")
				}
				continue
			}
		}
		out = append(out, arg)
	}
	return out
}

func resolveLogLevel(configLevel string, verbosity int) (slog.Level, error) {
	if verbosity > 0 {
		return logging.LevelForVerbosity(verbosity), nil
	}
	return logging.ParseLevel(configLevel)
}

func newLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		content, err := pudns.DefaultConfig()
		if err != nil {
			return nil, fmt.Errorf("embedded default config: %w", err)
		}
		return config.Parse(content, "conf/default.hcl")
	}
	return config.Load(path)
}

func main() {
	var configPath string
	var testDomain string
	var verbosity verbosityFlag

	fs := flag.NewFlagSet("pudns", flag.ExitOnError)
	fs.StringVar(&configPath, "config", "", "path to config file (default: embedded conf/default.hcl)")
	fs.StringVar(&testDomain, "test", "", "resolve a single domain with the config and exit")
	fs.Var(&verbosity, "v", "increase log verbosity (-v debug, -vv trace)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-config <path>] [-v|-vv] [-test <domain>]\n", os.Args[0])
		fs.PrintDefaults()
	}

	_ = fs.Parse(expandVerboseFlags(os.Args[1:]))

	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected arguments: %v\n", fs.Args())
		fs.Usage()
		os.Exit(2)
	}
	initialLevel := slog.LevelInfo
	if verbosity > 0 {
		initialLevel = logging.LevelForVerbosity(int(verbosity))
	}
	slog.SetDefault(newLogger(initialLevel))

	cfg, err := loadConfig(configPath)
	if err != nil {
		slog.Error("config load failed", "err", err)
		os.Exit(1)
	}

	level, err := resolveLogLevel(cfg.LogLevel, int(verbosity))
	if err != nil {
		slog.Error("invalid log level", "err", err)
		os.Exit(1)
	}
	if level != initialLevel {
		slog.SetDefault(newLogger(level))
	}

	slog.Info("pudns starting", "version", version)

	if testDomain != "" {
		if err := runTest(cfg, testDomain); err != nil {
			slog.Error("test failed", "domain", testDomain, "err", err)
			os.Exit(1)
		}
		return
	}

	s, err := server.New(cfg)
	if err != nil {
		slog.Error("server new failed", "err", err)
		os.Exit(1)
	}

	err = serveUDP(cfg.ListenAddresses(), s)
	if err != nil {
		slog.Error("dns server exited", "err", err)
		os.Exit(1)
	}
}

// serveUDP starts one UDP DNS listener per configured address and blocks
// until any listener exits. If any listener fails to start, all remaining
// listeners are shut down and the error is returned.
func serveUDP(addrs []string, handler dns.Handler) error {
	if len(addrs) == 0 {
		addrs = []string{"[::]:53"}
	}

	var servers []*dns.Server
	errCh := make(chan error, len(addrs)+1)
	shutdown := func() {
		for _, srv := range servers {
			_ = srv.Shutdown()
		}
	}

	for _, addr := range addrs {
		srv := &dns.Server{Addr: addr, Net: "udp", Handler: handler}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		servers = append(servers, srv)

		go func(addr string, srv *dns.Server) {
			err := srv.ListenAndServe()
			if err == nil {
				err = fmt.Errorf("server stopped")
			}
			errCh <- fmt.Errorf("listen %s: %w", addr, err)
		}(addr, srv)

		select {
		case <-ready:
		case err := <-errCh:
			shutdown()
			return err
		}
	}

	err := <-errCh
	shutdown()
	return err
}
