package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/server"
)

var version = "dev"

const levelTrace = slog.Level(-8)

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

func levelForVerbosity(v int) slog.Level {
	switch {
	case v >= 2:
		return levelTrace
	case v == 1:
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

func main() {
	var configPath string
	var testDomain string
	var verbosity verbosityFlag

	fs := flag.NewFlagSet("pudns", flag.ExitOnError)
	fs.StringVar(&configPath, "config", "", "path to config file")
	fs.StringVar(&testDomain, "test", "", "resolve a single domain with the config and exit")
	fs.Var(&verbosity, "v", "increase log verbosity (-v debug, -vv trace)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s -config <path> [-v|-vv] [-test <domain>]\n", os.Args[0])
		fs.PrintDefaults()
	}

	_ = fs.Parse(expandVerboseFlags(os.Args[1:]))

	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected arguments: %v\n", fs.Args())
		fs.Usage()
		os.Exit(2)
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "error: -config is required")
		fs.Usage()
		os.Exit(1)
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: levelForVerbosity(int(verbosity)),
	})))

	slog.Info("pudns starting", "version", version)

	cfg, err := config.Load(configPath)
	if err != nil {
		slog.Error("config load failed", "err", err)
		os.Exit(1)
	}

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

	err = dns.ListenAndServe(cfg.Listen, "udp", s)
	if err != nil {
		slog.Error("dns server exited", "err", err)
		os.Exit(1)
	}
}
