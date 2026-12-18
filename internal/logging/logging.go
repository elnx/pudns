package logging

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// LevelTrace enables per-packet diagnostics (enabled by -vv or log_level = "trace").
const LevelTrace = slog.Level(-8)

var background = context.Background()

func LevelForVerbosity(v int) slog.Level {
	switch {
	case v >= 2:
		return LevelTrace
	case v == 1:
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

// ParseLevel parses a configured log level. An empty value defaults to info.
func ParseLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "trace":
		return LevelTrace, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (want error, warn, info, debug or trace)", raw)
	}
}

// Enabled reports whether the default logger would emit records at level.
func Enabled(level slog.Level) bool {
	return slog.Default().Enabled(background, level)
}
