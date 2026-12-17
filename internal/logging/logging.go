package logging

import (
	"context"
	"log/slog"
)

// LevelTrace enables per-packet diagnostics (enabled by -vv).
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

// Enabled reports whether the default logger would emit records at level.
func Enabled(level slog.Level) bool {
	return slog.Default().Enabled(background, level)
}
