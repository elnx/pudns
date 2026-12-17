package logging

import "log/slog"

// LevelTrace enables per-packet diagnostics (enabled by -vv).
const LevelTrace = slog.Level(-8)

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
