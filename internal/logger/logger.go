// Package logger provides structured JSON runtime logging controlled by MCP_LOG_LEVEL.
package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type Level string

const (
	LevelSilent Level = "silent"
	LevelError  Level = "error"
	LevelInfo   Level = "info"
	LevelDebug  Level = "debug"
)

var levelOrder = map[Level]int{
	LevelSilent: 0,
	LevelError:  1,
	LevelInfo:   2,
	LevelDebug:  3,
}

var (
	mu     sync.Mutex
	outOut io.Writer = os.Stdout
	errOut io.Writer = os.Stderr
)

// SetWriters overrides output writers (for tests). Pass nil to restore defaults.
func SetWriters(stdout, stderr io.Writer) {
	mu.Lock()
	defer mu.Unlock()
	if stdout == nil {
		outOut = os.Stdout
	} else {
		outOut = stdout
	}
	if stderr == nil {
		errOut = os.Stderr
	} else {
		errOut = stderr
	}
}

func configuredLevel() Level {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("MCP_LOG_LEVEL")))
	switch Level(raw) {
	case LevelSilent, LevelError, LevelInfo, LevelDebug:
		return Level(raw)
	default:
		return LevelInfo
	}
}

func shouldLog(level Level) bool {
	return levelOrder[configuredLevel()] >= levelOrder[level]
}

// Log emits a single structured JSON log line to stdout (info/debug) or stderr (error).
func Log(level Level, event string, fields map[string]any) {
	if level == LevelSilent || !shouldLog(level) {
		return
	}

	payload := make(map[string]any, len(fields)+3)
	for k, v := range fields {
		if v == nil {
			continue
		}
		payload[k] = v
	}
	payload["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
	payload["level"] = string(level)
	payload["event"] = event

	line, err := json.Marshal(payload)
	if err != nil {
		return
	}

	mu.Lock()
	defer mu.Unlock()
	if level == LevelError {
		_, _ = fmt.Fprintln(errOut, string(line))
	} else {
		_, _ = fmt.Fprintln(outOut, string(line))
	}
}
