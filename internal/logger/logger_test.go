package logger

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestLogLevelsAndStreams(t *testing.T) {
	var out, errs bytes.Buffer
	SetWriters(&out, &errs)
	t.Cleanup(func() { SetWriters(nil, nil) })
	t.Setenv("MCP_LOG_LEVEL", "INFO")
	Log(LevelDebug, "debug", nil)
	Log(LevelInfo, "started", map[string]any{"requestId": "id", "optional": nil})
	Log(LevelError, "failed", nil)
	var fields map[string]any
	if err := json.Unmarshal(out.Bytes(), &fields); err != nil || fields["event"] != "started" || fields["requestId"] != "id" || fields["level"] != "info" {
		t.Fatalf("unexpected stdout: %s", out.String())
	}
	if _, present := fields["optional"]; present {
		t.Fatal("nil field in log entry")
	}
	if err := json.Unmarshal(errs.Bytes(), &fields); err != nil || fields["event"] != "failed" || fields["level"] != "error" {
		t.Fatalf("unexpected stderr: %s", errs.String())
	}
	out.Reset()
	errs.Reset()
	t.Setenv("MCP_LOG_LEVEL", "silent")
	Log(LevelError, "failed", nil)
	Log(LevelInfo, "started", nil)
	if out.Len()+errs.Len() != 0 {
		t.Fatal("silent mode wrote a log entry")
	}
}
