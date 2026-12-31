package trace

import (
	"testing"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func TestAnExecThatDidNotFinishIsNotExitZero(t *testing.T) {
	spans := BuildSpans("s", []events.Event{
		ev("01A", "2026-09-08T10:00:00.000Z", "sbx", "cut", events.ExecStart, map[string]any{"cmd": "make"}),
		ev("01B", "2026-09-08T10:00:00.100Z", "sbx", "cut", events.ProcessStart, map[string]any{"pid": 7, "exe": "cc", "root_pid": 7}),
		ev("01C", "2026-09-08T10:00:00.200Z", "sbx", "cut", events.ProcessExit, map[string]any{"pid": 7, "exit": nil, "signal": "SIGKILL"}),
		ev("01D", "2026-09-08T10:00:00.300Z", "sbx", "cut", events.ExecEnd, map[string]any{"exit": nil, "duration_ms": 300, "error": "out of memory"}),
	})
	seen := 0
	for _, sp := range spans {
		attrs := map[string]string{}
		for _, a := range sp.Attributes {
			if a.Value.StringValue != nil {
				attrs[a.Key] = *a.Value.StringValue
			} else if a.Value.IntValue != nil {
				attrs[a.Key] = *a.Value.IntValue
			}
		}
		if _, ok := attrs["sbx.exit"]; ok {
			t.Fatalf("%s has an exit code: %v", sp.Name, attrs)
		}
		switch sp.Name {
		case "make":
			seen++
			if attrs["sbx.error"] != "out of memory" || sp.Status == nil || sp.Status.Code != 2 {
				t.Fatalf("exec span: %v %+v", attrs, sp.Status)
			}
		case "cc":
			seen++
			if attrs["sbx.signal"] != "SIGKILL" {
				t.Fatalf("process span: %v", attrs)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("spans: %+v", spans)
	}
}
