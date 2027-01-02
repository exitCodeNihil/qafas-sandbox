package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func TestACreatedSandboxHasTheStateTheWorkerReports(t *testing.T) {
	_, mux := newTestAPI(t)
	fake := newFakeHost(t, mux, "h1", []string{"vm"})
	fake.overrideCreateInfo(&events.SandboxInfo{State: "ready"})
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{})
	var created events.CreateSandboxResp
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if sb := getSandbox(t, mux, created.ID); sb.State != "ready" {
		t.Fatalf("state: %q", sb.State)
	}
	if list := doReq(mux, "GET", "/api/sandboxes?state=ready", testAdmin, nil).Body.String(); !strings.Contains(list, created.ID) {
		t.Fatalf("list: %s", list)
	}
}

func TestAnExecWithoutAnExitCodeReachesTheAPIUnchanged(t *testing.T) {
	_, mux := newTestAPI(t)
	now := freshEvent(1, events.ExecEnd, "h1", "sbx")
	now.PiSession, now.Data = "s", json.RawMessage(`{"exit":null,"duration_ms":5,"error":"the client left"}`)
	start := freshEvent(2, events.ProcessStart, "h1", "sbx")
	start.PiSession, start.Data = "s", json.RawMessage(`{"pid":7,"argv":["cc"]}`)
	exit := freshEvent(3, events.ProcessExit, "h1", "sbx")
	exit.PiSession, exit.Data = "s", json.RawMessage(`{"pid":7,"exit":null,"signal":"SIGKILL"}`)
	running := freshEvent(4, events.ProcessStart, "h1", "sbx")
	running.PiSession, running.Data = "s", json.RawMessage(`{"pid":8,"argv":["sleep"]}`)
	if rec := doReq(mux, "POST", "/api/events", testHost, []events.Event{now, start, exit, running}); rec.Code != http.StatusNoContent {
		t.Fatalf("ingest: %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/api/events?types=exec.end", "/api/sessions/s/events?types=exec.end"} {
		if body := doReq(mux, "GET", path, testAdmin, nil).Body.String(); !strings.Contains(body, `"exit":null`) || !strings.Contains(body, `"error":"the client left"`) {
			t.Fatalf("%s: %s", path, body)
		}
	}
	body := doReq(mux, "GET", "/api/sessions/s/processes", testAdmin, nil).Body.String()
	if !strings.Contains(body, `"exit":null,"signal":"SIGKILL"`) || strings.Count(body, `"exit":null`) != 2 || strings.Contains(body, `"exit":0`) {
		t.Fatalf("processes: %s", body)
	}
}
