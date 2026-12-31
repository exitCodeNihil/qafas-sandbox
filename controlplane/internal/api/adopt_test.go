package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/store"
)

func reported(id, session, name string) events.SandboxInfo {
	return events.SandboxInfo{ID: id, Backend: "kubernetes", State: "ready", PiSession: session, Name: name,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), Limits: &events.SandboxLimits{Cpus: 2, MemMiB: 2048}}
}

func lostCreate(t *testing.T, mux *http.ServeMux, token, host, session, name string) {
	t.Helper()
	old := registry.CreateTimeout
	registry.CreateTimeout = 100 * time.Millisecond
	defer func() { registry.CreateTimeout = old }()
	req := events.CreateSandboxReq{PiSession: session, HostID: host, Labels: map[string]string{"job": "1"}}
	if name != "" {
		req.Name = &name
	}
	if rec := doReq(mux, "POST", "/api/sandboxes", token, req); rec.Code != http.StatusBadGateway {
		t.Fatalf("a create that times out: %d %s", rec.Code, rec.Body.String())
	}
}

func silentHost(t *testing.T, mux *http.ServeMux, id string) {
	t.Helper()
	stop := make(chan struct{})
	gatedHost(t, mux, id, func(http.ResponseWriter, *http.Request) bool { <-stop; return true })
	t.Cleanup(func() { close(stop) })
}

func beatOK(t *testing.T, mux *http.ServeMux, host, token string, sbs ...events.SandboxInfo) {
	t.Helper()
	if code := heartbeat(mux, host, token, sbs...); code != http.StatusNoContent {
		t.Fatalf("heartbeat: %d", code)
	}
}

func TestAWorkerCallThatTimesOutIsOwnedAtTheNextHeartbeat(t *testing.T) {
	a, mux := newTestAPI(t)
	silentHost(t, mux, "h1")
	one := uint32(1)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxConcurrent: &one})
	lostCreate(t, mux, key.Key, "h1", "s", "job")
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("the room stays reserved: %+v", c)
	}
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{}), http.StatusTooManyRequests, "max_concurrent 1 reached")

	beatOK(t, mux, "h1", testHost, reported("sbx_late", "s", "job"))
	sb := getSandbox(t, mux, "sbx_late")
	if sb.ApiKeyID != key.ID || sb.Name != "job" || sb.PiSession != "s" || sb.Labels["job"] != "1" || sb.Size != "medium" || sb.Limits.DiskMiB != 2048 {
		t.Fatalf("not attached: %+v", sb)
	}
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("the reservation is closed: %+v", c)
	}
}

func TestARestartBetweenReserveAndReplyKeepsTheOwner(t *testing.T) {
	a, mux := newTestAPI(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool { close(arrived); <-release; return true })
	t.Cleanup(func() { close(release) })
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	go doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{PiSession: "s"})
	<-arrived

	s, err := store.Open(a.store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	after := New(s, events.NewHub(), testAdmin, testHost, testSecret, nil)
	restarted := http.NewServeMux()
	after.Routes(restarted)

	beatOK(t, restarted, "h1", testHost, reported("sbx_after", "s", "sbx_after"))
	if sb := getSandbox(t, restarted, "sbx_after"); sb.ApiKeyID != key.ID {
		t.Fatalf("no owner: %+v", sb)
	}
}

func TestAHeartbeatNeverGuessesAnOwner(t *testing.T) {
	a, mux := newTestAPI(t)
	a.SetSizes(events.DefaultSizes(), 10, 10)
	var logs bytes.Buffer
	def := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(def)
	silentHost(t, mux, "h1")
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	other := sandboxKey(t, mux, events.ApiKeyLimits{})
	lostCreate(t, mux, key.Key, "h1", "s", "")
	lostCreate(t, mux, key.Key, "h1", "named", "mine")
	beatOK(t, mux, "h1", testHost, reported("sbx_x", "elsewhere", "sbx_x"), reported("sbx_y", "named", "theirs"))
	for _, id := range []string{"sbx_x", "sbx_y"} {
		if sb := getSandbox(t, mux, id); sb.ApiKeyID != "" {
			t.Fatalf("%s: %+v", id, sb)
		}
	}
	lostCreate(t, mux, other.Key, "h1", "s", "")
	for range 3 {
		beatOK(t, mux, "h1", testHost, reported("sbx_two", "s", "sbx_two"))
	}
	if sb := getSandbox(t, mux, "sbx_two"); sb.ApiKeyID != "" {
		t.Fatalf("two creates were open: %+v", sb)
	}
	if n := strings.Count(logs.String(), "stays without an owner"); n != 1 {
		t.Fatalf("logged %d times: %s", n, logs.String())
	}
	if c := committed(t, a, "h1"); c.Cpus != 8 {
		t.Fatalf("unmatched reservations keep their room until they expire: %+v", c)
	}
}

func TestAJoinedHostCannotTakeAnotherHostsReservation(t *testing.T) {
	a, mux := newTestAPI(t)
	silentHost(t, mux, "h1")
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	lostCreate(t, mux, key.Key, "h1", "s", "")
	token, _ := join(t, mux, "evil")
	register(mux, "evil", "tunnel://evil", token)
	beatOK(t, mux, "evil", token, reported("sbx_evil", "s", "sbx_evil"))
	if sb := getSandbox(t, mux, "sbx_evil"); sb.ApiKeyID != "" || sb.HostID != "evil" {
		t.Fatalf("taken: %+v", sb)
	}
	var list []events.SandboxInfo
	_ = json.Unmarshal(doReq(mux, "GET", "/api/sandboxes", key.Key, nil).Body.Bytes(), &list)
	if len(list) != 0 {
		t.Fatalf("the key sees it: %+v", list)
	}
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("the reservation must stay: %+v", c)
	}
}
