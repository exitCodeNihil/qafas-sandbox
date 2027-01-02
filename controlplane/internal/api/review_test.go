package api

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
)

func resetHost(t *testing.T, mux *http.ServeMux, id, boot string) (register func(boot string)) {
	t.Helper()
	gatedHost(t, mux, id, func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) })
	var url string
	var hosts []events.Host
	_ = json.Unmarshal(doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.Bytes(), &hosts)
	for _, h := range hosts {
		if h.ID == id {
			url = h.URL
		}
	}
	register = func(boot string) {
		t.Helper()
		reg := events.HostRegister{HostID: id, URL: url, Backend: "podman", Tiers: []string{"vm"}, Caps: events.HostCaps{CPUs: 4, MemMiB: 4096}, BootID: boot}
		if rec := doReq(mux, "POST", "/api/hosts/register", testHost, reg); rec.Code != http.StatusNoContent {
			t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
		}
	}
	register(boot)
	return register
}

func TestANewWorkerProcessFreesALostCreate(t *testing.T) {
	a, mux := newTestAPI(t)
	register := resetHost(t, mux, "h1", "one")
	one := uint32(1)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxConcurrent: &one}).Key
	create := func() int {
		return doReq(mux, "POST", "/api/sandboxes", key, events.CreateSandboxReq{PiSession: "s"}).Code
	}
	if code := create(); code != http.StatusBadGateway {
		t.Fatalf("a reset: %d", code)
	}
	register("one")
	register("") // an old worker
	register("one")
	if code, c := create(), committed(t, a, "h1"); code != http.StatusTooManyRequests || c.Cpus != 2 {
		t.Fatalf("the reservation must stay: %d %+v", code, c)
	}
	register("two")
	if c := committed(t, a, "h1"); c.Cpus != 0 {
		t.Fatalf("still reserved: %+v", c)
	}
	if code := create(); code != http.StatusBadGateway {
		t.Fatalf("the key is free again: %d", code)
	}
}

func TestANewWorkerProcessKeepsAnAwaitedCreateUntilItFails(t *testing.T) {
	a, mux := newTestAPI(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool {
		close(arrived)
		<-release
		panic(http.ErrAbortHandler)
	})
	var hosts []events.Host
	_ = json.Unmarshal(doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.Bytes(), &hosts)
	done := make(chan int)
	go func() { done <- doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{}).Code }()
	<-arrived
	reg := events.HostRegister{HostID: "h1", URL: hosts[0].URL, Tiers: []string{"vm"}, Caps: events.HostCaps{CPUs: 4, MemMiB: 4096}, BootID: "new"}
	doReq(mux, "POST", "/api/hosts/register", testHost, reg)
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("an awaited create was dropped: %+v", c)
	}
	close(release)
	<-done
	if c := committed(t, a, "h1"); c.Cpus != 0 {
		t.Fatalf("still reserved after the failure: %+v", c)
	}
}

func TestAHeartbeatBeforeALostReplyStillGetsTheOwner(t *testing.T) {
	a, mux := newTestAPI(t)
	gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool {
		beatOK(t, mux, "h1", testHost, reported("sbx_early", "s", "sbx_early"))
		panic(http.ErrAbortHandler)
	})
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{PiSession: "s"})
	if sb := getSandbox(t, mux, "sbx_early"); sb.ApiKeyID != "" || committed(t, a, "h1").Cpus != 4 {
		t.Fatalf("before the next heartbeat: %+v", sb)
	}
	beatOK(t, mux, "h1", testHost, reported("sbx_early", "s", "sbx_early"))
	if sb := getSandbox(t, mux, "sbx_early"); sb.ApiKeyID != key.ID || committed(t, a, "h1").Cpus != 2 {
		t.Fatalf("after it: %+v %+v", sb, committed(t, a, "h1"))
	}
}

func TestAHeartbeatNeverAdoptsWithoutASessionOrFromBeforeTheCreate(t *testing.T) {
	a, mux := newTestAPI(t)
	a.SetSizes(events.DefaultSizes(), 10, 10)
	silentHost(t, mux, "h1")
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	beatOK(t, mux, "h1", testHost, reported("sbx_older", "old", "sbx_older"))
	time.Sleep(5 * time.Millisecond)
	lostCreate(t, mux, key, "h1", "", "")
	lostCreate(t, mux, key, "h1", "old", "")
	beatOK(t, mux, "h1", testHost, reported("sbx_older", "old", "sbx_older"), reported("sbx_blank", "", "sbx_blank"))
	for _, id := range []string{"sbx_older", "sbx_blank"} {
		if sb := getSandbox(t, mux, id); sb.ApiKeyID != "" {
			t.Fatalf("%s: %+v", id, sb)
		}
	}
}

func TestASizeNoHostCanHoldIs409(t *testing.T) {
	_, mux := newTestAPI(t)
	gatedHost(t, mux, "h1", nil)
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	big := events.CreateSandboxReq{Limits: &events.SandboxLimits{Cpus: 8, MemMiB: 8192, DiskMiB: 1}}
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", key, big), http.StatusConflict, "no host is large enough for this size")
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", testAdmin, big), http.StatusConflict,
		"no host has 8 cpus / 8192 MiB free (best: h1 4 cpus / 4096 MiB)")
	big.HostID = "h1"
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", key, big), http.StatusConflict, "no host is large enough for this size")
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", testAdmin, big), http.StatusConflict,
		`host "h1" does not have 8 cpus / 8192 MiB free (it has 4 cpus / 4096 MiB)`)
}

func TestAKeyGetsNoWorkerFaultText(t *testing.T) {
	_, mux := newTestAPI(t)
	const secret = `pod sbx-7 on node-3 at 10.42.0.9 failed`
	fake := newFakeQafas()
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/sandboxes" {
			fake.mux.ServeHTTP(w, r)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": secret})
	}))
	t.Cleanup(worker.Close)
	registerCappedHost(t, mux, "h1", worker.URL, []string{"vm"})
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	sb := created(t, doReq(mux, "POST", "/api/sandboxes", key, events.CreateSandboxReq{}))
	base := "/api/sandboxes/" + sb.ID
	for _, c := range [][2]string{
		{"POST", "/stop"}, {"POST", "/start"}, {"POST", "/pause"}, {"POST", "/resume"}, {"POST", "/archive"},
		{"POST", "/exec"}, {"GET", "/exec/ws"}, {"POST", "/preview"}, {"DELETE", ""},
	} {
		var body any
		if c[1] == "/preview" {
			body = events.CreatePreviewReq{Port: 80}
		}
		rec := doReq(mux, c[0], base+c[1], key, body)
		if rec.Code < 500 || strings.Contains(rec.Body.String(), "10.42.0.9") || !strings.Contains(rec.Body.String(), "error") {
			t.Fatalf("%s %s: %d %s", c[0], c[1], rec.Code, rec.Body.String())
		}
		if c[0] != "DELETE" {
			if rec := doReq(mux, c[0], base+c[1], testAdmin, body); !strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("admin %s: %d %s", c[1], rec.Code, rec.Body.String())
			}
		}
	}
}

func TestARelayPassesTheWorkersJSONErrors(t *testing.T) {
	a, mux := newTestAPI(t)
	srv := httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	token, _ := join(t, mux, "east")
	register(mux, "east", "tunnel://east", token)
	const oom = `{"error":"the sandbox ran out of memory and was stopped (limit 512 MiB); its files are kept, and the next command starts it again"}`
	startWorker(t, srv.Listener.Addr().String(), "east", token, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, kind, body := http.StatusBadGateway, "application/json", oom
		switch {
		case strings.HasSuffix(r.URL.Path, "/page"), strings.Contains(r.URL.Path, "/proxy/"):
			kind, body = "text/html", "<h1>bad gateway 10.42.0.9</h1>"
		case strings.HasSuffix(r.URL.Path, "/wake"):
			status, body = http.StatusInternalServerError, `{"error":"cannot wake the sandbox: no node"}`
		case strings.HasSuffix(r.URL.Path, "/no"):
			status, body = http.StatusConflict, `{"error":"sandbox is paused"}`
		}
		w.Header().Set("Content-Type", kind)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}), 2)
	relay := func(rest string) *httptest.ResponseRecorder {
		return doReq(mux, "POST", "/hosts/east/sandboxes/sbx_x/"+rest, "t", nil)
	}
	for rest, want := range map[string]string{"agent/exec": oom, "agent/wake": `{"error":"cannot wake the sandbox: no node"}`, "agent/no": `{"error":"sandbox is paused"}`} {
		if rec := relay(rest); rec.Body.String() != want {
			t.Fatalf("%s: %d %s", rest, rec.Code, rec.Body.String())
		}
	}
	rec := relay("agent/page")
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "10.42") || !strings.HasPrefix(workerMessage(rec.Body.Bytes()), "the sandbox request failed (request ") {
		t.Fatalf("a page from in between: %d %s", rec.Code, rec.Body.String())
	}
	if body := relay("agent/proxy/8000/x").Body.String(); !strings.Contains(body, "10.42.0.9") {
		t.Fatalf("an app's own error passes: %s", body)
	}
	registry.CloseTunnel("east")
	wantReply(t, relay("agent/exec"), http.StatusBadGateway, "host east is not connected")
}

func TestAKeyIsToldThatItsSandboxDied(t *testing.T) {
	_, mux := newTestAPI(t)
	fake := newFakeQafas()
	var msg atomic.Value
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/sandboxes" {
			fake.mux.ServeHTTP(w, r)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg.Load().(string)})
	}))
	t.Cleanup(worker.Close)
	registerCappedHost(t, mux, "h1", worker.URL, []string{"vm"})
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	sb := created(t, doReq(mux, "POST", "/api/sandboxes", key, events.CreateSandboxReq{}))
	for _, text := range []string{
		"the sandbox ran out of memory and was stopped (limit 512 MiB); it is gone, with its files: create a new one",
		"the sandbox was stopped by the cluster (Evicted); its files are kept, and the next command starts it again",
	} {
		msg.Store(text)
		for _, verb := range []string{"/exec", "/start"} {
			wantReply(t, doReq(mux, "POST", "/api/sandboxes/"+sb.ID+verb, key, nil), http.StatusBadGateway, text)
		}
	}
	msg.Store("the sandbox record cannot be written to the state directory: /var/lib/qafas")
	if body := doReq(mux, "POST", "/api/sandboxes/"+sb.ID+"/exec", key, nil).Body.String(); strings.Contains(body, "/var/lib") {
		t.Fatalf("another fault passed: %s", body)
	}
}

func TestKeyUsageDoesNotShrinkAtTheSweep(t *testing.T) {
	a, mux := newTestAPI(t)
	gatedHost(t, mux, "h1", nil)
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	old := time.Now().UTC().AddDate(0, 0, -40)
	for i, id := range []string{"a", "b"} {
		sb := events.SandboxInfo{ID: id, State: "destroyed", Isolation: "vm", ApiKeyID: key.ID, CreatedAt: old.Format(time.RFC3339)}
		if err := a.store.CreateSandbox(t.Context(), sb, "h1"); err != nil {
			t.Fatal(i, err)
		}
	}
	db, err := sql.Open("sqlite", a.store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE sandboxes SET destroyed_at=?`, old.Add(100*time.Second).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatal(err)
	}
	usage := func() (u events.ApiKeyUsage) {
		_ = json.Unmarshal(doReq(mux, "GET", "/api/keys/"+key.ID+"/usage", testAdmin, nil).Body.Bytes(), &u)
		return u
	}
	before := usage()
	if _, err := a.store.SweepRetention(t.Context(), 30); err != nil {
		t.Fatal(err)
	}
	after := usage()
	if list, err := a.store.ListSandboxes(t.Context(), "", "", "", key.ID); err != nil || len(list) != 0 {
		t.Fatalf("not swept: %v %v", list, err)
	}
	if before.ByTier["vm"] != 2 || after.ByTier["vm"] != 2 || before.SandboxSeconds < 199 || after.SandboxSeconds < before.SandboxSeconds-1 || after.SandboxSeconds > before.SandboxSeconds+1 {
		t.Fatalf("before %+v after %+v", before, after)
	}
}
