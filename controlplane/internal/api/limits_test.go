package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func gatedHost(t *testing.T, mux *http.ServeMux, id string, before func(w http.ResponseWriter, r *http.Request) (answered bool)) *fakeQafas {
	t.Helper()
	fake := newFakeQafas()
	fake.createCount = int(id[len(id)-1]) * 100
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/sandboxes" && before != nil && before(w, r) {
			return
		}
		fake.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	registerCappedHost(t, mux, id, srv.URL, []string{"vm"})
	return fake
}

func sandboxKey(t *testing.T, mux *http.ServeMux, limits events.ApiKeyLimits) events.ApiKeyCreated {
	t.Helper()
	return createApiKey(t, mux, events.CreateApiKeyReq{Name: "k", Scopes: []string{"sandboxes"}, Limits: limits})
}

func together(t *testing.T, mux *http.ServeMux, n, admitted int, token string, release chan struct{}) (codes map[int]int, bodies []string) {
	t.Helper()
	out := make(chan *httptest.ResponseRecorder, n)
	for range n {
		go func() {
			out <- doReq(mux, "POST", "/api/sandboxes", token, events.CreateSandboxReq{PiSession: "t"})
		}()
	}
	codes = map[int]int{}
	for i := range n {
		if i == n-admitted {
			close(release)
		}
		select {
		case rec := <-out:
			codes[rec.Code]++
			bodies = append(bodies, strings.TrimSpace(rec.Body.String()))
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d creates answered: %v %v", i, n, codes, bodies)
		}
	}
	return codes, bodies
}

func committed(t *testing.T, a *API, host string) events.HostCommitted {
	t.Helper()
	c, err := a.store.CommittedByHost(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return c[host]
}

func TestParallelCreatesKeepTheKeyLimits(t *testing.T) {
	for _, limit := range []string{"max_concurrent", "max_per_hour"} {
		_, mux := newTestAPI(t)
		release := make(chan struct{})
		gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool { <-release; return false })
		one := uint32(1)
		limits := events.ApiKeyLimits{MaxConcurrent: &one}
		if limit == "max_per_hour" {
			limits = events.ApiKeyLimits{MaxPerHour: &one}
		}
		codes, bodies := together(t, mux, 10, 1, sandboxKey(t, mux, limits).Key, release)
		if codes[201] != 1 || codes[429] != 9 || !slices.Contains(bodies, `{"error":"`+limit+` 1 reached"}`) {
			t.Fatalf("%s: %v %v", limit, codes, bodies)
		}
	}
}

func TestParallelCreatesNeverCommitMoreThanTheHostsHave(t *testing.T) {
	a, mux := newTestAPI(t)
	release := make(chan struct{})
	var reached atomic.Int32
	hold := func(http.ResponseWriter, *http.Request) bool { reached.Add(1); <-release; return false }
	gatedHost(t, mux, "h1", hold)
	gatedHost(t, mux, "h2", hold)
	// Each host takes two medium sandboxes.
	codes, bodies := together(t, mux, 10, 4, testAdmin, release)
	if codes[201] != 4 || codes[503] != 6 || reached.Load() != 4 {
		t.Fatalf("%v reached=%d %v", codes, reached.Load(), bodies)
	}
	for _, h := range []string{"h1", "h2"} {
		if c := committed(t, a, h); c.Cpus != 4 || c.MemMiB != 4096 {
			t.Fatalf("%s committed %+v", h, c)
		}
	}
}

func TestAFailedCreateReleasesItsReservation(t *testing.T) {
	a, mux := newTestAPI(t)
	fail := atomic.Bool{}
	fail.Store(true)
	gatedHost(t, mux, "h1", func(w http.ResponseWriter, _ *http.Request) bool {
		if fail.Load() {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom"})
			return true
		}
		return false
	})
	one := uint32(1)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxConcurrent: &one, MaxPerHour: &one}).Key
	if rec := doReq(mux, "POST", "/api/sandboxes", key, events.CreateSandboxReq{}); rec.Code != http.StatusInternalServerError {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if c := committed(t, a, "h1"); c.Cpus != 0 {
		t.Fatalf("still committed: %+v", c)
	}
	fail.Store(false)
	if rec := doReq(mux, "POST", "/api/sandboxes", key, events.CreateSandboxReq{}); rec.Code != http.StatusCreated {
		t.Fatalf("create after a failure: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAClientThatHangsUpStillGetsAnOwnedSandbox(t *testing.T) {
	a, mux := newTestAPI(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool { close(arrived); <-release; return false })
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	ctx, hangUp := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, "POST", "/api/sandboxes", strings.NewReader(`{"pi_session":"gone"}`))
	req.Header.Set("Authorization", "Bearer "+key.Key)
	done := make(chan struct{})
	go func() { mux.ServeHTTP(httptest.NewRecorder(), req); close(done) }()
	<-arrived
	hangUp()
	time.Sleep(20 * time.Millisecond)
	close(release)
	<-done
	list, err := a.store.ListSandboxes(t.Context(), "", "", "", key.ID)
	if err != nil || len(list) != 1 || list[0].PiSession != "gone" {
		t.Fatalf("owned sandboxes: %+v %v", list, err)
	}
}

func TestAHeartbeatBeforeTheCreateReplyKeepsTheOwner(t *testing.T) {
	a, mux := newTestAPI(t)
	var once sync.Once
	fake := gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool {
		once.Do(func() {
			hb := events.Heartbeat{Sandboxes: []events.SandboxInfo{{ID: "sbx_life_4901", Backend: "podman", State: "ready",
				CreatedAt: "2026-01-01T00:00:00Z", Limits: &events.SandboxLimits{Cpus: 2, MemMiB: 2048}}}}
			if rec := doReq(mux, "PUT", "/api/hosts/h1/heartbeat", testHost, hb); rec.Code != http.StatusNoContent {
				t.Errorf("heartbeat: %d %s", rec.Code, rec.Body.String())
			}
		})
		return false
	})
	_ = fake
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	name := "mine"
	rec := doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{PiSession: "s1", Name: &name})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	list, err := a.store.ListSandboxes(t.Context(), "", "", "", "")
	if err != nil || len(list) != 1 || list[0].ID != "sbx_life_4901" || list[0].ApiKeyID != key.ID ||
		list[0].PiSession != "s1" || list[0].Name != "mine" || list[0].State != "ready" {
		t.Fatalf("rows: %+v %v", list, err)
	}
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("committed twice: %+v", c)
	}
	// A worker cannot answer with another owner's sandbox.
	fake.createCount = 4900
	if rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{}); rec.Code != http.StatusBadGateway {
		t.Fatalf("duplicate id: %d %s", rec.Code, rec.Body.String())
	}
	if sb := getSandbox(t, mux, "sbx_life_4901"); sb.ApiKeyID != key.ID {
		t.Fatalf("owner changed: %+v", sb)
	}
}

func TestAnAbandonedReservationExpires(t *testing.T) {
	a, mux := newTestAPI(t)
	gatedHost(t, mux, "h1", nil)
	db, err := sql.Open("sqlite", a.store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO reservations(id,host_id,api_key_id,cpus,mem_mib,created_at) VALUES('old','h1','',4,4096,strftime('%Y-%m-%dT%H:%M:%fZ','now','-21 minutes'))`); err != nil {
		t.Fatal(err)
	}
	if c := committed(t, a, "h1"); c.Cpus != 0 {
		t.Fatalf("an old reservation still counts: %+v", c)
	}
	if rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM reservations`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("reservations left: %d %v", n, err)
	}
}

func TestMaxTTLSecsCapsLifetime(t *testing.T) {
	_, mux := newTestAPI(t)
	fake := newFakeHost(t, mux, "h1", []string{"vm"})
	limit := uint64(600)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxTTLSecs: &limit}).Key
	timers := func(body string) string {
		t.Helper()
		var req events.CreateSandboxReq
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatal(err)
		}
		if rec := doReq(mux, "POST", "/api/sandboxes", key, req); rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		got := fake.lastCreateReq
		out, _ := json.Marshal([]*uint64{got.TTLSecs, got.AutoStopSecs, got.MaxAgeSecs})
		return string(out)
	}
	for body, want := range map[string]string{
		`{}`: `[null,null,600]`,
		`{"ttl_secs":0,"auto_stop_secs":0,"max_age_secs":0}`:          `[600,600,600]`,
		`{"ttl_secs":9999,"auto_stop_secs":9999,"max_age_secs":9999}`: `[600,600,600]`,
		`{"ttl_secs":60,"auto_stop_secs":30,"max_age_secs":90}`:       `[60,30,90]`,
	} {
		if got := timers(body); got != want {
			t.Fatalf("%s: forwarded [ttl,auto_stop,max_age] %s, want %s", body, got, want)
		}
	}
}

func TestOversizedBodiesAre413(t *testing.T) {
	_, mux := newTestAPI(t)
	newFakeHost(t, mux, "h1", []string{"vm"})
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{})
	var created events.CreateSandboxResp
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	send := func(method, path, token string, n int) int {
		req := httptest.NewRequest(method, path, io.MultiReader(strings.NewReader(`{"cmd":"`), strings.NewReader(strings.Repeat("x", n)), strings.NewReader(`"}`)))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, c := range [][2]string{
		{"POST", "/api/sandboxes"},
		{"POST", "/api/sandboxes/" + created.ID + "/preview"},
		{"POST", "/api/keys"},
		{"POST", "/api/snapshots"},
		{"PUT", "/api/settings/observability"},
		{"POST", "/api/settings/observability/test"},
		{"POST", "/api/hosts/join-tokens"},
	} {
		if code := send(c[0], c[1], testAdmin, 1<<20); code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s %s: %d", c[0], c[1], code)
		}
	}
	exec := "/api/sandboxes/" + created.ID + "/exec"
	if code := send("POST", exec, testAdmin, 2<<20); code != http.StatusOK {
		t.Fatalf("a 2 MiB exec: %d", code)
	}
	if code := send("POST", exec, testAdmin, 16<<20); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a 16 MiB exec: %d", code)
	}
	if code := send("POST", "/api/events", testHost, 2<<20); code == http.StatusRequestEntityTooLarge {
		t.Fatal("host batches keep the 16 MiB limit")
	}
}

func TestRelayWakeKeepsCapacity(t *testing.T) {
	a, mux := newTestAPI(t)
	srv := httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	token, _ := join(t, mux, "east")
	reg := events.HostRegister{HostID: "east", URL: "tunnel://east", Backend: "kubernetes", Tiers: []string{"vm"}, Caps: events.HostCaps{CPUs: 4, MemMiB: 4096}}
	if rec := doReq(mux, "POST", "/api/hosts/register", token, reg); rec.Code != http.StatusNoContent {
		t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
	}
	var hb events.Heartbeat
	beat := func(states map[string]string) {
		hb.Sandboxes = nil
		for id, state := range states {
			hb.Sandboxes = append(hb.Sandboxes, events.SandboxInfo{ID: id, State: state, CreatedAt: "2026-01-01T00:00:00Z",
				Limits: &events.SandboxLimits{Cpus: 2, MemMiB: 2048}})
		}
		if rec := doReq(mux, "PUT", "/api/hosts/east/heartbeat", token, hb); rec.Code != http.StatusNoContent {
			t.Fatalf("heartbeat: %d %s", rec.Code, rec.Body.String())
		}
	}
	var hits atomic.Int32
	startWorker(t, srv.Listener.Addr().String(), "east", token, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"port": 8000, "url": ""})
	}), 2)
	relay := func(method, rest string) *httptest.ResponseRecorder {
		return doReq(mux, method, "/hosts/east/sandboxes/"+rest, "sandbox-token", nil)
	}

	beat(map[string]string{"run1": "ready", "run2": "ready", "stop": "stopped", "arch": "archived"})
	for _, c := range [][2]string{
		{"POST", "stop/agent/exec"}, {"GET", "stop/agent/exec/ws"}, {"POST", "stop/start"}, {"GET", "stop/processes"}, {"POST", "arch/start"},
	} {
		wantReply(t, relay(c[0], c[1]), http.StatusServiceUnavailable, noRoomRelay)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused wake must not reach the worker, got %d requests", n)
	}
	for _, c := range [][2]string{{"GET", "stop"}, {"POST", "stop/stop"}, {"POST", "stop/preview"}, {"POST", "arch/agent/exec"}, {"POST", "run1/agent/exec"}, {"POST", "nobody/agent/exec"}} {
		if rec := relay(c[0], c[1]); rec.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", c[0], c[1], rec.Code, rec.Body.String())
		}
	}

	beat(map[string]string{"run1": "ready", "s1": "stopped", "s2": "stopped"})
	if rec := relay("POST", "s1/preview"); rec.Code != http.StatusOK {
		t.Fatalf("preview token: %d %s", rec.Code, rec.Body.String())
	}
	if sb := getSandbox(t, mux, "s1"); sb.State != "stopped" {
		t.Fatalf("a preview token starts nothing: %s", sb.State)
	}
	if rec := relay("POST", "s1/agent/exec"); rec.Code != http.StatusOK {
		t.Fatalf("a wake that fits: %d %s", rec.Code, rec.Body.String())
	}
	wantReply(t, relay("POST", "s2/agent/exec"), http.StatusServiceUnavailable, noRoomRelay)
}

func TestAnAPIKeyLearnsNoTopology(t *testing.T) {
	_, mux := newTestAPI(t)
	fail := atomic.Bool{}
	east := gatedHost(t, mux, "east", func(w http.ResponseWriter, _ *http.Request) bool {
		if fail.Load() {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "secret-node-7 has no image"})
			return true
		}
		return false
	})
	east.seedSnapshot("img", "building")
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	create := func(token string, req events.CreateSandboxReq) *httptest.ResponseRecorder {
		return doReq(mux, "POST", "/api/sandboxes", token, req)
	}

	high := events.CreateSandboxReq{Size: "high"}
	if rec := create(testAdmin, high); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	wantReply(t, create(key, high), http.StatusServiceUnavailable, "no host has room for this size")
	wantReply(t, create(testAdmin, high), http.StatusServiceUnavailable, "no host has 4 cpus / 4096 MiB free (best: east 0 cpus / 0 MiB)")
	high.HostID = "east"
	wantReply(t, create(key, high), http.StatusServiceUnavailable, `host "east" has no room for this size`)
	wantReply(t, create(testAdmin, high), http.StatusServiceUnavailable, `host "east" does not have 4 cpus / 4096 MiB free (it has 0 cpus / 0 MiB)`)
	wantReply(t, create(key, events.CreateSandboxReq{Template: "img"}), http.StatusConflict, `snapshot "img" is not active on any vm host`)
	wantReply(t, create(testAdmin, events.CreateSandboxReq{Template: "img"}), http.StatusConflict, `snapshot "img" is not active on any vm host: east=building`)

	reply := atomic.Int32{}
	gatedHost(t, mux, "west", func(w http.ResponseWriter, _ *http.Request) bool {
		writeJSON(w, int(reply.Load()), map[string]string{"error": "secret-node-7 says no"})
		return true
	})
	generic := func(rec *httptest.ResponseRecorder, status int) {
		t.Helper()
		var body map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		id, ok := strings.CutPrefix(body["error"], "the sandbox could not be created (request ")
		if rec.Code != status || !ok || len(id) != 27 || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
	}
	// Show a refusal to the caller, but not a fault.
	for _, status := range []int{http.StatusBadRequest, http.StatusConflict} {
		reply.Store(int32(status))
		wantReply(t, create(key, events.CreateSandboxReq{HostID: "west"}), status, "secret-node-7 says no")
	}
	reply.Store(http.StatusInternalServerError)
	generic(create(key, events.CreateSandboxReq{HostID: "west"}), http.StatusInternalServerError)
	wantReply(t, create(testAdmin, events.CreateSandboxReq{HostID: "west"}), http.StatusInternalServerError, "secret-node-7 says no")

	registerCappedHost(t, mux, "dead", "http://127.0.0.1:1", []string{"vm"})
	generic(create(key, events.CreateSandboxReq{HostID: "dead"}), http.StatusBadGateway)
	if rec := create(testAdmin, events.CreateSandboxReq{HostID: "dead"}); !strings.Contains(rec.Body.String(), "127.0.0.1:1") {
		t.Fatalf("admin keeps the full error: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAnAPIKeyGetsNoWorkerAddressOrFreeFigures(t *testing.T) {
	a, mux := newTestAPI(t)
	gatedHost(t, mux, "h1", nil)
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	rec := doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{})
	var created events.CreateSandboxResp
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	exec := "/api/sandboxes/" + created.ID + "/exec"
	full := events.SandboxInfo{ID: "sbx_full", State: "ready", CreatedAt: "2026-01-01T00:00:00Z", Limits: &events.SandboxLimits{Cpus: 4, MemMiB: 4096}}
	if err := a.store.CreateSandbox(t.Context(), full, "h1"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetSandboxState(t.Context(), created.ID, "stopped"); err != nil {
		t.Fatal(err)
	}
	wantReply(t, doReq(mux, "POST", exec, key.Key, nil), http.StatusServiceUnavailable, noRoomGeneric)

	if err := a.store.SetSandboxState(t.Context(), created.ID, "ready"); err != nil {
		t.Fatal(err)
	}
	registerCappedHost(t, mux, "h1", "http://127.0.0.1:1", []string{"vm"})
	wantReply(t, doReq(mux, "POST", exec, key.Key, nil), http.StatusBadGateway, "host h1 is unreachable")
	if rec := doReq(mux, "POST", exec, testAdmin, nil); !strings.Contains(rec.Body.String(), "127.0.0.1:1") {
		t.Fatalf("admin keeps the full error: %d %s", rec.Code, rec.Body.String())
	}
}

func TestARemovedHostIsTold410(t *testing.T) {
	a, mux := newTestAPI(t)
	old, _ := join(t, mux, "gone")
	register(mux, "gone", "tunnel://gone", old)
	if rec := doReq(mux, "DELETE", "/api/hosts/gone", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	routes := [][2]string{{"POST", "/api/hosts/register"}, {"PUT", "/api/hosts/gone/heartbeat"}, {"POST", "/api/events"}, {"GET", "/api/hosts/gone/tunnel"}}
	for _, c := range routes {
		wantReply(t, doReq(mux, c[0], c[1], old, nil), http.StatusGone, "host removed")
		wantReply(t, doReq(mux, c[0], c[1], "qht_unknown", nil), http.StatusUnauthorized, "unauthorized")
		wantReply(t, doReq(mux, c[0], c[1], "", nil), http.StatusUnauthorized, "unauthorized")
	}
	fresh, _ := join(t, mux, "gone")
	if code := register(mux, "gone", "tunnel://gone", fresh); code != http.StatusNoContent {
		t.Fatalf("rejoin: %d", code)
	}
	if code := heartbeat(mux, "gone", old); code != http.StatusGone {
		t.Fatalf("the old token after a rejoin: %d", code)
	}
	db, err := sql.Open("sqlite", a.store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE removed_hosts SET removed_at='2020-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	if code := heartbeat(mux, "gone", old); code != http.StatusUnauthorized {
		t.Fatalf("a tombstone older than 30 days: %d", code)
	}
}
