// placement_test.go: end-to-end table test for POST /api/sandboxes placement (v4,
// docs/protocol.md §4/§4b, docs/decisions.md D25) — validation, tier resolution (explicit,
// auto, allowed_tiers), template/snapshot narrowing, and daemon-error passthrough.
package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

// placementHostSpec describes one fake qafas host for the table below.
type placementHostSpec struct {
	id        string
	tiers     []string
	snapshots map[string]string // snapshot name -> state; a name absent here is "missing"
	// createStatus/createBody, when createStatus != 0, override the normal 201 success
	// reply — used to exercise the daemon-error-passes-through case.
	createStatus int
	createBody   string
}

// newPlacementHost seeds a fakeQafas from spec and registers it with mux as spec.id/tiers.
func newPlacementHost(t *testing.T, mux *http.ServeMux, spec placementHostSpec) {
	t.Helper()
	fake := newFakeHost(t, mux, spec.id, spec.tiers)
	for name, state := range spec.snapshots {
		fake.seedSnapshot(name, state)
	}
	if spec.createStatus != 0 {
		fake.overrideCreate(spec.createStatus, spec.createBody)
	}
}

func TestPlacementTable(t *testing.T) {
	cases := []struct {
		name             string
		hosts            []placementHostSpec
		keyLimits        *events.ApiKeyLimits
		req              events.CreateSandboxReq
		wantStatus       int
		wantHostID       string   // when set, the created sandbox's host_id must equal this
		wantBodyContains []string // substrings the response body must contain
	}{
		{
			name:       "explicit tier present",
			hosts:      []placementHostSpec{{id: "h1", tiers: []string{"vm"}}},
			req:        events.CreateSandboxReq{PiSession: "t", Isolation: "vm"},
			wantStatus: http.StatusCreated,
			wantHostID: "h1",
		},
		{
			name:             "explicit tier absent",
			hosts:            []placementHostSpec{{id: "h1", tiers: []string{"vm"}}},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "native"},
			wantStatus:       http.StatusConflict,
			wantBodyContains: []string{"no host serves the native runtime"},
		},
		{
			name: "auto trusted picks remote first",
			hosts: []placementHostSpec{
				{id: "hnative", tiers: []string{"native"}},
				{id: "hvm", tiers: []string{"vm"}},
				{id: "hremote", tiers: []string{"remote"}},
			},
			req:        events.CreateSandboxReq{PiSession: "t"},
			wantStatus: http.StatusCreated,
			wantHostID: "hremote",
		},
		{
			name:       "auto untrusted with only a native host",
			hosts:      []placementHostSpec{{id: "hnative", tiers: []string{"native"}}},
			req:        events.CreateSandboxReq{PiSession: "t", Trust: "untrusted"},
			wantStatus: http.StatusConflict,
		},
		{
			name: "allowed_tiers [remote] plus unset resolves remote",
			hosts: []placementHostSpec{
				{id: "hremote", tiers: []string{"remote"}},
				{id: "hnative", tiers: []string{"native"}},
			},
			keyLimits:  &events.ApiKeyLimits{AllowedTiers: []string{"remote"}},
			req:        events.CreateSandboxReq{PiSession: "t"},
			wantStatus: http.StatusCreated,
			wantHostID: "hremote",
		},
		{
			name:             "allowed_tiers [vm] plus explicit remote is forbidden",
			hosts:            []placementHostSpec{{id: "hremote", tiers: []string{"remote"}}},
			keyLimits:        &events.ApiKeyLimits{AllowedTiers: []string{"vm"}},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "remote"},
			wantStatus:       http.StatusForbidden,
			wantBodyContains: []string{"this key may use tiers"},
		},
		{
			name: "template active on one of two hosts wins",
			hosts: []placementHostSpec{
				{id: "hbuilding", tiers: []string{"vm"}, snapshots: map[string]string{"snap1": "building"}},
				{id: "hactive", tiers: []string{"vm"}, snapshots: map[string]string{"snap1": "active"}},
			},
			req:        events.CreateSandboxReq{PiSession: "t", Isolation: "vm", Template: "snap1"},
			wantStatus: http.StatusCreated,
			wantHostID: "hactive",
		},
		{
			name: "template building everywhere names every host",
			hosts: []placementHostSpec{
				{id: "ha", tiers: []string{"vm"}, snapshots: map[string]string{"snap1": "building"}},
				{id: "hb", tiers: []string{"vm"}}, // no snap1 at all -> "missing"
			},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "vm", Template: "snap1"},
			wantStatus:       http.StatusConflict,
			wantBodyContains: []string{"snap1", "ha=building", "hb=missing"},
		},
		{
			name: "template that exists nowhere is 404, like the daemon",
			hosts: []placementHostSpec{
				{id: "ha", tiers: []string{"vm"}},
				{id: "hb", tiers: []string{"remote"}},
			},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "vm", Template: "nope"},
			wantStatus:       http.StatusNotFound,
			wantBodyContains: []string{"unknown template", "nope"},
		},
		{
			name: "template active only on another tier's host is 409 naming it",
			hosts: []placementHostSpec{
				{id: "ha", tiers: []string{"vm"}},
				{id: "hb", tiers: []string{"remote"}, snapshots: map[string]string{"snap1": "active"}},
			},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "vm", Template: "snap1"},
			wantStatus:       http.StatusConflict,
			wantBodyContains: []string{"ha=missing", "hb=active"},
		},
		{
			name: "daemon error passes through unchanged",
			hosts: []placementHostSpec{{
				id: "h1", tiers: []string{"vm"},
				createStatus: http.StatusConflict, createBody: `{"error":"daemon says no"}`,
			}},
			req:              events.CreateSandboxReq{PiSession: "t", Isolation: "vm"},
			wantStatus:       http.StatusConflict,
			wantBodyContains: []string{"daemon says no"},
		},
		{
			name:       "isolation alias firecracker accepted",
			hosts:      []placementHostSpec{{id: "hremote", tiers: []string{"remote"}}},
			req:        events.CreateSandboxReq{PiSession: "t", Isolation: "firecracker"},
			wantStatus: http.StatusCreated,
			wantHostID: "hremote",
		},
		{
			name:       "isolation kvm is not an alias",
			req:        events.CreateSandboxReq{PiSession: "t", Isolation: "kvm"},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "bad name is rejected",
			req:        events.CreateSandboxReq{PiSession: "t", Name: strPtr("Not Valid!")},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, mux := newTestAPI(t)
			for _, h := range c.hosts {
				newPlacementHost(t, mux, h)
			}
			token := testAdmin
			if c.keyLimits != nil {
				key := createApiKey(t, mux, events.CreateApiKeyReq{Name: fmt.Sprintf("k-%s", c.name), Scopes: []string{"sandboxes"}, Limits: *c.keyLimits})
				token = key.Key
			}
			rec := doReq(mux, "POST", "/api/sandboxes", token, c.req)
			if rec.Code != c.wantStatus {
				t.Fatalf("status: got %d, want %d: %s", rec.Code, c.wantStatus, rec.Body.String())
			}
			if c.wantHostID != "" {
				var resp events.CreateSandboxResp
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode: %v: %s", err, rec.Body.String())
				}
				if resp.HostID != c.wantHostID {
					t.Fatalf("host_id: got %q, want %q", resp.HostID, c.wantHostID)
				}
			}
			for _, sub := range c.wantBodyContains {
				if !strings.Contains(rec.Body.String(), sub) {
					t.Fatalf("body %q missing %q", rec.Body.String(), sub)
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func registerCappedHost(t *testing.T, mux *http.ServeMux, id, url string, tiers []string) {
	t.Helper()
	reg := events.HostRegister{HostID: id, URL: url, Backend: "podman", Capacity: 2, Tiers: tiers, Caps: events.HostCaps{CPUs: 4, MemMiB: 4096}}
	if rec := doReq(mux, "POST", "/api/hosts/register", testHost, reg); rec.Code != http.StatusNoContent {
		t.Fatalf("register %s: %d %s", id, rec.Code, rec.Body.String())
	}
}

func wantReply(t *testing.T, rec *httptest.ResponseRecorder, status int, msg string) {
	t.Helper()
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != status || body["error"] != msg {
		t.Fatalf("got %d %s, want %d %q", rec.Code, rec.Body.String(), status, msg)
	}
}

func TestNamedHostThatCannotTakeItSaysWhy(t *testing.T) {
	a, mux := newTestAPI(t)
	srv := httptest.NewServer(newFakeQafas().mux)
	t.Cleanup(srv.Close)
	registerCappedHost(t, mux, "east", srv.URL, []string{"vm", "native"})
	create := func(host, isolation, size, token string) *httptest.ResponseRecorder {
		return doReq(mux, "POST", "/api/sandboxes", token, events.CreateSandboxReq{PiSession: "t", HostID: host, Isolation: isolation, Size: size})
	}

	wantReply(t, create("x", "vm", "", testAdmin), http.StatusNotFound, `unknown host "x"`)
	wantReply(t, create("east", "remote", "", testAdmin), http.StatusConflict, `host "east" does not serve the remote runtime`)
	key := createApiKey(t, mux, events.CreateApiKeyReq{Name: "k", Scopes: []string{"sandboxes"}, Limits: events.ApiKeyLimits{AllowedTiers: []string{"remote"}}})
	wantReply(t, create("east", "", "", key.Key), http.StatusConflict, `host "east" does not serve any of [remote]`)

	if rec := create("east", "vm", "medium", testAdmin); rec.Code != http.StatusCreated {
		t.Fatalf("create on east: %d %s", rec.Code, rec.Body.String())
	}
	wantReply(t, create("east", "vm", "high", testAdmin), http.StatusServiceUnavailable,
		`host "east" does not have 4 cpus / 4096 MiB free (it has 2 cpus / 2048 MiB)`)
	wantReply(t, create("", "vm", "high", testAdmin), http.StatusServiceUnavailable,
		`no host has 4 cpus / 4096 MiB free (best: east 2 cpus / 2048 MiB)`)

	registerCappedHost(t, mux, "west", "http://127.0.0.1:1", []string{"vm"})
	db, err := sql.Open("sqlite", a.store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE hosts SET last_seen='2020-01-01T00:00:00.000Z' WHERE id='west'`); err != nil {
		t.Fatal(err)
	}
	// "Not connected" has priority over a missing runtime.
	wantReply(t, create("west", "remote", "", testAdmin), http.StatusServiceUnavailable, `host "west" is not connected`)
}

func TestNamedTunnelHostWithNoStreamIsNotConnected(t *testing.T) {
	_, mux := newTestAPI(t)
	token, _ := join(t, mux, "tun")
	if code := register(mux, "tun", "tunnel://tun", token); code != http.StatusNoContent {
		t.Fatalf("register: %d", code)
	}
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{PiSession: "t", HostID: "tun", Isolation: "vm"})
	wantReply(t, rec, http.StatusServiceUnavailable, `host "tun" is not connected`)
}

func wakeHost(t *testing.T, mux *http.ServeMux, states map[string]string) (hits *atomic.Int32) {
	t.Helper()
	fake, hits := newFakeQafas(), new(atomic.Int32)
	ok := func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, []any{}) }
	fake.mux.HandleFunc("GET /sandboxes/{id}/processes", ok)
	fake.mux.HandleFunc("GET /sandboxes/{id}/agent/exec/ws", ok)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fake.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	registerCappedHost(t, mux, "east", srv.URL, []string{"vm"})
	var hb events.Heartbeat
	for id, state := range states {
		hb.Sandboxes = append(hb.Sandboxes, events.SandboxInfo{ID: id, Backend: "podman", State: state,
			CreatedAt: "2026-01-01T00:00:00Z", Limits: &events.SandboxLimits{Cpus: 2, MemMiB: 2048}})
	}
	if rec := doReq(mux, "PUT", "/api/hosts/east/heartbeat", testHost, hb); rec.Code != http.StatusNoContent {
		t.Fatalf("heartbeat: %d %s", rec.Code, rec.Body.String())
	}
	return hits
}

const (
	noRoom        = `host "east" cannot start this sandbox: it needs 2 cpus / 2048 MiB, free 0 cpus / 0 MiB`
	noRoomGeneric = `the host has no room to start this sandbox: it needs 2 cpus / 2048 MiB`
	noRoomRelay   = `the host has no room to start this sandbox`
)

func TestWakeIsRefusedWhenItDoesNotFit(t *testing.T) {
	_, mux := newTestAPI(t)
	hits := wakeHost(t, mux, map[string]string{"run1": "ready", "run2": "busy", "stop": "stopped", "arch": "archived"})
	for _, req := range [][2]string{
		{"POST", "/api/sandboxes/stop/start"},
		{"POST", "/api/sandboxes/arch/start"},
		{"POST", "/api/sandboxes/stop/exec"},
		{"GET", "/api/sandboxes/stop/exec/ws"},
		{"GET", "/api/sandboxes/stop/processes"},
	} {
		wantReply(t, doReq(mux, req[0], req[1], testAdmin, nil), http.StatusServiceUnavailable, noRoom)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused wake must not reach the host, got %d requests", n)
	}
	for _, req := range [][2]string{
		{"POST", "/api/sandboxes/run1/exec"},
		{"GET", "/api/sandboxes/run1/exec/ws"},
		{"GET", "/api/sandboxes/run1/processes"},
		{"POST", "/api/sandboxes/run1/start"},
	} {
		if rec := doReq(mux, req[0], req[1], testAdmin, nil); rec.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", req[0], req[1], rec.Code, rec.Body.String())
		}
	}
}

func TestWakeThatFitsIsForwardedAndCounted(t *testing.T) {
	for _, verb := range []string{"start", "exec"} {
		_, mux := newTestAPI(t)
		hits := wakeHost(t, mux, map[string]string{"run": "ready", "s1": "stopped", "s2": "stopped"})
		if rec := doReq(mux, "POST", "/api/sandboxes/s1/"+verb, testAdmin, nil); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", verb, rec.Code, rec.Body.String())
		}
		wantReply(t, doReq(mux, "POST", "/api/sandboxes/s2/"+verb, testAdmin, nil), http.StatusServiceUnavailable, noRoom)
		if n := hits.Load(); n != 1 {
			t.Fatalf("%s: host got %d requests, want 1", verb, n)
		}
	}
}

func TestPreviewWakeIsCheckedOnlyForAValidToken(t *testing.T) {
	a, mux := newTestAPI(t)
	hits := wakeHost(t, mux, map[string]string{"run1": "ready", "run2": "ready", "stop": "stopped"})
	token := func(secret string, exp time.Time) string {
		return signed(secret, fmt.Sprintf("preview:stop:8000:%d", exp.Unix()))
	}
	good := token(testSecret, time.Now().Add(time.Hour))
	get := func(query, header, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/preview/stop/8000/"+query, nil)
		if header != "" {
			req.Header.Set("X-Sbx-Preview", header)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "sbx_preview_stop_8000", Value: cookie})
		}
		rec := httptest.NewRecorder()
		a.PreviewHandler().ServeHTTP(rec, req)
		return rec
	}
	wantReply(t, get("", good, ""), http.StatusServiceUnavailable, noRoomRelay)
	wantReply(t, get("", "", good), http.StatusServiceUnavailable, noRoomRelay)
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused wake must not reach the host, got %d requests", n)
	}
	// The worker answers these without a sandbox start, so it can return 401.
	get("", "", "")
	get("", token("other", time.Now().Add(time.Hour)), "")
	get("", token(testSecret, time.Now().Add(-time.Second)), "")
	get("?sbx_preview="+good, "", "")
	if n := hits.Load(); n != 4 {
		t.Fatalf("host got %d requests, want 4", n)
	}
}
