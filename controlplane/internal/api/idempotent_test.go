package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
)

func created(t *testing.T, rec *httptest.ResponseRecorder) (resp events.CreateSandboxResp) {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func countingHost(t *testing.T, mux *http.ServeMux, hold chan struct{}) (*fakeQafas, *atomic.Int32) {
	t.Helper()
	n := new(atomic.Int32)
	fake := gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool {
		n.Add(1)
		if hold != nil {
			<-hold
		}
		return false
	})
	return fake, n
}

func TestARepeatedCreateReturnsTheSameSandbox(t *testing.T) {
	a, mux := newTestAPI(t)
	a.SetSizes(events.DefaultSizes(), 10, 10)
	fake, calls := countingHost(t, mux, nil)
	one := uint32(1)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxConcurrent: &one, MaxPerHour: &one})
	other := sandboxKey(t, mux, events.ApiKeyLimits{})
	req := events.CreateSandboxReq{PiSession: "s", RequestID: "req-1"}

	first := created(t, doReq(mux, "POST", "/api/sandboxes", key.Key, req))
	again := created(t, doReq(mux, "POST", "/api/sandboxes", key.Key, req))
	if again.ID != first.ID || again.Endpoint != first.Endpoint || again.WorkspacePath != first.WorkspacePath || again.Size != first.Size || calls.Load() != 1 {
		t.Fatalf("first %+v again %+v, %d creates", first, again, calls.Load())
	}
	payload, ok := verified(a.tokenSecret, again.Token)
	if !ok || !strings.HasPrefix(payload, first.ID+":") || again.ExpiresAt == "" {
		t.Fatalf("token: %q %q", again.Token, payload)
	}
	if got := fake.lastCreateReq.RequestID; got != "" {
		t.Fatalf("the worker got request_id %q", got)
	}

	wantReply(t, doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{PiSession: "other", RequestID: "req-1"}),
		http.StatusConflict, "request_id reuse with a different request")
	theirs := created(t, doReq(mux, "POST", "/api/sandboxes", other.Key, req))
	admins := created(t, doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{PiSession: "s", RequestID: "req-1", Size: "micro"}))
	if theirs.ID == first.ID || admins.ID == first.ID || admins.ID == theirs.ID {
		t.Fatalf("shared across principals: %s %s %s", first.ID, theirs.ID, admins.ID)
	}

	doReq(mux, "DELETE", "/api/sandboxes/"+first.ID, testAdmin, nil)
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", key.Key, req), http.StatusConflict, "this request_id was used for a sandbox that is gone")
	wantReply(t, doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{RequestID: "no spaces"}),
		http.StatusBadRequest, "invalid request_id: 1 to 64 of A-Z, a-z, 0-9, '_' or '-'")
}

func TestRepeatsDuringACreateWaitForIt(t *testing.T) {
	_, mux := newTestAPI(t)
	hold := make(chan struct{})
	_, calls := countingHost(t, mux, hold)
	one := uint32(1)
	key := sandboxKey(t, mux, events.ApiKeyLimits{MaxConcurrent: &one}).Key
	req := events.CreateSandboxReq{PiSession: "s", RequestID: "r"}
	out := make(chan *httptest.ResponseRecorder, 8)
	for range 8 {
		go func() { out <- doReq(mux, "POST", "/api/sandboxes", key, req) }()
	}
	time.Sleep(3 * requestPoll)
	close(hold)
	ids := map[string]bool{}
	for range 8 {
		ids[created(t, <-out).ID] = true
	}
	if len(ids) != 1 || calls.Load() != 1 {
		t.Fatalf("%v, %d creates", ids, calls.Load())
	}
}

func TestARepeatAfter504GetsTheSandbox(t *testing.T) {
	a, mux := newTestAPI(t)
	a.createWait = 50 * time.Millisecond
	hold := make(chan struct{})
	_, calls := countingHost(t, mux, hold)
	req := events.CreateSandboxReq{PiSession: "s", RequestID: "slow"}
	for range 2 {
		rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, req)
		if rec.Code != http.StatusGatewayTimeout || strings.TrimSpace(rec.Body.String()) != `{"error":"the sandbox is still starting","request_id":"slow"}` {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
	}
	close(hold)
	eventually(t, "the sandbox", func() bool {
		return doReq(mux, "POST", "/api/sandboxes", testAdmin, req).Code == http.StatusCreated
	})
	if calls.Load() != 1 {
		t.Fatalf("%d creates", calls.Load())
	}
}

func TestARepeatFindsAnAdoptedSandbox(t *testing.T) {
	_, mux := newTestAPI(t)
	silentHost(t, mux, "h1")
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	req := events.CreateSandboxReq{PiSession: "s", HostID: "h1", RequestID: "lost"}
	old := registry.CreateTimeout
	registry.CreateTimeout = 100 * time.Millisecond
	rec := doReq(mux, "POST", "/api/sandboxes", key.Key, req)
	registry.CreateTimeout = old
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	beatOK(t, mux, "h1", testHost, reported("sbx_found", "s", "sbx_found"))
	if got := created(t, doReq(mux, "POST", "/api/sandboxes", key.Key, req)); got.ID != "sbx_found" || got.Token == "" || got.WorkspaceMode == "" || got.Info == nil {
		t.Fatalf("%+v", got)
	}
}
