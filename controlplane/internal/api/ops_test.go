package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func joinCreds(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["host_token"] == "" {
		t.Fatalf("join: %d %s", rec.Code, rec.Body.String())
	}
	return out["host_token"]
}

func TestAJoinWhoseReplyWasLostCanBeRepeated(t *testing.T) {
	_, mux := newTestAPI(t)
	jt := mintJoin(t, mux, "east")
	lost := joinCreds(t, joinReq(mux, "east", jt))
	got := joinCreds(t, joinReq(mux, "east", jt))
	if register(mux, "east", "tunnel://east", lost) != http.StatusUnauthorized {
		t.Fatal("the credentials of the earlier call must be dead")
	}
	if register(mux, "east", "tunnel://east", got) != http.StatusNoContent {
		t.Fatal("register")
	}
	if rec := joinReq(mux, "east", jt); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after the register the token is spent: %d", rec.Code)
	}
	wantReply(t, doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": "east"}),
		http.StatusConflict, `host "east" is already registered: remove the host first`)
	if rec := doReq(mux, "DELETE", "/api/hosts/join-tokens/east", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if register(mux, "east", "tunnel://east", got) != http.StatusNoContent {
		t.Fatal("cancelling a join token must not remove a registered host")
	}
}

func TestAHostThatNeverRegisteredCanBeReplacedOrCancelled(t *testing.T) {
	_, mux := newTestAPI(t)
	first := joinCreds(t, joinReq(mux, "east", mintJoin(t, mux, "east")))
	jt := mintJoin(t, mux, "east")
	if register(mux, "east", "tunnel://east", first) != http.StatusUnauthorized {
		t.Fatal("a new join token must end the earlier credentials")
	}
	second := joinCreds(t, joinReq(mux, "east", jt))
	list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String()
	if !strings.Contains(list, `"host_id":"east"`) || !strings.Contains(list, `"state":"joined"`) {
		t.Fatalf("list: %s", list)
	}
	if rec := doReq(mux, "DELETE", "/api/hosts/join-tokens/east", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	wantReply(t, doReq(mux, "POST", "/api/hosts/register", second, events.HostRegister{HostID: "east", URL: "tunnel://east"}),
		http.StatusGone, "host removed")
	if rec := joinReq(mux, "east", jt); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a cancelled join token: %d", rec.Code)
	}
	if list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String(); strings.TrimSpace(list) != "[]" {
		t.Fatalf("still listed: %s", list)
	}
}

func TestClockSkewVersionAndTunnelAreVisible(t *testing.T) {
	a, mux := newTestAPI(t)
	var logs bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	token, _ := join(t, mux, "east")
	reg := events.HostRegister{HostID: "east", URL: "tunnel://east", Backend: "kubernetes", Tiers: []string{"vm"}, Version: "9.9.0"}
	if rec := doReq(mux, "POST", "/api/hosts/register", token, reg); rec.Code != http.StatusNoContent {
		t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
	}
	if h := getHost(t, mux, "east"); h.Version != "9.9.0" || h.ClockSkewSecs != nil || h.Connected || h.TunnelStreams == nil {
		t.Fatalf("host: %+v", h)
	}
	for range 3 {
		hb := events.Heartbeat{Now: time.Now().UTC().Add(-time.Hour).Format("2006-01-02T15:04:05.000Z")}
		if rec := doReq(mux, "PUT", "/api/hosts/east/heartbeat", token, hb); rec.Code != http.StatusNoContent {
			t.Fatalf("heartbeat: %d", rec.Code)
		}
	}
	h := getHost(t, mux, "east")
	if h.ClockSkewSecs == nil || *h.ClockSkewSecs < -3602 || *h.ClockSkewSecs > -3598 {
		t.Fatalf("skew: %+v", h.ClockSkewSecs)
	}
	if n := strings.Count(logs.String(), "host clock differs"); n != 1 {
		t.Fatalf("want one clock warning in an hour, got %d", n)
	}
	if !strings.Contains(logs.String(), "worker version differs") {
		t.Fatalf("no version warning: %s", logs.String())
	}
	page := metricsPage(mux)
	for _, want := range []string{`sbxcp_host_connected{host="east"} 0`, `sbxcp_tunnel_streams{host="east",state="parked"} 0`, `sbxcp_host_clock_skew_seconds{host="east"} -360`} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %s: %s", want, page)
		}
	}

	srv := httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	startWorker(t, srv.Listener.Addr().String(), "east", token, http.NotFoundHandler(), 2)
	eventually(t, "two parked streams", func() bool {
		return strings.Contains(metricsPage(mux), `sbxcp_tunnel_streams{host="east",state="parked"} 2`)
	})
	if h := getHost(t, mux, "east"); !h.Connected || h.TunnelStreams.Parked != 2 {
		t.Fatalf("host: %+v", h)
	}
	// Without a worker clock, the skew is unknown again.
	heartbeat(mux, "east", token)
	if h := getHost(t, mux, "east"); h.ClockSkewSecs != nil {
		t.Fatalf("skew: %d", *h.ClockSkewSecs)
	}
}

func TestASlowCreateAnswers504AndStillGetsItsOwner(t *testing.T) {
	a, mux := newTestAPI(t)
	a.createWait = 50 * time.Millisecond
	release := make(chan struct{})
	gatedHost(t, mux, "h1", func(http.ResponseWriter, *http.Request) bool { <-release; return false })
	key := sandboxKey(t, mux, events.ApiKeyLimits{})
	name := "slow"
	rec := doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{PiSession: "s", Name: &name})
	wantReply(t, rec, http.StatusGatewayTimeout, "the sandbox is still starting")
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("the room stays reserved: %+v", c)
	}
	close(release)
	eventually(t, "the sandbox row", func() bool {
		var list []events.SandboxInfo
		_ = json.Unmarshal(doReq(mux, "GET", "/api/sandboxes?name=slow", key.Key, nil).Body.Bytes(), &list)
		return len(list) == 1 && list[0].ApiKeyID == key.ID
	})
	if c := committed(t, a, "h1"); c.Cpus != 2 {
		t.Fatalf("committed: %+v", c)
	}
}

func TestANamedHostWithoutTheTemplateSaysSo(t *testing.T) {
	_, mux := newTestAPI(t)
	newFakeHost(t, mux, "east", []string{"vm"})
	newFakeHost(t, mux, "west", []string{"vm"}).seedSnapshot("img", "active")
	key := sandboxKey(t, mux, events.ApiKeyLimits{}).Key
	for _, token := range []string{testAdmin, key} {
		rec := doReq(mux, "POST", "/api/sandboxes", token, events.CreateSandboxReq{HostID: "east", Template: "img"})
		wantReply(t, rec, http.StatusConflict, `host "east" does not have template "img"`)
	}
}
