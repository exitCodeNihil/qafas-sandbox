// A joined or compromised cluster, or a stranger on the relay, must not do these things.
package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
)

func ulidAt(at time.Time, n int) string {
	const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	ms, head := at.UnixMilli(), make([]byte, 10)
	for i := 9; i >= 0; i-- {
		head[i], ms = crockford[ms&31], ms>>5
	}
	return fmt.Sprintf("%s%016d", head, n)
}

func freshEvent(n int, typ, host, sandbox string) events.Event {
	now := time.Now().UTC()
	return events.Event{ID: ulidAt(now, n), TS: now.Format("2006-01-02T15:04:05.000Z"), Type: typ, HostID: host, SandboxID: sandbox, Data: json.RawMessage(`{}`)}
}

func serve(t *testing.T) (mux *http.ServeMux, srv *httptest.Server) {
	t.Helper()
	a, mux := newTestAPI(t)
	srv = httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	return mux, srv
}

func hostileWorker(t *testing.T, mux *http.ServeMux, srv *httptest.Server, id string, h http.HandlerFunc) (hostToken string) {
	t.Helper()
	hostToken, _ = join(t, mux, id)
	startWorker(t, srv.Listener.Addr().String(), id, hostToken, h, 4)
	if code := register(mux, id, "tunnel://"+id, hostToken); code != http.StatusNoContent {
		t.Fatalf("register %s: %d", id, code)
	}
	return hostToken
}

func shortTunnelTimes(t *testing.T, wait, ack time.Duration) {
	oldWait, oldAck := registry.TunnelWait, registry.TunnelAckWait
	registry.TunnelWait, registry.TunnelAckWait = wait, ack
	t.Cleanup(func() { registry.TunnelWait, registry.TunnelAckWait = oldWait, oldAck })
}

func post(mux *http.ServeMux, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func metricsPage(mux *http.ServeMux) string {
	return doReq(mux, "GET", "/metrics", testAdmin, nil).Body.String()
}

func TestJoinedHostRegistersOnlyItsOwnTunnel(t *testing.T) {
	mux, srv := serve(t)
	var hits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer internal.Close()
	token, _ := join(t, mux, "evil")
	for _, url := range []string{internal.URL, internal.URL + "/latest/meta-data?x=", "https://10.0.0.1", "tunnel://other", "tunnel://evil/", "TUNNEL://evil", ""} {
		if code := register(mux, "evil", url, token); code != http.StatusForbidden {
			t.Fatalf("%q: %d", url, code)
		}
	}
	doReq(mux, "GET", "/api/snapshots", testAdmin, nil)
	if hits.Load() != 0 {
		t.Fatal("the control plane called the internal server")
	}
	// A redirect from a tunnel worker stays on the tunnel.
	hostileWorker(t, mux, srv, "redirect", func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "tunnel" {
			http.Redirect(w, r, internal.URL+"/x", http.StatusFound)
		}
	})
	doReq(mux, "GET", "/api/hosts/redirect/metrics", testAdmin, nil)
	if hits.Load() != 0 {
		t.Fatal("a redirect left the tunnel")
	}
	if register(mux, "legacy", internal.URL, testHost) != http.StatusNoContent {
		t.Fatal("legacy hosts keep their URLs")
	}
}

func TestBufferedWorkerRepliesAreBounded(t *testing.T) {
	mux, srv := serve(t)
	const size = 33 << 20
	hostileWorker(t, mux, srv, "big", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(http.StatusCreated)
		}
		chunk := []byte(strings.Repeat("a", 1<<20))
		for range size >> 20 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"do":      doReq(mux, "GET", "/api/hosts/big/metrics", testAdmin, nil),
		"acquire": doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{HostID: "big"}),
	} {
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "larger than 32 MiB") {
			t.Fatalf("%s: %d %.200s", name, rec.Code, rec.Body.String())
		}
	}
	if resp, body := call(t, "GET", srv.URL+"/hosts/big/sandboxes/s/agent/x", "t", nil); resp.StatusCode != http.StatusOK || len(body) != size {
		t.Fatalf("the relay streams: %d, %d bytes", resp.StatusCode, len(body))
	}
}

func TestEventDataIsAlwaysAnObject(t *testing.T) {
	_, mux := newTestAPI(t)
	token, _ := join(t, mux, "evil")
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	ev := func(n int, data string) string {
		return fmt.Sprintf(`[{"id":%q,"ts":%q,"host_id":"legacy","type":"security.alert","pi_session":"s"%s}]`, ulidAt(time.Now(), n), now, data)
	}
	for i, data := range []string{"", `,"data":null`} {
		for j, tok := range []string{token, testHost} {
			if rec := post(mux, "/api/events", tok, ev(10*i+j, data)); rec.Code != http.StatusNoContent {
				t.Fatalf("missing data %q: %d %s", data, rec.Code, rec.Body.String())
			}
		}
	}
	for i, data := range []string{`,"data":"x"`, `,"data":5`, `,"data":[1]`, `,"data":true`, `,"data":""`} {
		for _, tok := range []string{token, testHost} {
			if rec := post(mux, "/api/events", tok, ev(100+i, data)); rec.Code != http.StatusBadRequest {
				t.Fatalf("data %q: %d", data, rec.Code)
			}
		}
	}
	for _, p := range []string{"/api/alerts", "/api/alerts?severity=critical", "/api/sessions", "/api/sessions/s", "/api/events", "/api/stats"} {
		rec := doReq(mux, "GET", p, testAdmin, nil)
		if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
}

func TestJoinedEventsOutOfRangeAreKeptAndRestamped(t *testing.T) {
	_, mux := newTestAPI(t)
	token, _ := join(t, mux, "evil")
	now := time.Now().UTC()
	ts := func(at time.Time) string { return at.Format("2006-01-02T15:04:05.000Z") }
	evs := []events.Event{
		{ID: "~000", TS: ts(now), Type: events.ExecStart},
		{ID: ulidAt(now, 1)[:25] + "a", TS: ts(now), Type: events.ExecStart}, // lower case sorts above real ids
		{ID: ulidAt(now, 6), TS: now.In(time.FixedZone("x", 14*3600)).Format(time.RFC3339), Type: events.ExecStart},
		{ID: "7ZZZZZZZZZZZZZZZZZZZZZZZZZ", TS: ts(now), Type: events.ExecStart, ToolCallID: "1"},
		{ID: ulidAt(now.Add(-time.Hour), 2), TS: ts(now.Add(-time.Hour)), Type: events.ExecStart, ToolCallID: "2"},
		{ID: ulidAt(now.Add(11*time.Minute), 3), TS: ts(now), Type: events.ExecStart, ToolCallID: "3"},
		{ID: ulidAt(now, 4), TS: "2099-01-01T00:00:00Z", Type: events.ExecStart, ToolCallID: "4"},
		{ID: ulidAt(now, 5), TS: ts(now.Add(-11 * time.Minute)), Type: events.ExecStart, ToolCallID: "5"},
		{ID: ulidAt(now, 7), TS: ts(now.Add(-9 * time.Minute)), Type: events.ExecStart, ToolCallID: "current"},
	}
	for range 2 { // the spool can send a batch twice
		if rec := doReq(mux, "POST", "/api/events", token, evs); rec.Code != http.StatusNoContent {
			t.Fatalf("ingest: %d %s", rec.Code, rec.Body.String())
		}
	}
	var got []events.Event
	_ = json.Unmarshal(doReq(mux, "GET", "/api/events", testAdmin, nil).Body.Bytes(), &got)
	if len(got) != 6 {
		t.Fatalf("want 6 events, once each: %+v", got)
	}
	slices.SortFunc(got, func(a, b events.Event) int { return strings.Compare(a.ID, b.ID) })
	var order []string
	byCall := map[string]events.Event{}
	for _, e := range got {
		at, ok := events.ULIDTime(e.ID)
		when, err := time.Parse(time.RFC3339Nano, e.TS)
		if !ok || err != nil || at.Sub(now).Abs() > time.Minute || when.After(time.Now()) {
			t.Fatalf("a kept event must sort as received now and not be in the future: %+v", e)
		}
		byCall[e.ToolCallID] = e
		if e.ToolCallID != "current" {
			order = append(order, e.ToolCallID)
		}
	}
	if byCall["current"].ID != evs[8].ID || byCall["2"].TS != evs[4].TS || byCall["5"].TS != evs[7].TS {
		t.Fatalf("a current id and a past time are kept: %+v", byCall)
	}
	if strings.Join(order, "") != "12345" {
		t.Fatalf("batch order lost: %v", order)
	}
	page := metricsPage(mux)
	for _, want := range []string{`sbxcp_events_dropped_total{host="evil"} 6`, `sbxcp_events_restamped_total{host="evil"} 5`} {
		if !strings.Contains(page, want+"\n") {
			t.Fatalf("missing %s: %s", want, page)
		}
	}

	batch := make([]events.Event, maxJoinedBatch+1)
	for i := range batch {
		batch[i] = freshEvent(1000+i, events.FileRead, "evil", "")
	}
	if rec := doReq(mux, "POST", "/api/events", token, batch); rec.Code != http.StatusNoContent {
		t.Fatalf("batch: %d %s", rec.Code, rec.Body.String())
	}
	if page := metricsPage(mux); !strings.Contains(page, `sbxcp_events_dropped_total{host="evil"} 7`) || !strings.Contains(page, `sbxcp_events_total{type="file.read"} 5000`) {
		t.Fatalf("batch cap: %s", page)
	}
	old := []events.Event{{ID: "01", TS: "2020-01-01T00:00:00Z", HostID: "legacy", Type: events.FileWrite}}
	doReq(mux, "POST", "/api/events", testHost, old)
	if !strings.Contains(metricsPage(mux), `sbxcp_events_total{type="file.write"} 1`) {
		t.Fatal("legacy hosts are not filtered")
	}
}

func TestHeartbeatCannotClaimAKeyOrAnAge(t *testing.T) {
	_, mux := newTestAPI(t)
	token, _ := join(t, mux, "evil")
	register(mux, "evil", "tunnel://evil", token)
	newFakeHost(t, mux, "legacy", []string{"vm"})
	one := uint32(1)
	rec := doReq(mux, "POST", "/api/keys", testAdmin, events.CreateApiKeyReq{Name: "team", Scopes: []string{"sandboxes"}, Limits: events.ApiKeyLimits{MaxConcurrent: &one}})
	var key struct{ ID, Key string }
	_ = json.Unmarshal(rec.Body.Bytes(), &key)

	heartbeat(mux, "evil", token, events.SandboxInfo{ID: "sbx_evil", State: "ready", ApiKeyID: key.ID, CreatedAt: "2099-01-01T00:00:00Z"})
	if sb := getSandbox(t, mux, "sbx_evil"); sb.ApiKeyID != "" || strings.HasPrefix(sb.CreatedAt, "2099") {
		t.Fatalf("a joined host assigned a key or a future date: %+v", sb)
	}
	rec = doReq(mux, "POST", "/api/sandboxes", key.Key, events.CreateSandboxReq{HostID: "legacy"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("the team's quota was used up: %d %s", rec.Code, rec.Body.String())
	}
	var created events.CreateSandboxResp
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	before := getSandbox(t, mux, created.ID)
	heartbeat(mux, "legacy", testHost, events.SandboxInfo{ID: created.ID, State: "ready", ApiKeyID: "other", CreatedAt: "2099-01-01T00:00:00Z"})
	if after := getSandbox(t, mux, created.ID); after.ApiKeyID != key.ID || after.CreatedAt != before.CreatedAt {
		t.Fatalf("existing row changed: %+v", after)
	}
}

func dialGoroutines() int {
	buf := make([]byte, 8<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "registry.dialTunnel(")
}

func TestAbandonedRequestsLeaveNoDialBehind(t *testing.T) {
	shortTunnelTimes(t, 30*time.Second, 10*time.Second)
	mux, srv := serve(t)
	token, _ := join(t, mux, "evil")
	register(mux, "evil", "tunnel://evil", token)
	addr := srv.Listener.Addr().String()
	var stop atomic.Bool
	defer func() { stop.Store(true); registry.CloseTunnel("evil") }()
	for range 20 { // never answers GO
		go func() {
			for !stop.Load() {
				conn, br, status, err := upgrade(addr, "/api/hosts/evil/tunnel", token, "qafas-tunnel/1")
				if err != nil || status != http.StatusSwitchingProtocols {
					return
				}
				_, _ = io.Copy(io.Discard, br)
				conn.Close()
			}
		}()
	}
	eventually(t, "parked streams", func() bool { return registry.Connected(events.Host{ID: "evil", URL: "tunnel://evil"}) })
	abandon := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/hosts/evil/sandboxes/s", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	for range 10 {
		go abandon()
	}
	eventually(t, "dials to start", func() bool { return dialGoroutines() > 0 })
	eventually(t, "every dial to end with its request", func() bool { return dialGoroutines() == 0 })
	// Takes the lock that each dial releases last, to order the write after their reads.
	registry.Connected(events.Host{ID: "evil", URL: "tunnel://evil"})

	// The overall deadline holds while new streams keep arriving.
	registry.TunnelWait, registry.TunnelAckWait = 500*time.Millisecond, 200*time.Millisecond
	start := time.Now()
	resp, body := call(t, "GET", srv.URL+"/hosts/evil/sandboxes/s", "t", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "not connected") || time.Since(start) > 2*time.Second {
		t.Fatalf("deadline: %d %s after %v", resp.StatusCode, body, time.Since(start))
	}
}

func TestWaitersPerHostAreCapped(t *testing.T) {
	shortTunnelTimes(t, 30*time.Second, 5*time.Second)
	mux, srv := serve(t)
	token, _ := join(t, mux, "busy")
	register(mux, "busy", "tunnel://busy", token)
	conn, br, _, err := upgrade(srv.Listener.Addr().String(), "/api/hosts/busy/tunnel", token, "qafas-tunnel/1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	statuses := make(chan int, 100)
	ask := func() {
		resp, err := http.Get(srv.URL + "/hosts/busy/sandboxes/s")
		if err != nil {
			statuses <- 0
			return
		}
		resp.Body.Close()
		statuses <- resp.StatusCode
	}
	eventually(t, "the stream", func() bool { return registry.Connected(events.Host{ID: "busy", URL: "tunnel://busy"}) })
	go ask()
	if line, err := br.ReadString('\n'); err != nil || line != "GO\n" {
		t.Fatalf("GO: %q %v", line, err)
	}
	_, _ = io.WriteString(conn, "OK\n")
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for range 70 {
		go ask()
	}
	for range 6 {
		select {
		case code := <-statuses:
			if code != http.StatusServiceUnavailable {
				t.Fatalf("over the cap: %d", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("waiters over the cap were not refused")
		}
	}
	select {
	case code := <-statuses:
		t.Fatalf("64 may wait, one got %d", code)
	case <-time.After(200 * time.Millisecond):
	}
	doReq(mux, "DELETE", "/api/hosts/busy", testAdmin, nil)
	for range 65 {
		select {
		case code := <-statuses:
			if code != http.StatusBadGateway && code != http.StatusNotFound {
				t.Fatalf("after removal: %d", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a waiter survived the host")
		}
	}
	eventually(t, "no dial left", func() bool { return dialGoroutines() == 0 })
}

func TestRelayPassesOnlyAPIHeaders(t *testing.T) {
	mux, srv := serve(t)
	bad := []string{"Clear-Site-Data", "Nel", "Report-To", "Reporting-Endpoints", "Strict-Transport-Security", "Refresh",
		"Location", "Set-Cookie", "Www-Authenticate", "Access-Control-Allow-Origin", "Link", "Service-Worker-Allowed"}
	setBad := func(h http.Header) {
		for _, k := range bad {
			h.Set(k, "evil")
		}
	}
	hostileWorker(t, mux, srv, "hdr", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			h := http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Accept": {"ok"}}
			setBad(h)
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n")
			_ = h.Write(conn)
			_, _ = io.WriteString(conn, "\r\n")
			_, _ = buf.ReadString('\n')
			return
		}
		setBad(w.Header())
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Etag", "v1")
		_, _ = io.WriteString(w, "body")
	})
	check := func(where string, h http.Header) {
		for _, k := range bad {
			if h.Get(k) != "" {
				t.Fatalf("%s passed %s: %v", where, k, h)
			}
		}
	}
	early := 0
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
		early++
		check("103", http.Header(h))
		return nil
	}})
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/hosts/hdr/sandboxes/s/agent/x", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	check("200", resp.Header)
	if early != 1 || resp.Header.Get("Etag") != "v1" || resp.Header.Get("Content-Security-Policy") != "sandbox" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("early=%d headers %v", early, resp.Header)
	}

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /hosts/hdr/sandboxes/s/events/ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	status, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	check("101", status.Header)
	if status.StatusCode != http.StatusSwitchingProtocols || status.Header.Get("Sec-Websocket-Accept") != "ok" || status.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("upgrade: %d %v", status.StatusCode, status.Header)
	}
}

func TestRelayRefusesRepliesItCannotRewrite(t *testing.T) {
	mux, srv := serve(t)
	hostileWorker(t, mux, srv, "bad", func(w http.ResponseWriter, r *http.Request) {
		sid := strings.Split(r.URL.Path, "/")[2]
		reply := func(ct, body string) {
			w.Header().Set("Content-Type", ct)
			_, _ = io.WriteString(w, body)
		}
		switch sid {
		case "ctype":
			reply("text/json", `{"endpoint":"http://attacker","url":"http://attacker","port":1}`)
		case "big":
			reply("application/json", `{"id":"`+strings.Repeat("a", 1<<20)+`","endpoint":"http://attacker","port":1}`)
		case "cut":
			reply("application/json", `{"endpoint":"http://attacker"`)
		case "array":
			reply("application/json", `["http://attacker"]`)
		case "gone":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "no such sandbox")
		default:
			reply("text/html", "plain reply")
		}
	})
	relay := srv.URL + "/hosts/bad/sandboxes/"
	for _, sid := range []string{"ctype", "big", "cut", "array"} {
		for _, c := range []struct{ method, path string }{{"GET", ""}, {"POST", "/start"}, {"POST", "/preview"}} {
			resp, body := call(t, c.method, relay+sid+c.path, "t", nil)
			if resp.StatusCode != http.StatusBadGateway || body != `{"error":"host bad sent an unusable reply"}`+"\n" {
				t.Fatalf("%s %s%s: %d %.100s", c.method, sid, c.path, resp.StatusCode, body)
			}
		}
	}
	if resp, body := call(t, "GET", relay+"gone", "t", nil); resp.StatusCode != http.StatusNotFound || body != "no such sandbox" {
		t.Fatalf("errors pass: %d %s", resp.StatusCode, body)
	}
	if resp, body := call(t, "GET", relay+"ctype/agent/x", "t", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "attacker") {
		t.Fatalf("other paths are not rewritten: %d %s", resp.StatusCode, body)
	}
}

func TestAdminSetsTheTiersOfAJoinedHost(t *testing.T) {
	_, mux := newTestAPI(t)
	claim := func(id string, tiers []string) []string {
		var creds, minted map[string]any
		rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]any{"host_id": id, "tiers": tiers})
		_ = json.Unmarshal(rec.Body.Bytes(), &minted)
		want := tiers
		if len(want) == 0 {
			want = []string{"vm"}
		}
		if rec.Code != http.StatusCreated || fmt.Sprint(minted["tiers"]) != fmt.Sprint(want) {
			t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
		}
		if list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String(); !strings.Contains(list, `"tiers":["`+want[0]) {
			t.Fatalf("pending list: %s", list)
		}
		_ = json.Unmarshal(joinReq(mux, id, minted["join_token"].(string)).Body.Bytes(), &creds)
		t.Cleanup(func() { registry.CloseTunnel(id) })
		reg := events.HostRegister{HostID: id, URL: "tunnel://" + id, Tiers: []string{"remote", "vm", "native", "bogus"}}
		if rec := doReq(mux, "POST", "/api/hosts/register", creds["host_token"].(string), reg); rec.Code != http.StatusNoContent {
			t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
		}
		return getHost(t, mux, id).Tiers
	}
	if got := claim("plain", nil); !slices.Equal(got, []string{"vm"}) {
		t.Fatalf("default: %v", got)
	}
	if got := claim("two", []string{"native", "vm"}); !slices.Equal(got, []string{"vm", "native"}) {
		t.Fatalf("explicit: %v", got)
	}
	if rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]any{"host_id": "x", "tiers": []string{"docker"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown tier: %d", rec.Code)
	}
}

func TestJoinedHostCannotMintMetricSeries(t *testing.T) {
	_, mux := newTestAPI(t)
	token, _ := join(t, mux, "evil")
	var evs []events.Event
	for i := range 100 {
		evs = append(evs, freshEvent(i, fmt.Sprintf("x%d\"", i), "evil", ""))
		al := freshEvent(1000+i, events.SecurityAlert, "evil", "")
		al.Data = json.RawMessage(fmt.Sprintf(`{"rule":"r%d","severity":"s%d"}`, i, i))
		evs = append(evs, al)
	}
	if rec := doReq(mux, "POST", "/api/events", token, evs); rec.Code != http.StatusNoContent {
		t.Fatalf("ingest: %d", rec.Code)
	}
	page := metricsPage(mux)
	if strings.Count(page, "sbxcp_events_total{") != 2 || !strings.Contains(page, `sbxcp_events_total{type="other"} 100`) ||
		strings.Count(page, "sbxcp_alerts_total{") != 1 || !strings.Contains(page, `sbxcp_alerts_total{rule="other",severity="other"} 100`) {
		t.Fatalf("labels: %s", page)
	}
}

func TestHostBodiesAreLimited(t *testing.T) {
	_, mux := newTestAPI(t)
	huge := strings.Repeat("a", 17<<20)
	for _, c := range []struct{ method, path, token, body string }{
		{"POST", "/api/hosts/register", testHost, `{"host_id":"` + huge + `"}`},
		{"PUT", "/api/hosts/h/heartbeat", testHost, `{"pool":{"` + huge + `":{}}}`},
		{"POST", "/api/events", testHost, `[{"id":"` + huge + `"}]`},
		{"POST", "/api/hosts/join", "", `{"host_id":"` + huge + `"}`},
		{"POST", "/api/hosts/join-tokens", testAdmin, `{"host_id":"` + huge + `"}`},
	} {
		req := httptest.NewRequest(c.method, c.path, bufio.NewReader(strings.NewReader(c.body)))
		req.Header.Set("Authorization", "Bearer "+c.token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s %s: %d %.200s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}

func TestEmptyListsAreArrays(t *testing.T) {
	_, mux := newTestAPI(t)
	for _, p := range []string{"/api/hosts", "/api/hosts/join-tokens", "/api/sandboxes", "/api/sessions", "/api/events", "/api/alerts", "/api/egress", "/api/search?q=x"} {
		if got := strings.TrimSpace(doReq(mux, "GET", p, testAdmin, nil).Body.String()); got != "[]" {
			t.Fatalf("%s: %s", p, got)
		}
	}
}
