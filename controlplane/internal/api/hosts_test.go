package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
)

func mintJoin(t *testing.T, mux *http.ServeMux, id string) string {
	t.Helper()
	rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": id})
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusCreated || out["host_id"] != id || !strings.HasPrefix(out["join_token"], "qjt_") || len(out["join_token"]) != 52 || out["expires_at"] == "" {
		t.Fatalf("join token: %d %s", rec.Code, rec.Body.String())
	}
	return out["join_token"]
}

func joinReq(mux *http.ServeMux, id, token string) *httptest.ResponseRecorder {
	return doReq(mux, "POST", "/api/hosts/join", "", map[string]string{"host_id": id, "join_token": token})
}

func join(t *testing.T, mux *http.ServeMux, id string) (hostToken, workerToken string) {
	t.Helper()
	rec := joinReq(mux, id, mintJoin(t, mux, id))
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["host_id"] != id || !strings.HasPrefix(out["host_token"], "qht_") || len(out["host_token"]) != 52 || len(out["token"]) != 48 {
		t.Fatalf("join: %d %s", rec.Code, rec.Body.String())
	}
	t.Cleanup(func() { registry.CloseTunnel(id) })
	return out["host_token"], out["token"]
}

func register(mux *http.ServeMux, id, url, token string) int {
	return doReq(mux, "POST", "/api/hosts/register", token, events.HostRegister{HostID: id, URL: url, Backend: "kubernetes", Capacity: 2, Tiers: []string{"vm"}}).Code
}

func heartbeat(mux *http.ServeMux, id, token string, sbs ...events.SandboxInfo) int {
	return doReq(mux, "PUT", "/api/hosts/"+id+"/heartbeat", token, events.Heartbeat{Sandboxes: sbs}).Code
}

func getSandbox(t *testing.T, mux *http.ServeMux, id string) (sb events.SandboxInfo) {
	t.Helper()
	rec := doReq(mux, "GET", "/api/sandboxes/"+id, testAdmin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get %s: %d %s", id, rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sb)
	return sb
}

func getHost(t *testing.T, mux *http.ServeMux, id string) events.Host {
	t.Helper()
	var hosts []events.Host
	_ = json.Unmarshal(doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.Bytes(), &hosts)
	for _, h := range hosts {
		if h.ID == id {
			return h
		}
	}
	t.Fatalf("no host %s in %+v", id, hosts)
	return events.Host{}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

func upgrade(addr, path, token, protocol string) (net.Conn, *bufio.Reader, int, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, nil, 0, err
	}
	_, err = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+addr+"\r\nAuthorization: Bearer "+token+
		"\r\nConnection: Upgrade\r\nUpgrade: "+protocol+"\r\n\r\n")
	if err != nil {
		conn.Close()
		return nil, nil, 0, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, nil, 0, err
	}
	return conn, br, resp.StatusCode, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, errors.New("closed")
	}
}
func (l *chanListener) Close() error   { return nil }
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

func startWorker(t *testing.T, cpAddr, id, token string, h http.Handler, idle int) {
	t.Helper()
	l := &chanListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	var mu sync.Mutex
	var open []net.Conn
	stopped := false
	for range idle {
		go func() {
			for {
				conn, br, status, err := upgrade(cpAddr, "/api/hosts/"+id+"/tunnel", token, "qafas-tunnel/1")
				if err != nil || status != http.StatusSwitchingProtocols {
					return
				}
				mu.Lock()
				if stopped {
					mu.Unlock()
					conn.Close()
					return
				}
				open = append(open, conn)
				mu.Unlock()
				if line, err := br.ReadString('\n'); err != nil || line != "GO\n" {
					return
				}
				if _, err := io.WriteString(conn, "OK\n"); err != nil {
					return
				}
				select {
				case l.conns <- bufConn{conn, br}:
				case <-l.done:
					return
				}
			}
		}()
	}
	t.Cleanup(func() {
		mu.Lock()
		stopped = true
		for _, c := range open {
			c.Close()
		}
		mu.Unlock()
		close(l.done)
		srv.Close()
		registry.CloseTunnel(id)
	})
	eventually(t, "a parked stream", func() bool { return registry.Connected(events.Host{ID: id, URL: "tunnel://" + id}) })
}

type workerHandler struct {
	fake    *fakeQafas
	mu      sync.Mutex
	auth    map[string]string // "METHOD path" -> Authorization
	release chan struct{}
}

func (w *workerHandler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.auth[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization")
	w.mu.Unlock()
	w.fake.mux.ServeHTTP(rw, r)
}

func (w *workerHandler) seen(key string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	v, ok := w.auth[key]
	return v, ok
}

func (w *workerHandler) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.auth)
}

func newWorkerHandler() *workerHandler {
	h := &workerHandler{fake: newFakeQafas(), auth: map[string]string{}, release: make(chan struct{})}
	m := h.fake.mux
	m.HandleFunc("GET /sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "endpoint": "http://10.0.0.9:7700/x", "extra": "kept"})
	})
	m.HandleFunc("/sandboxes/{id}/agent/echo", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		w.Header().Set("Etag", r.URL.RawQuery)
		w.Header().Set("Content-Disposition", r.Method)
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	})
	m.HandleFunc("GET /sandboxes/{id}/agent/stream", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-h.release:
			_, _ = io.WriteString(w, "second\n")
		case <-r.Context().Done():
		}
	})
	m.HandleFunc("GET /sandboxes/{id}/agent/address", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"url": "http://10.0.0.9", "endpoint": "http://10.0.0.9"})
	})
	ws := func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		for {
			line, err := buf.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "echo "+line)
		}
	}
	m.HandleFunc("GET /sandboxes/{id}/agent/exec/ws", ws)
	m.HandleFunc("GET /sandboxes/{id}/events/ws", ws)
	m.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "up 1\n") })
	return h
}

func tunnelSetup(t *testing.T, id string) (mux *http.ServeMux, srv, preview *httptest.Server, worker *workerHandler, hostToken, workerToken string) {
	t.Helper()
	a, mux := newTestAPI(t)
	srv = httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	preview = httptest.NewServer(a.PreviewHandler())
	t.Cleanup(preview.Close)
	a.SetPreview(preview.Listener.Addr().String(), "")
	hostToken, workerToken = join(t, mux, id)
	worker = newWorkerHandler()
	startWorker(t, srv.Listener.Addr().String(), id, hostToken, worker, 4)
	if code := register(mux, id, "tunnel://"+id, hostToken); code != http.StatusNoContent {
		t.Fatalf("register: %d", code)
	}
	return mux, srv, preview, worker, hostToken, workerToken
}

func call(t *testing.T, method, url, token string, body io.Reader) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func createOn(t *testing.T, mux *http.ServeMux, hostID string) (out events.CreateSandboxResp) {
	t.Helper()
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{PiSession: "s", HostID: hostID})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create on %s: %d %s", hostID, rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

func TestJoinTokens(t *testing.T) {
	a, mux := newTestAPI(t)

	if rec := doReq(mux, "POST", "/api/hosts/join-tokens", testHost, map[string]string{"host_id": "c1"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("minting needs admin: %d", rec.Code)
	}
	if rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": "Bad/Id"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", rec.Code)
	}

	old := mintJoin(t, mux, "c1")
	fresh := mintJoin(t, mux, "c1")
	if rec := joinReq(mux, "c1", old); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid join token") {
		t.Fatalf("a replaced token must fail: %d %s", rec.Code, rec.Body.String())
	}
	if rec := joinReq(mux, "c2", fresh); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another id: %d", rec.Code)
	}
	list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String()
	if !strings.Contains(list, `"host_id":"c1"`) || strings.Contains(list, "qjt_") {
		t.Fatalf("list: %s", list)
	}

	codes := make(chan int, 10)
	for range 10 {
		go func() { codes <- joinReq(mux, "c1", fresh).Code }()
	}
	won := 0
	for range 10 {
		if c := <-codes; c == http.StatusOK {
			won++
		} else if c != http.StatusUnauthorized {
			t.Fatalf("concurrent join: %d", c)
		}
	}
	if won != 1 {
		t.Fatalf("a token is single use, %d joins succeeded", won)
	}
	if rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": "c1"}); rec.Code != http.StatusConflict {
		t.Fatalf("joined id: %d", rec.Code)
	}
	register(mux, "legacy", "http://127.0.0.1:1", testHost)
	if rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": "legacy"}); rec.Code != http.StatusConflict {
		t.Fatalf("registered id: %d", rec.Code)
	}

	gone := mintJoin(t, mux, "c3")
	if rec := doReq(mux, "DELETE", "/api/hosts/join-tokens/c3", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete token: %d", rec.Code)
	}
	if rec := joinReq(mux, "c3", gone); rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted token: %d", rec.Code)
	}

	a.SetJoinTTL(-time.Second)
	expired := mintJoin(t, mux, "c4")
	if rec := joinReq(mux, "c4", expired); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token: %d", rec.Code)
	}
	if list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String(); strings.TrimSpace(list) != "[]" {
		t.Fatalf("used and expired tokens are not listed: %s", list)
	}
}

func TestHostTokensAreBoundToTheirID(t *testing.T) {
	_, mux := newTestAPI(t)
	// Someone with the shared token takes the id while the join token is pending.
	join1 := mintJoin(t, mux, "a")
	if register(mux, "a", "http://squatter", testHost) != http.StatusNoContent {
		t.Fatal("legacy register before the join")
	}
	rec := joinReq(mux, "a", join1)
	var creds map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &creds)
	tokA := creds["host_token"]
	if body := doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.String(); strings.Contains(body, "squatter") {
		t.Fatalf("the squatted row must not receive the new token: %s", body)
	}
	tokB, _ := join(t, mux, "b")

	if register(mux, "b", "tunnel://b", tokA) != http.StatusForbidden || register(mux, "a", "tunnel://a", testHost) != http.StatusForbidden {
		t.Fatal("register must bind the token to the id")
	}
	if register(mux, "a", "tunnel://a", tokA) != http.StatusNoContent || register(mux, "b", "tunnel://b", tokB) != http.StatusNoContent {
		t.Fatal("own register")
	}
	if heartbeat(mux, "b", tokA) != http.StatusForbidden || heartbeat(mux, "a", testHost) != http.StatusForbidden || heartbeat(mux, "a", tokA) != http.StatusNoContent {
		t.Fatal("heartbeat must bind the token to the id")
	}
	for _, c := range []struct{ id, token string }{{"b", tokA}, {"a", testHost}} {
		if rec := doReq(mux, "GET", "/api/hosts/"+c.id+"/tunnel", c.token, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("tunnel %s: %d", c.id, rec.Code)
		}
	}
	if register(mux, "x", "http://x", "qht_wrong") != http.StatusUnauthorized || register(mux, "x", "http://x", "") != http.StatusUnauthorized {
		t.Fatal("unknown token")
	}
	if register(mux, "legacy", "http://legacy", testHost) != http.StatusNoContent || heartbeat(mux, "legacy", testHost) != http.StatusNoContent {
		t.Fatal("legacy hosts keep working")
	}

	// Cross-cluster: a must not take over or end b's sandbox.
	if heartbeat(mux, "b", tokB, events.SandboxInfo{ID: "sbx_b", State: "ready"}) != http.StatusNoContent {
		t.Fatal("b heartbeat")
	}
	heartbeat(mux, "a", tokA, events.SandboxInfo{ID: "sbx_b", State: "stopped"})
	heartbeat(mux, "legacy", testHost, events.SandboxInfo{ID: "sbx_b", State: "stopped"})
	evs := []events.Event{
		freshEvent(1, events.SandboxDestroyed, "b", "sbx_b"),
		freshEvent(2, events.ExecStart, "b", "sbx_new"),
	}
	if rec := doReq(mux, "POST", "/api/events", tokA, evs); rec.Code != http.StatusNoContent {
		t.Fatalf("ingest: %d %s", rec.Code, rec.Body.String())
	}
	legacyEvs := []events.Event{{ID: "01C", Type: events.SandboxDestroyed, HostID: "legacy", SandboxID: "sbx_b"}}
	if rec := doReq(mux, "POST", "/api/events", testHost, legacyEvs); rec.Code != http.StatusNoContent {
		t.Fatalf("legacy ingest: %d", rec.Code)
	}
	if sb := getSandbox(t, mux, "sbx_b"); sb.HostID != "b" || sb.State != "ready" {
		t.Fatalf("b's sandbox was touched: %+v", sb)
	}
	var all []events.Event
	_ = json.Unmarshal(doReq(mux, "GET", "/api/events", testAdmin, nil).Body.Bytes(), &all)
	if len(all) != 1 || all[0].ID != evs[1].ID || all[0].HostID != "a" {
		t.Fatalf("want only a's own event, with its host_id overwritten: %+v", all)
	}
	forged := []events.Event{{ID: "01D", Type: events.ExecStart, HostID: "a", SandboxID: "s"}}
	if rec := doReq(mux, "POST", "/api/events", testHost, forged); rec.Code != http.StatusForbidden {
		t.Fatalf("shared token for a joined id: %d", rec.Code)
	}
}

func TestTunnelHost(t *testing.T) {
	mux, srv, preview, worker, hostToken, workerToken := tunnelSetup(t, "east")
	admin := "Bearer " + workerToken

	created := createOn(t, mux, "east")
	sid := created.ID
	endpoint := "http://example.com/hosts/east/sandboxes/" + sid + "/agent"
	if created.Endpoint != endpoint || created.TLSFingerprint != "" || created.HostID != "east" {
		t.Fatalf("create reply: %+v", created)
	}
	if got, _ := worker.seen("POST /sandboxes"); got != admin {
		t.Fatalf("create used %q", got)
	}
	for range 2 {
		if rec := doReq(mux, "POST", "/api/sandboxes/"+sid+"/exec", testAdmin, map[string]string{"cmd": "ls"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stdout":"ok"`) {
			t.Fatalf("exec: %d %s", rec.Code, rec.Body.String())
		}
	}
	if got, _ := worker.seen("POST /sandboxes/" + sid + "/agent/exec"); got != admin {
		t.Fatalf("exec used %q", got)
	}
	if rec := doReq(mux, "GET", "/api/hosts/east/metrics", testAdmin, nil); rec.Body.String() != "up 1\n" {
		t.Fatalf("metrics: %d %s", rec.Code, rec.Body.String())
	}
	if got, _ := worker.seen("GET /metrics"); got != admin {
		t.Fatalf("metrics used %q", got)
	}

	if got := getSandbox(t, mux, sid).Endpoint; got != endpoint {
		t.Fatalf("get endpoint %q", got)
	}
	ev := freshEvent(1, events.ExecStart, "east", sid)
	ev.PiSession = "s"
	evs := []events.Event{ev}
	doReq(mux, "POST", "/api/events", testHost, evs)
	doReq(mux, "POST", "/api/events", hostToken, evs)
	for _, path := range []string{"/api/sandboxes", "/api/sessions/s"} {
		if body := doReq(mux, "GET", path, testAdmin, nil).Body.String(); !strings.Contains(body, endpoint) {
			t.Fatalf("%s: %s", path, body)
		}
	}
	if rec := doReq(mux, "POST", "/api/sandboxes/"+sid+"/start", testAdmin, nil); !strings.Contains(rec.Body.String(), endpoint) {
		t.Fatalf("start reply: %d %s", rec.Code, rec.Body.String())
	}

	h := getHost(t, mux, "east")
	if h.Connection != "tunnel" || !h.Connected || !h.Joined {
		t.Fatalf("host: %+v", h)
	}
	if body := doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.String(); strings.Contains(body, workerToken) {
		t.Fatalf("the worker token leaks: %s", body)
	}

	relay := srv.URL + "/hosts/east/sandboxes/" + sid
	big := strings.Repeat("0123456789abcdef", 1<<19)
	resp, body := call(t, "PUT", relay+"/agent/echo?path=%2Fa&x=1", "scoped-token", strings.NewReader(big))
	if resp.StatusCode != http.StatusOK || body != big {
		t.Fatalf("large body: %d, %d bytes", resp.StatusCode, len(body))
	}
	if resp.Header.Get("Etag") != "path=%2Fa&x=1" || resp.Header.Get("Content-Disposition") != "PUT" {
		t.Fatalf("headers: %v", resp.Header)
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("reply hardening: %v", resp.Header)
	}
	if got, _ := worker.seen("PUT /sandboxes/" + sid + "/agent/echo"); got != "Bearer scoped-token" {
		t.Fatalf("relay used %q", got)
	}

	req, _ := http.NewRequest("GET", relay+"/agent/stream", nil)
	stream, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(stream.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("stream: %q %v", line, err)
	}
	close(worker.release)
	if line, err := br.ReadString('\n'); err != nil || line != "second\n" {
		t.Fatalf("stream: %q %v", line, err)
	}
	stream.Body.Close()

	for _, c := range []struct{ path, token, key, want string }{
		{"/api/sandboxes/" + sid + "/exec/ws", testAdmin, "GET /sandboxes/" + sid + "/agent/exec/ws", admin},
		{"/hosts/east/sandboxes/" + sid + "/events/ws", "scoped-token", "GET /sandboxes/" + sid + "/events/ws", "Bearer scoped-token"},
	} {
		conn, br, status, err := upgrade(srv.Listener.Addr().String(), c.path, c.token, "websocket")
		if err != nil || status != http.StatusSwitchingProtocols {
			t.Fatalf("%s: %d %v", c.path, status, err)
		}
		_, _ = io.WriteString(conn, "hi\n")
		if line, err := br.ReadString('\n'); err != nil || line != "echo hi\n" {
			t.Fatalf("%s: %q %v", c.path, line, err)
		}
		conn.Close()
		if got, _ := worker.seen(c.key); got != c.want {
			t.Fatalf("%s used %q", c.path, got)
		}
	}

	if resp, body := call(t, "GET", preview.URL+"/preview/"+sid+"/3000/x", "", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "port=3000 rest=x") {
		t.Fatalf("preview: %d %s", resp.StatusCode, body)
	}
}

func TestRelayRewritesWorkerAddresses(t *testing.T) {
	mux, srv, preview, _, _, _ := tunnelSetup(t, "rw")
	sid := createOn(t, mux, "rw").ID
	relay := srv.URL + "/hosts/rw/sandboxes/" + sid
	endpoint := srv.URL + "/hosts/rw/sandboxes/" + sid + "/agent"

	_, body := call(t, "POST", relay+"/preview", "scoped", strings.NewReader(`{"port":8080}`))
	var info events.PreviewInfo
	_ = json.Unmarshal([]byte(body), &info)
	if info.URL != preview.URL+"/preview/"+sid+"/8080/" || info.Token != "preview-tok" || info.Port != 8080 {
		t.Fatalf("preview reply: %s", body)
	}
	for _, c := range []struct{ method, url string }{{"GET", relay}, {"POST", relay + "/start"}} {
		resp, body := call(t, c.method, c.url, "scoped", nil)
		var sb events.SandboxInfo
		_ = json.Unmarshal([]byte(body), &sb)
		if resp.StatusCode != http.StatusOK || sb.Endpoint != endpoint || sb.ID != sid || resp.ContentLength != int64(len(body)) {
			t.Fatalf("%s %s: %d %s", c.method, c.url, resp.StatusCode, body)
		}
		if c.method == "GET" && !strings.Contains(body, `"extra":"kept"`) {
			t.Fatalf("unknown fields must survive: %s", body)
		}
	}
	if _, body := call(t, "GET", relay+"/agent/address", "scoped", nil); strings.Count(body, "http://10.0.0.9") != 2 {
		t.Fatalf("other replies are untouched: %s", body)
	}
}

func TestRelayGuards(t *testing.T) {
	mux, srv, _, worker, _, _ := tunnelSetup(t, "guard")
	register(mux, "plain", "http://127.0.0.1:1", testHost)
	for _, host := range []string{"plain", "nope"} {
		if resp, _ := call(t, "GET", srv.URL+"/hosts/"+host+"/sandboxes/s", "t", nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", host, resp.StatusCode)
		}
	}
	before := worker.count()
	for _, suffix := range []string{
		"", "/", "/..", "/%2e%2e", "/%2E%2E/snapshots", "/.%2e/x", "/s/..", "/s/%2e%2e/%2e%2e/snapshots",
		"/s/../../snapshots", "/s/a%2f..%2f..%2fsnapshots", "/s%2f..%2f..%2fpool", "/s/%5c..", "/s/.", "//", "/s/%00",
	} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "GET /hosts/guard/sandboxes"+suffix+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		// The mux redirects to clean a path, and the next request is checked again.
		if resp.StatusCode < 300 {
			t.Fatalf("%q got %d", suffix, resp.StatusCode)
		}
	}
	if worker.count() != before {
		t.Fatalf("a guarded path reached the worker: %v", worker.auth)
	}
	if path, raw, ok := relayPath("/hosts/h/sandboxes/s/agent/a%20b"); !ok || path != "/sandboxes/s/agent/a b" || raw != "/sandboxes/s/agent/a%20b" {
		t.Fatalf("relayPath: %q %q %v", path, raw, ok)
	}
}

func TestTunnelDeadStreams(t *testing.T) {
	wait, ack := registry.TunnelWait, registry.TunnelAckWait
	registry.TunnelWait, registry.TunnelAckWait = 300*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { registry.TunnelWait, registry.TunnelAckWait = wait, ack })

	a, mux := newTestAPI(t)
	srv := httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	token, _ := join(t, mux, "dead")
	register(mux, "dead", "tunnel://dead", token)
	host := events.Host{ID: "dead", URL: "tunnel://dead"}
	park := func() (net.Conn, *bufio.Reader) {
		conn, br, status, err := upgrade(addr, "/api/hosts/dead/tunnel", token, "qafas-tunnel/1")
		if err != nil || status != http.StatusSwitchingProtocols {
			t.Fatalf("park: %d %v", status, err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn, br
	}

	if h := getHost(t, mux, "dead"); h.Connected {
		t.Fatal("connected with no stream")
	}
	if rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{HostID: "dead"}); rec.Code != http.StatusConflict {
		t.Fatalf("placement on an unconnected host: %d %s", rec.Code, rec.Body.String())
	}
	start := time.Now()
	resp, body := call(t, "GET", srv.URL+"/hosts/dead/sandboxes/s", "t", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, `"host dead is not connected"`) || time.Since(start) >= registry.TunnelWait {
		t.Fatalf("no stream: %d %s after %v", resp.StatusCode, body, time.Since(start))
	}

	conn, _ := park()
	eventually(t, "connected", func() bool { return registry.Connected(host) })
	conn.Close()
	eventually(t, "the closed stream to be dropped", func() bool { return !registry.Connected(host) })

	// The newest stream never answers GO, so the older one is used.
	startWorker(t, addr, "dead", token, newWorkerHandler(), 1)
	_, mute := park()
	time.Sleep(50 * time.Millisecond)
	if resp, body := call(t, "GET", srv.URL+"/hosts/dead/sandboxes/s", "t", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("skip the mute stream: %d %s", resp.StatusCode, body)
	}
	if line, err := mute.ReadString('\n'); line != "GO\n" || err != nil {
		t.Fatalf("the mute stream was offered GO first: %q %v", line, err)
	}
	if _, err := mute.ReadByte(); err != io.EOF {
		t.Fatalf("then closed: %v", err)
	}

	if rec := doReq(mux, "GET", "/api/hosts/dead/tunnel", token, nil); rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("no upgrade header: %d", rec.Code)
	}
}

func TestDeleteHost(t *testing.T) {
	a, mux := newTestAPI(t)
	srv := httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(srv.Close)
	token, _ := join(t, mux, "gone")
	register(mux, "gone", "tunnel://gone", token)
	heartbeat(mux, "gone", token, events.SandboxInfo{ID: "sbx_gone", State: "ready"})
	conn, br, _, err := upgrade(srv.Listener.Addr().String(), "/api/hosts/gone/tunnel", token, "qafas-tunnel/1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	eventually(t, "connected", func() bool { return getHost(t, mux, "gone").Connected })

	if rec := doReq(mux, "DELETE", "/api/hosts/gone", token, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a host cannot delete: %d", rec.Code)
	}
	if rec := doReq(mux, "DELETE", "/api/hosts/gone", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("the parked stream must be closed: %v", err)
	}
	if register(mux, "gone", "tunnel://gone", token) != http.StatusUnauthorized || heartbeat(mux, "gone", token) != http.StatusUnauthorized {
		t.Fatal("the token must be revoked")
	}
	if body := doReq(mux, "GET", "/api/hosts", testAdmin, nil).Body.String(); strings.Contains(body, "gone") {
		t.Fatalf("host still listed: %s", body)
	}
	if sb := getSandbox(t, mux, "sbx_gone"); sb.State != "destroyed" {
		t.Fatalf("sandbox: %+v", sb)
	}
	mintJoin(t, mux, "gone")
}

func TestPlacementByHostIDAndDirectHostsAreConnected(t *testing.T) {
	_, mux := newTestAPI(t)
	newFakeHost(t, mux, "one", []string{"vm"})
	newFakeHost(t, mux, "two", []string{"vm"}).createCount = 100
	for _, id := range []string{"one", "two", "one"} {
		if got := createOn(t, mux, id); got.HostID != id || strings.Contains(got.Endpoint, "/hosts/") {
			t.Fatalf("wanted %s: %+v", id, got)
		}
	}
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{HostID: "x"})
	if rec.Code != http.StatusNotFound || strings.TrimSpace(rec.Body.String()) != `{"error":"unknown host \"x\""}` {
		t.Fatalf("unknown host: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{HostID: "one", Isolation: "remote"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("tier error still applies: %d %s", rec.Code, rec.Body.String())
	}
	if h := getHost(t, mux, "one"); h.Connection != "direct" || !h.Connected || h.Joined {
		t.Fatalf("direct host: %+v", h)
	}
	var health map[string]any
	_ = json.NewDecoder(bytes.NewReader(doReq(mux, "GET", "/healthz", "", nil).Body.Bytes())).Decode(&health)
	if health["ok"] != true || health["version"] != events.Version {
		t.Fatalf("healthz: %v", health)
	}
}

func TestJoinHostIDIsALabelValue(t *testing.T) {
	_, mux := newTestAPI(t)
	long := strings.Repeat("a", 63)
	for _, id := range []string{"a", "7", "east-1.prod_eu", long} {
		mintJoin(t, mux, id)
	}
	for _, id := range []string{"", "-a", "a-", "a.", "_a", "a_", "A", "a b", "a/b", long + "a"} {
		rec := doReq(mux, "POST", "/api/hosts/join-tokens", testAdmin, map[string]string{"host_id": id})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "starting and ending with a letter or digit") {
			t.Fatalf("%q: %d %s", id, rec.Code, rec.Body.String())
		}
	}
}

func TestDeleteHostDropsAPendingJoinToken(t *testing.T) {
	_, mux := newTestAPI(t)
	token := mintJoin(t, mux, "never")
	if rec := doReq(mux, "DELETE", "/api/hosts/never", testAdmin, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if list := doReq(mux, "GET", "/api/hosts/join-tokens", testAdmin, nil).Body.String(); strings.TrimSpace(list) != "[]" {
		t.Fatalf("still pending: %s", list)
	}
	if rec := joinReq(mux, "never", token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the removed token still joins: %d", rec.Code)
	}
	mintJoin(t, mux, "never")
}
