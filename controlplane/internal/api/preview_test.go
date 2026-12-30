package api

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

// previewSetup is a control plane with both listeners and one sandbox on a host served by h.
func previewSetup(t *testing.T, h http.HandlerFunc) (a *API, main, preview *httptest.Server, id string) {
	t.Helper()
	a, mux := newTestAPI(t)
	fake := newFakeQafas()
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/preview/") {
			h(w, r)
			return
		}
		fake.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(host.Close)
	registerFakeHost(t, mux, "h1", host.URL, []string{"remote"})
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{Template: "base", PiSession: "t"})
	var created events.CreateSandboxResp
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	main = httptest.NewServer(a.HTTPMiddleware(mux))
	t.Cleanup(main.Close)
	preview = httptest.NewServer(a.PreviewHandler())
	t.Cleanup(preview.Close)
	a.SetPreview(preview.Listener.Addr().String(), "")
	return a, main, preview, created.ID
}

func TestMainListenerOnlyRedirectsPreviews(t *testing.T) {
	var hits atomic.Int32
	_, main, preview, id := previewSetup(t, func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) })
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	path := "/preview/" + id + "/8080/a%20b/c%2Fd?x=1&sbx_preview=tok"
	for _, method := range []string{"GET", "POST", "DELETE"} {
		req, _ := http.NewRequest(method, main.URL+path, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Authorization", "Bearer "+testAdmin)
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := preview.URL + path
		if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusTemporaryRedirect || got != want {
			t.Fatalf("%s: %d %q, want 307 %q", method, resp.StatusCode, got, want)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the main listener reached the sandbox %d times", hits.Load())
	}
}

func TestPreviewListener(t *testing.T) {
	// The token rules of qafas's preview proxy, then a page or a WebSocket echo.
	_, _, preview, id := previewSetup(t, func(w http.ResponseWriter, r *http.Request) {
		name := "sbx_preview_x"
		if q := r.URL.Query().Get("sbx_preview"); q == "good" {
			http.SetCookie(w, &http.Cookie{Name: name, Value: q, Path: r.URL.Path, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
			return
		}
		c, err := r.Cookie(name)
		if r.Header.Get("X-Sbx-Preview") != "good" && (err != nil || c.Value != "good") {
			http.Error(w, "preview token missing", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Upgrade") != "websocket" {
			_, _ = io.WriteString(w, "page")
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
			"Strict-Transport-Security: max-age=9\r\nSet-Cookie: up=1; Domain=example.com\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = rw.WriteString("echo " + line)
		_ = rw.Flush()
	})
	base := preview.URL + "/preview/" + id + "/8080/"
	get := func(c *http.Client, url, header string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", url, nil)
		if header != "" {
			req.Header.Set("X-Sbx-Preview", header)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	if code, _ := get(browser, base, ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := get(http.DefaultClient, base+"?sbx_preview=bad", ""); code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", code)
	}
	if code, body := get(browser, base+"?sbx_preview=good", ""); code != http.StatusOK || body != "page" {
		t.Fatalf("query to cookie: %d %q", code, body)
	}
	if code, body := get(browser, base, ""); code != http.StatusOK || body != "page" {
		t.Fatalf("cookie: %d %q", code, body)
	}
	if code, body := get(http.DefaultClient, base, "good"); code != http.StatusOK || body != "page" {
		t.Fatalf("header: %d %q", code, body)
	}
	addr := preview.Listener.Addr().String()
	conn, _, code, err := upgrade(addr, "/preview/"+id+"/8080/ws", "unused", "websocket")
	if err != nil || code != http.StatusUnauthorized {
		t.Fatalf("websocket without a token: %d %v", code, err)
	}
	conn.Close()
	conn, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /preview/"+id+"/8080/ws HTTP/1.1\r\nHost: "+addr+
		"\r\nX-Sbx-Preview: good\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade: %v %v", resp, err)
	}
	if resp.Header.Get("Strict-Transport-Security") != "" || resp.Header.Get("Set-Cookie") != "up=1" {
		t.Fatalf("upgrade headers: %v", resp.Header)
	}
	_, _ = io.WriteString(conn, "hi\n")
	if line, err := br.ReadString('\n'); err != nil || line != "echo hi\n" {
		t.Fatalf("websocket echo: %q %v", line, err)
	}

	for _, path := range []string{"/", "/healthz", "/api/hosts", "/api/events/stream?token=" + testAdmin, "/api/sandboxes/" + id,
		"/metrics", "/hosts/x/sandboxes/y", "/preview", "/index.html"} {
		req, _ := http.NewRequest("GET", preview.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+testAdmin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("preview listener %s: %d, want 404", path, resp.StatusCode)
		}
	}
}

var scrubbed = []string{"Clear-Site-Data", "Strict-Transport-Security", "Nel", "Report-To", "Reporting-Endpoints", "Service-Worker-Allowed", "Alt-Svc", "Accept-CH"}

func TestPreviewListenerScrubsHeaders(t *testing.T) {
	_, _, preview, id := previewSetup(t, func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		for _, k := range scrubbed {
			h.Set(k, "x")
		}
		h.Add("Set-Cookie", "wide=1; Domain=example.com; Path=/; HttpOnly")
		h.Add("Set-Cookie", "host=2")
		h.Add("Set-Cookie", "not a token=3; Domain=example.com")
		h.Set("X-Kept", "yes")
		w.WriteHeader(http.StatusEarlyHints)
		_, _ = io.WriteString(w, "page")
	})
	resp, err := http.Get(preview.URL + "/preview/" + id + "/8080/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, k := range scrubbed {
		if v := resp.Header.Get(k); v != "" {
			t.Errorf("%s passed: %q", k, v)
		}
	}
	want := []string{"wide=1; Path=/preview/" + id + "/8080/; HttpOnly", "host=2"}
	if got := resp.Header.Values("Set-Cookie"); !slices.Equal(got, want) {
		t.Errorf("Set-Cookie: %q, want %q", got, want)
	}
	if resp.Header.Get("X-Kept") != "yes" {
		t.Error("other headers must pass")
	}
}

func TestPreviewURLsAreOnThePreviewOrigin(t *testing.T) {
	a, mux := newTestAPI(t)
	_ = newFakeHost(t, mux, "h1", []string{"remote"})
	rec := doReq(mux, "POST", "/api/sandboxes", testAdmin, events.CreateSandboxReq{Template: "base", PiSession: "t"})
	var created events.CreateSandboxResp
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	id := created.ID

	for _, c := range []struct{ name, listen, previewURL, publicURL, host, proto, want string }{
		{name: "derived", host: "cp.lan:7800", want: "http://cp.lan:7801"},
		{name: "no port in Host", host: "cp.lan", want: "http://cp.lan:7801"},
		{name: "other preview port", listen: "0.0.0.0:9000", host: "cp.lan:7800", want: "http://cp.lan:9000"},
		{name: "ipv4", host: "10.0.0.5:7800", want: "http://10.0.0.5:7801"},
		{name: "ipv6", host: "[::1]:7800", want: "http://[::1]:7801"},
		{name: "ipv6 without port", host: "[2001:db8::1]", want: "http://[2001:db8::1]:7801"},
		{name: "X-Forwarded-Proto", host: "cp.lan", proto: "https", want: "https://cp.lan:7801"},
		{name: "SBX_PUBLIC_URL", publicURL: "https://sbx.example:8443/base/", host: "internal:7800", want: "https://sbx.example:7801"},
		{name: "SBX_PREVIEW_URL", previewURL: "https://preview.example/", publicURL: "https://sbx.example", host: "[::1]:7800", proto: "https", want: "https://preview.example"},
		{name: "SBX_PREVIEW_URL ipv6", previewURL: "http://[fd00::2]:81", host: "cp.lan:7800", want: "http://[fd00::2]:81"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("SBX_PUBLIC_URL", c.publicURL)
			listen := c.listen
			if listen == "" {
				listen = ":7801"
			}
			a.SetPreview(listen, c.previewURL)
			request := func(method, path, body string) *http.Request {
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Host = c.host
				r.Header.Set("Authorization", "Bearer "+testAdmin)
				r.Header.Set("X-Forwarded-Host", "attacker.example")
				if c.proto != "" {
					r.Header.Set("X-Forwarded-Proto", c.proto)
				}
				return r
			}
			want := c.want + "/preview/" + id + "/8080/"

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, request("POST", "/api/sandboxes/"+id+"/preview", `{"port":8080}`))
			var info events.PreviewInfo
			if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || info.URL != want {
				t.Errorf("api: %d %s, want url %q", rec.Code, rec.Body.String(), want)
			}

			rewrite := a.relayRewrite(request("POST", "/hosts/h1/sandboxes/"+id+"/preview", ""), "/sandboxes/"+id+"/preview", "h1", id)
			body, ok := rewrite([]byte(`{"url":"http://10.0.0.9/x","port":8080}`))
			info = events.PreviewInfo{}
			if err := json.Unmarshal(body, &info); !ok || err != nil || info.URL != want {
				t.Errorf("relay: %s, want url %q", body, want)
			}

			rec = httptest.NewRecorder()
			mux.ServeHTTP(rec, request("GET", "/preview/"+id+"/8080/p?q=1", ""))
			if got := rec.Header().Get("Location"); got != want+"p?q=1" {
				t.Errorf("redirect: %q, want %q", got, want+"p?q=1")
			}
		})
	}
}

func TestMainListenerReplacesAnOldServiceWorker(t *testing.T) {
	var hits atomic.Int32
	_, main, _, id := previewSetup(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	req, _ := http.NewRequest("GET", main.URL+"/preview/"+id+"/8080/sw.js", nil)
	req.Header.Set("Service-Worker", "script")
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	h := resp.Header
	if resp.StatusCode != http.StatusOK || h.Get("Content-Type") != "text/javascript" || h.Get("Service-Worker-Allowed") != "/" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", resp.StatusCode, h)
	}
	if want := "self.oninstall=()=>self.skipWaiting();self.onactivate=()=>self.registration.unregister()"; string(body) != want {
		t.Fatalf("body: %q", body)
	}
	if hits.Load() != 0 {
		t.Fatal("the sandbox was reached")
	}
}

func TestPreviewListenerNeverForwardsAuthorization(t *testing.T) {
	var seen atomic.Value
	_, main, preview, id := previewSetup(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Store([2]string{r.Header.Get("Authorization"), r.Header.Get("Cookie")})
		w.WriteHeader(http.StatusUnauthorized)
	})
	check := func(what string) {
		t.Helper()
		got, ok := seen.Swap([2]string{"unset"}).([2]string)
		if !ok || got[0] != "" || got[1] != "k=v" {
			t.Fatalf("%s: the worker saw Authorization %q, Cookie %q", what, got[0], got[1])
		}
	}
	// Go keeps the bearer across the redirect to another port of the same host.
	for _, url := range []string{main.URL, preview.URL} {
		req, _ := http.NewRequest("GET", url+"/preview/"+id+"/8080/", nil)
		req.Header.Set("Authorization", "Bearer "+testAdmin)
		req.Header.Set("Cookie", "k=v")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		check(url)
	}
	addr := preview.Listener.Addr().String()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /preview/"+id+"/8080/ws HTTP/1.1\r\nHost: "+addr+"\r\nAuthorization: Bearer "+testAdmin+
		"\r\nCookie: k=v\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatal(err)
	}
	check("websocket")
}

func TestPreviewTokenCookieIsSecureOnAnHTTPSOrigin(t *testing.T) {
	var name string
	a, _, preview, id := previewSetup(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", name+"=tok; Path=/x/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "app=1")
	})
	name = "sbx_preview_" + id + "_8080"
	token := name + "=tok; Path=/preview/" + id + "/8080/; HttpOnly"
	for _, c := range []struct {
		what, previewURL, proto string
		secure                  bool
	}{
		{"http", "", "", false},
		{"X-Forwarded-Proto", "", "https", true},
		{"SBX_PREVIEW_URL https", "https://preview.example", "", true},
		{"SBX_PREVIEW_URL http", "http://preview.example", "https", false},
	} {
		a.SetPreview(preview.Listener.Addr().String(), c.previewURL)
		req, _ := http.NewRequest("GET", preview.URL+"/preview/"+id+"/8080/", nil)
		req.Header.Set("X-Forwarded-Proto", c.proto)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := []string{token + "; SameSite=Lax", "app=1"}
		if c.secure {
			want[0] = token + "; Secure; SameSite=Lax"
		}
		if got := resp.Header.Values("Set-Cookie"); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", c.what, got, want)
		}
	}
}
