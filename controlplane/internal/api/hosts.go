package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/store"
)

const tunnelProtocol = "qafas-tunnel/1"

// The worker uses a joined host id as a Kubernetes label value.
var hostIDRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

// SetJoinTTL wires SBX_JOIN_TTL_SECS.
func (a *API) SetJoinTTL(d time.Duration) { a.joinTTL = d }

func (a *API) hostRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/hosts/join-tokens", a.adminAuth(a.handleCreateJoinToken))
	mux.HandleFunc("GET /api/hosts/join-tokens", a.adminAuth(a.handleListJoinTokens))
	mux.HandleFunc("DELETE /api/hosts/join-tokens/{id}", a.adminAuth(a.handleDeleteJoinToken))
	mux.HandleFunc("POST /api/hosts/join", a.handleJoin) // the join token is the auth
	mux.HandleFunc("DELETE /api/hosts/{id}", a.adminAuth(a.handleDeleteHost))
	mux.HandleFunc("GET /api/hosts/{id}/tunnel", a.hostAuth(a.handleTunnel))
	// The relay has no control-plane auth, because the worker checks the sandbox token.
	mux.HandleFunc("/hosts/{id}/sandboxes/{sid}", a.handleRelay)
	mux.HandleFunc("/hosts/{id}/sandboxes/{sid}/{rest...}", a.handleRelay)
}

func (a *API) handleCreateJoinToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostID string   `json:"host_id"`
		Tiers  []string `json:"tiers"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !hostIDRe.MatchString(req.HostID) {
		writeErr(w, http.StatusBadRequest, errors.New("invalid host_id: 1 to 63 of a-z, 0-9, '.', '_' or '-', starting and ending with a letter or digit"))
		return
	}
	if len(req.Tiers) == 0 {
		req.Tiers = []string{events.IsolationVm}
	}
	for _, t := range req.Tiers {
		if t != events.IsolationNative && t != events.IsolationVm && t != events.IsolationRemote {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("unknown tier %q", t))
			return
		}
	}
	token, pending, err := a.store.CreateJoinToken(r.Context(), req.HostID, req.Tiers, a.joinTTL)
	if errors.Is(err, store.ErrHostExists) {
		writeErr(w, http.StatusConflict, fmt.Errorf("host %q is already registered: remove the host first", req.HostID))
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"host_id": pending.HostID, "join_token": token, "expires_at": pending.ExpiresAt, "tiers": pending.Tiers})
}

func (a *API) handleListJoinTokens(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListJoinTokens(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) handleDeleteJoinToken(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteJoinToken(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostID    string `json:"host_id"`
		JoinToken string `json:"join_token"`
	}
	if !decodeLimited(w, r, &req, maxBulkBody) {
		return
	}
	hostToken, workerToken, ok, err := a.store.JoinHost(r.Context(), req.HostID, req.JoinToken)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusUnauthorized, errors.New("invalid join token"))
		return
	}
	registry.CloseTunnel(req.HostID) // close shared-token streams
	a.log.Info("host joined", "host_id", req.HostID)
	writeJSON(w, http.StatusOK, map[string]string{"host_id": req.HostID, "host_token": hostToken, "token": workerToken})
}

func (a *API) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.store.DeleteHost(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	registry.CloseTunnel(id)
	a.log.Info("host removed", "host_id", id)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.hostMayAct(w, r, id) {
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), tunnelProtocol) {
		writeErr(w, http.StatusUpgradeRequired, errors.New("upgrade to "+tunnelProtocol+" required"))
		return
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		writeErr(w, http.StatusHTTPVersionNotSupported, errors.New("the tunnel needs HTTP/1.1"))
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+tunnelProtocol+"\r\n\r\n")
	if err != nil || buf.Reader.Buffered() > 0 {
		conn.Close()
		return
	}
	registry.Park(id, conn)
	// The host can be removed or joined while this request upgrades.
	if ok, err := a.hostAllowed(r, id); err != nil || !ok {
		registry.CloseTunnel(id)
	}
}

// relayPath returns false when the path can leave /sandboxes/{sid}.
func relayPath(escaped string) (path, raw string, ok bool) {
	parts := strings.Split(escaped, "/")
	if len(parts) < 5 || parts[3] != "sandboxes" || parts[4] == "" {
		return "", "", false
	}
	plain := slices.Clone(parts[3:])
	for i, p := range plain {
		s, err := url.PathUnescape(p)
		if err != nil || s == "." || s == ".." || strings.ContainsAny(s, "/\\\x00") {
			return "", "", false
		}
		plain[i] = s
	}
	return "/" + strings.Join(plain, "/"), "/" + strings.Join(parts[3:], "/"), true
}

// ponytail: no per-client stream limit; upgrade: add one if the relay faces untrusted networks.
func (a *API) handleRelay(w http.ResponseWriter, r *http.Request) {
	host, err := a.store.GetHost(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if host == nil || !registry.IsTunnel(host) {
		writeErr(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	path, raw, ok := relayPath(r.URL.EscapedPath())
	if !ok {
		writeErr(w, http.StatusBadRequest, errors.New("bad path"))
		return
	}
	base, transport := registry.Route(host)
	target, err := url.Parse(base)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	parts := strings.Split(path, "/")
	sid, verb := parts[2], ""
	if len(parts) > 3 {
		verb = parts[3]
	}
	var woken *events.SandboxInfo
	if relayWakes("stopped", verb) {
		sb, err := a.store.GetSandbox(r.Context(), sid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if sb != nil && sb.HostID == host.ID && relayWakes(sb.State, verb) {
			if !a.roomToStart(w, r, sb, host) {
				return
			}
			woken = sb
		}
	}
	rewrite := a.relayRewrite(r, path, host.ID, sid)
	proxy := &httputil.ReverseProxy{
		Transport:    transport,
		ErrorHandler: a.proxyError(host.ID),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = target.Scheme, target.Host, target.Host
			p.Out.URL.Path, p.Out.URL.RawPath, p.Out.URL.RawQuery = path, raw, p.In.URL.RawQuery
			if rewrite != nil {
				p.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// ReverseProxy writes an upgrade reply without filterWriter.
			if resp.StatusCode == http.StatusSwitchingProtocols {
				apiHeadersOnly(resp.Header)
			}
			if woken != nil && (resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode/100 == 2) {
				a.woke(r.Context(), woken)
			}
			// `/agent/proxy` errors belong to the sandbox's app.
			if !(verb == "agent" && len(parts) > 4 && parts[4] == "proxy") {
				a.hideRelayFault(host.ID, resp)
			}
			if rewrite == nil || resp.StatusCode < 200 || resp.StatusCode > 299 {
				return nil
			}
			if t, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); t != "application/json" {
				return errBadReply
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxRewritten+1))
			resp.Body.Close()
			if err != nil || len(body) > maxRewritten {
				return errBadReply
			}
			body, ok := rewrite(body)
			if !ok {
				return errBadReply
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		},
	}
	proxy.ServeHTTP(filterWriter{w, apiHeadersOnly}, r)
}

func relayWakes(state, verb string) bool {
	switch state {
	case "stopped":
		return verb == "agent" || verb == "start" || verb == "processes" // POST /preview only makes a token
	case "archived":
		return verb == "start"
	}
	return false
}

const maxRewritten = 1 << 20

var errBadReply = errors.New("unusable reply from the host")

// Replies share the dashboard origin, so pass only the headers an API reply needs.
var relayHeaders = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Transfer-Encoding", "Cache-Control", "Etag", "Last-Modified",
	"Date", "Content-Disposition", "Content-Range", "Accept-Ranges", "Upgrade", "Connection",
}

func apiHeadersOnly(h http.Header) {
	for k := range h {
		if !slices.Contains(relayHeaders, k) && !strings.HasPrefix(k, "Sec-Websocket-") {
			delete(h, k)
		}
	}
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
}

// filterWriter filters every status line, 1xx too.
type filterWriter struct {
	http.ResponseWriter
	filter func(http.Header)
}

func (w filterWriter) WriteHeader(code int) {
	w.filter(w.Header())
	w.ResponseWriter.WriteHeader(code)
}

func (w filterWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// relayRewrite replaces in-cluster addresses in three replies; nil keeps the reply.
func (a *API) relayRewrite(r *http.Request, path, hostID, sid string) func([]byte) ([]byte, bool) {
	sandbox := "/sandboxes/" + sid
	switch {
	case r.Method == http.MethodPost && path == sandbox+"/preview":
		return func(body []byte) ([]byte, bool) {
			var p struct {
				Port uint16 `json:"port"`
			}
			if json.Unmarshal(body, &p) != nil || p.Port == 0 {
				return nil, false
			}
			return withString(body, "url", a.previewURL(r, sid, p.Port))
		}
	case r.Method == http.MethodGet && path == sandbox, r.Method == http.MethodPost && path == sandbox+"/start":
		return func(body []byte) ([]byte, bool) {
			return withString(body, "endpoint", tunnelEndpoint(r, hostID, sid))
		}
	}
	return nil
}

func (a *API) proxyError(hostID string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		a.log.Warn("proxy to host failed", "host_id", hostID, "err", err)
		switch {
		case errors.Is(err, registry.ErrNotConnected), errors.Is(err, registry.ErrBusy):
			hostError(w, r, hostID, err)
		case errors.Is(err, errBadReply):
			writeErr(w, http.StatusBadGateway, fmt.Errorf("host %s sent an unusable reply", hostID))
		default:
			writeErr(w, http.StatusBadGateway, fmt.Errorf("host %s is unreachable", hostID))
		}
	}
}

func tunnelEndpoint(r *http.Request, hostID, sandboxID string) string {
	return publicBaseURL(r) + "/hosts/" + url.PathEscape(hostID) + "/sandboxes/" + url.PathEscape(sandboxID) + "/agent"
}

func (a *API) relayEndpoints(r *http.Request, list []events.SandboxInfo) error {
	hosts, err := a.store.ListHosts(r.Context())
	if err != nil {
		return err
	}
	tunnel := map[string]bool{}
	for i := range hosts {
		tunnel[hosts[i].ID] = registry.IsTunnel(&hosts[i])
	}
	for i := range list {
		if tunnel[list[i].HostID] {
			list[i].Endpoint = tunnelEndpoint(r, list[i].HostID, list[i].ID)
		}
	}
	return nil
}

// withString sets one top-level string and keeps the other fields.
func withString(body []byte, key, value string) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		return nil, false
	}
	obj[key], _ = json.Marshal(value)
	out, err := json.Marshal(obj)
	return out, err == nil
}
