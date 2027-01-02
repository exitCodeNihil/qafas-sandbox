package api

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/registry"
	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/store"
)

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	requestPoll = 100 * time.Millisecond
	// Must match the default of qafas SBX_TOKEN_TTL_SECS.
	sandboxTokenTTL = 12 * time.Hour
)

func requestHash(req events.CreateSandboxReq) string {
	req.RequestID = ""
	body, _ := json.Marshal(req)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// claimRequest answers a repeat; for a new request_id it holds other repeats until release.
func (a *API) claimRequest(w http.ResponseWriter, r *http.Request, apiKeyID string, req store.CreateRequest) (release func(), answered bool) {
	deadline := time.After(a.createWait)
	for {
		release = a.claim(apiKeyID + "/" + req.ID)
		prior, err := a.store.FindRequest(r.Context(), apiKeyID, req.ID)
		if err == nil && prior == nil {
			return release, false
		}
		release()
		switch {
		case err != nil:
			writeErr(w, http.StatusInternalServerError, err)
		case prior.Hash != req.Hash:
			writeErr(w, http.StatusConflict, errors.New("request_id reuse with a different request"))
		case prior.SandboxID == "": // the first create is still open
			select {
			case <-time.After(requestPoll):
				continue
			case <-deadline:
				stillStarting(w, req.ID)
			case <-r.Context().Done():
			}
		case prior.State == "destroyed":
			writeErr(w, http.StatusConflict, errors.New("this request_id was used for a sandbox that is gone"))
		default:
			a.writeExisting(w, r, prior)
		}
		return nil, true
	}
}

func (a *API) claim(key string) (release func()) {
	for {
		mine := make(chan struct{})
		other, taken := a.claims.LoadOrStore(key, mine)
		if !taken {
			return sync.OnceFunc(func() { a.claims.Delete(key); close(mine) })
		}
		<-other.(chan struct{})
	}
}

func stillStarting(w http.ResponseWriter, requestID string) {
	body := map[string]string{"error": "the sandbox is still starting"}
	if requestID != "" {
		body["request_id"] = requestID
	}
	writeJSON(w, http.StatusGatewayTimeout, body)
}

// The stored reply must never contain the sandbox token.
func storedReply(resp *events.CreateSandboxResp) string {
	kept := *resp
	kept.Token = ""
	body, _ := json.Marshal(kept)
	return string(body)
}

func writeCreated(w http.ResponseWriter, r *http.Request, host *events.Host, resp *events.CreateSandboxResp) {
	if registry.IsTunnel(host) {
		resp.Endpoint, resp.TLSFingerprint = tunnelEndpoint(r, host.ID, resp.ID), ""
		if resp.Info != nil {
			resp.Info.Endpoint = resp.Endpoint
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *API) writeExisting(w http.ResponseWriter, r *http.Request, prior *store.Request) {
	sb, err := a.store.GetSandbox(r.Context(), prior.SandboxID)
	var host *events.Host
	if err == nil && sb != nil {
		host, err = a.store.GetHost(r.Context(), sb.HostID)
	}
	if err != nil || host == nil {
		writeErr(w, http.StatusInternalServerError, cmp.Or(err, errors.New("the sandbox has no host")))
		return
	}
	var resp events.CreateSandboxResp
	if prior.Reply == "" || json.Unmarshal([]byte(prior.Reply), &resp) != nil {
		// An adopted sandbox has no stored reply.
		mode := "mount"
		if host.Caps.Kubernetes || sb.Isolation == events.IsolationRemote {
			mode = "upload"
		}
		resp = events.CreateSandboxResp{ID: sb.ID, Endpoint: sb.Endpoint, Backend: sb.Backend, WorkspacePath: sb.WorkspacePath,
			HostID: sb.HostID, Isolation: sb.Isolation, TLSFingerprint: host.TLSFingerprint, Size: sb.Size, Limits: sb.Limits,
			Info: sb, WorkspaceMode: mode}
	}
	ttl := sandboxTokenTTL
	first, err1 := time.Parse(time.RFC3339Nano, prior.CreatedAt)
	expired, err2 := time.Parse(time.RFC3339Nano, resp.ExpiresAt)
	if d := expired.Sub(first); err1 == nil && err2 == nil && d > 0 && d < ttl {
		ttl = d.Round(time.Minute) // the worker's token TTL can be shorter
	}
	until := time.Now().Add(ttl)
	resp.Token = signed(cmp.Or(host.WorkerToken, a.tokenSecret), resp.ID+":"+strconv.FormatInt(until.Unix(), 10))
	resp.ExpiresAt = until.UTC().Format("2006-01-02T15:04:05.000Z")
	writeCreated(w, r, host, &resp)
}

// signed and verified must match proto::hmac_token.
func signed(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + ":" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verified(secret, token string) (payload string, ok bool) {
	p64, _, _ := strings.Cut(token, ":")
	raw, err := base64.RawURLEncoding.DecodeString(p64)
	return string(raw), err == nil && hmac.Equal([]byte(token), []byte(signed(secret, string(raw))))
}
