package registry

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

// ponytail: raw upgraded streams fail through WebSocket-only proxies; upgrade: WebSocket binary frames.

const (
	maxParked    = 16
	maxWaiters   = 64
	tunnelScheme = "tunnel://"
	tunnelBase   = "http://tunnel"
)

var (
	TunnelWait    = 10 * time.Second // to get a usable stream
	TunnelAckWait = 5 * time.Second  // for "OK" after "GO"
	// A worker replaces a parked stream within 35 s, so an older one is dead.
	tunnelParkedMax = 90 * time.Second
)

var (
	ErrNotConnected = errors.New("host is not connected")
	ErrBusy         = errors.New("host has too many requests waiting")
)

type hostTunnel struct {
	parked    []*stream // newest last
	active    map[*stream]struct{}
	arrived   chan struct{} // closed and replaced when a stream is parked
	waiters   int
	transport *http.Transport
}

type callerKey struct{}

// The transport detaches a dial from its request, so pass the request context as a value.
type callerTransport struct{ *http.Transport }

func (c callerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return c.Transport.RoundTrip(r.WithContext(context.WithValue(r.Context(), callerKey{}, r.Context())))
}

var (
	tunnelMu sync.Mutex
	tunnels  = map[string]*hostTunnel{}
)

// tunnelFor needs tunnelMu held.
func tunnelFor(id string) *hostTunnel {
	t := tunnels[id]
	if t == nil {
		t = &hostTunnel{active: map[*stream]struct{}{}, arrived: make(chan struct{})}
		t.transport = &http.Transport{
			DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return dialTunnel(ctx, id) },
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
			DisableCompression:  true,
		}
		tunnels[id] = t
	}
	return t
}

type stream struct {
	net.Conn
	hostID string
	ack    chan error
}

func (s *stream) Close() error {
	tunnelMu.Lock()
	if t := tunnels[s.hostID]; t != nil {
		delete(t.active, s)
	}
	tunnelMu.Unlock()
	return s.Conn.Close()
}

// await owns the first read: an EOF while parked, or the "OK" after "GO".
func (s *stream) await() {
	var b [3]byte
	_, err := io.ReadFull(s.Conn, b[:])
	if err == nil && string(b[:]) != "OK\n" {
		err = errors.New("tunnel: bad handshake")
	}
	if unpark(s) {
		s.Conn.Close()
	}
	s.ack <- err
}

func unpark(s *stream) bool {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	t := tunnels[s.hostID]
	if t == nil {
		return false
	}
	for i, p := range t.parked {
		if p == s {
			t.parked = append(t.parked[:i], t.parked[i+1:]...)
			return true
		}
	}
	return false
}

func Park(hostID string, conn net.Conn) {
	s := &stream{Conn: conn, hostID: hostID, ack: make(chan error, 1)}
	_ = conn.SetDeadline(time.Now().Add(tunnelParkedMax))
	var oldest *stream
	tunnelMu.Lock()
	t := tunnelFor(hostID)
	t.parked = append(t.parked, s)
	if len(t.parked) > maxParked {
		oldest, t.parked = t.parked[0], t.parked[1:]
	}
	close(t.arrived)
	t.arrived = make(chan struct{})
	tunnelMu.Unlock()
	if oldest != nil {
		oldest.Conn.Close()
	}
	go s.await()
}

func (s *stream) open(ctx context.Context) error {
	_ = s.Conn.SetDeadline(time.Now().Add(TunnelAckWait))
	if _, err := io.WriteString(s.Conn, "GO\n"); err != nil {
		return err
	}
	select {
	case err := <-s.ack:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.Conn.SetDeadline(time.Time{})
}

// dialTunnel waits only while streams are in use, because the worker replaces them.
func dialTunnel(ctx context.Context, id string) (net.Conn, error) {
	if caller, ok := ctx.Value(callerKey{}).(context.Context); ok {
		ctx = caller
	}
	ctx, cancel := context.WithTimeoutCause(ctx, TunnelWait, ErrNotConnected)
	defer cancel()
	var counted *hostTunnel // one waiter place per dial
	defer func() {
		tunnelMu.Lock()
		defer tunnelMu.Unlock()
		if counted != nil {
			counted.waiters--
		}
	}()
	for {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		tunnelMu.Lock()
		t := tunnelFor(id)
		if n := len(t.parked); n > 0 {
			s := t.parked[n-1]
			t.parked = t.parked[:n-1]
			t.active[s] = struct{}{}
			tunnelMu.Unlock()
			if s.open(ctx) == nil {
				return s, nil
			}
			s.Close()
			continue
		}
		if len(t.active) == 0 {
			tunnelMu.Unlock()
			return nil, ErrNotConnected
		}
		if counted != t {
			if t.waiters >= maxWaiters {
				tunnelMu.Unlock()
				return nil, ErrBusy
			}
			t.waiters++
			counted = t
		}
		arrived := t.arrived
		tunnelMu.Unlock()
		select {
		case <-arrived:
		case <-ctx.Done():
		}
	}
}

func CloseTunnel(hostID string) {
	tunnelMu.Lock()
	t := tunnels[hostID]
	delete(tunnels, hostID)
	var conns []net.Conn
	if t != nil {
		for _, s := range t.parked {
			conns = append(conns, s.Conn)
		}
		for s := range t.active {
			conns = append(conns, s.Conn)
		}
		close(t.arrived) // wakes waiters
	}
	tunnelMu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	if t != nil {
		t.transport.CloseIdleConnections()
	}
}

func IsTunnel(h *events.Host) bool { return strings.HasPrefix(h.URL, tunnelScheme) }

func Streams(hostID string) events.TunnelStreams {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	t := tunnels[hostID]
	if t == nil {
		return events.TunnelStreams{}
	}
	return events.TunnelStreams{Parked: len(t.parked), Active: len(t.active)}
}

// A tunnel host is connected when a stream is parked or in use.
func Connected(h events.Host) bool {
	if !IsTunnel(&h) {
		return HostState(h, time.Now()) == "live"
	}
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	t := tunnels[h.ID]
	return t != nil && len(t.parked)+len(t.active) > 0
}

// Route picks a tunnel by h.ID, never by the registered URL.
func Route(h *events.Host) (base string, rt http.RoundTripper) {
	if !IsTunnel(h) {
		return h.URL, TransportFor(h)
	}
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	return tunnelBase, callerTransport{tunnelFor(h.ID).transport}
}

// Bearer returns the host's own token once joined, else the shared one.
func Bearer(h *events.Host, shared string) string {
	return "Bearer " + cmp.Or(h.WorkerToken, shared)
}
