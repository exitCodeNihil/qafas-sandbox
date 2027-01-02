package registry

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func TestParkKeepsTheNewestSixteen(t *testing.T) {
	const id = "park-cap"
	defer CloseTunnel(id)
	host := events.Host{ID: id, URL: "tunnel://" + id}
	if Connected(host) {
		t.Fatal("connected with no stream")
	}
	var workers []net.Conn
	for range maxParked + 1 {
		cp, worker := net.Pipe()
		Park(id, cp)
		workers = append(workers, worker)
	}
	_ = workers[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := workers[0].Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the oldest stream must be closed, got %v", err)
	}
	tunnelMu.Lock()
	n := len(tunnels[id].parked)
	tunnelMu.Unlock()
	if n != maxParked || !Connected(host) {
		t.Fatalf("parked %d, connected %v", n, Connected(host))
	}
}
