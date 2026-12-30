package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestShutdownClosesBothListenersAtOnce(t *testing.T) {
	entered, release := make(chan struct{}, 2), make(chan struct{})
	slow := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "done")
	})
	var servers []*http.Server
	var addrs []string
	replies := make(chan string, 2)
	for range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := &http.Server{Handler: slow}
		go func() { _ = s.Serve(l) }()
		servers, addrs = append(servers, s), append(addrs, l.Addr().String())
		go func() {
			resp, err := http.Get("http://" + l.Addr().String())
			if err != nil {
				replies <- err.Error()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			replies <- string(b)
		}()
		<-entered
	}
	done := make(chan struct{})
	go func() {
		shutdown(slog.New(slog.DiscardHandler), 10*time.Second, servers)
		close(done)
	}()
	// Both refuse while a request is still in flight on each.
	for _, addr := range addrs {
		deadline := time.Now().Add(2 * time.Second)
		for {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				break
			}
			c.Close()
			if time.Now().After(deadline) {
				t.Fatalf("%s still accepts during shutdown", addr)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	close(release)
	for range 2 {
		if got := <-replies; got != "done" {
			t.Fatalf("in-flight request: %q", got)
		}
	}
	<-done
}
