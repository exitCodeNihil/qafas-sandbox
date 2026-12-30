package store

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func TestDatabaseIsOwnerOnly(t *testing.T) {
	for name, existing := range map[string]bool{"new": false, "existing": true} {
		path := filepath.Join(t.TempDir(), "sbx.db")
		if existing {
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, p := range []string{path, path + "-wal", path + "-shm"} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s: %s is %o", name, filepath.Base(p), info.Mode().Perm())
			}
		}
	}
}

// Rows an older control plane stored for an event without data must not break any reader.
func TestReadersSkipUnreadableRows(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, typ := range []string{"security.alert", "exec.end", "egress.deny", "process.start"} {
		for j, data := range []any{"", "not json", nil} {
			if _, err := s.db.Exec(`INSERT INTO events(id,ts,host_id,sandbox_id,pi_session,tool_call_id,type,data) VALUES(?,?,'h','sbx','s','',?,?)`,
				string(rune('A'+i))+string(rune('0'+j)), "2026-01-01T00:00:00.000Z", typ, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	good := []events.Event{{ID: "Z", TS: "2026-01-01T00:00:00.000Z", PiSession: "s", SandboxID: "sbx", Type: events.SecurityAlert, Data: json.RawMessage(`{}`)}}
	if err := s.InsertEvents(ctx, good); err != nil {
		t.Fatal(err)
	}
	check := func(name string, v any, err error) {
		if err == nil {
			_, err = json.Marshal(v)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, read := range map[string]func() (any, error){
		"alerts":       func() (any, error) { return s.ListAlerts(ctx, "", "", "", "", 0) },
		"by severity":  func() (any, error) { return s.ListAlerts(ctx, "critical", "", "", "", 0) },
		"events":       func() (any, error) { return s.ListEvents(ctx, nil, "", "", "", 0) },
		"egress":       func() (any, error) { return s.ListEgressEvents(ctx, 0, "", "") },
		"sandbox":      func() (any, error) { return s.ListEventsForSandbox(ctx, "sbx", "", 0) },
		"session list": func() (any, error) { return s.ListSessions(ctx, 0, "", "") },
		"session":      func() (any, error) { return s.GetSession(ctx, "s") },
		"all":          func() (any, error) { return s.ListAllSessionEvents(ctx, "s") },
		"search":       func() (any, error) { return s.Search(ctx, "", 0) },
		"processes":    func() (any, error) { return s.ListProcessesForSession(ctx, "s") },
		"stats":        func() (any, error) { return s.Stats(ctx) },
		"deny burst": func() (any, error) {
			return s.CheckDenyBurst(ctx, []events.Event{{Type: events.EgressDeny, SandboxID: "sbx"}})
		},
	} {
		v, err := read()
		check(name, v, err)
	}
	if list, _ := s.ListEvents(ctx, nil, "", "", "", 0); len(list) != 1 || list[0].ID != "Z" {
		t.Fatalf("bad rows must be skipped: %+v", list)
	}
}

func TestHostListingSurvivesSameNamedColumns(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, col := range []string{"id", "url", "backend", "capacity", "pool", "last_seen", "tiers", "tls_fingerprint", "policy", "caps"} {
		if _, err := s.db.Exec(`ALTER TABLE host_credentials ADD COLUMN ` + col + ` TEXT`); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertHost(ctx, events.HostRegister{HostID: "h", URL: "http://h", Backend: "podman"}); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListHosts(ctx); err != nil || len(list) != 1 || list[0].URL != "http://h" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if h, err := s.GetHost(ctx, "h"); err != nil || h == nil || h.ID != "h" {
		t.Fatalf("get: %+v %v", h, err)
	}
}
