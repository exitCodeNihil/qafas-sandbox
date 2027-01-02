package store

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

func TestHotQueriesUseAnIndex(t *testing.T) {
	s := newTestStore(t)
	for name, q := range map[string]struct {
		sql  string
		args []any
	}{
		"heartbeat reconcile": {reconcileSQL(2), []any{"h", "a", "b"}},
		"committed":           {committedSQL, nil},
		"key counts":          {keyCountsSQL, []any{"k", "-1 hours"}},
		"metrics count":       {countSandboxesSQL, nil},
		"sweep":               {sweepSandboxesSQL, []any{"2026-01-01", 10}},
		"keep totals":         {keepTotalsSQL, []any{"2026-01-01", 10}},
		"request_id":          {findRequestSQL, []any{"k", "r"}},
		"unclaimed":           {`SELECT id FROM sandboxes WHERE host_id=? AND unclaimed_since IS NOT NULL AND state!='destroyed'`, []any{"h"}},
		"sweep events":        {sweepEventsSQL, []any{"2026-01-01", 10}},
		"list by state":       {`SELECT id FROM sandboxes WHERE state=?`, []any{"ready"}},
		"list by key":         {`SELECT id FROM sandboxes WHERE api_key_id=? ORDER BY created_at DESC`, []any{"k"}},
		"session sandboxes":   {`SELECT id FROM sandboxes WHERE pi_session=? ORDER BY created_at DESC`, []any{"s"}},
		"recent events":       {`SELECT COUNT(*) FROM events WHERE ts>=?`, []any{"2026-01-01"}},
	} {
		rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+q.sql, q.args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		for _, step := range plan {
			table := strings.Contains(step, " sandboxes") || strings.Contains(step, " events")
			if table && !strings.Contains(step, "INDEX") && !strings.Contains(step, "PRIMARY KEY") {
				t.Errorf("%s reads the whole table: %q of %q", name, step, plan)
			}
		}
	}
}

func TestSweepRemovesOldDestroyedSandboxesInBatches(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -31).Format("2006-01-02T15:04:05.000Z")
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	add := func(id, state, destroyed string) {
		if _, err := tx.Exec(`INSERT INTO sandboxes(id,state,created_at,destroyed_at) VALUES(?,?,?,NULLIF(?,''))`, id, state, old, destroyed); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2*sweepBatch + 5 {
		add(fmt.Sprintf("gone%d", i), "destroyed", old)
	}
	add("undated", "destroyed", "")
	add("recent", "destroyed", now)
	add("live", "ready", "")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SweepRetention(ctx, 30); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := s.db.QueryRow(`SELECT group_concat(id) FROM (SELECT id FROM sandboxes ORDER BY id)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "live,recent" {
		t.Fatalf("left: %.200s", left)
	}
}

func TestSweepRemovesOldEventsAndTheirSearchRowsInBatches(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -31).Format("2006-01-02T15:04:05.000Z")
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	var evs []events.Event
	for i := range 2*sweepBatch + 5 {
		evs = append(evs, events.Event{ID: fmt.Sprintf("old%05d", i), TS: old, Type: events.ExecStart, Data: []byte(`{}`)})
	}
	// Store an older event after a newer one, as a restamped event is.
	evs = append(evs, events.Event{ID: "new", TS: now, Type: events.ExecStart, Data: []byte(`{}`)},
		events.Event{ID: "late", TS: old, Type: events.ExecStart, Data: []byte(`{}`)})
	if err := s.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	n, err := s.SweepRetention(ctx, 30)
	if err != nil || n != int64(2*sweepBatch+6) {
		t.Fatalf("deleted %d %v", n, err)
	}
	for _, table := range []string{"events", "events_fts"} {
		var left string
		if err := s.db.QueryRow(`SELECT group_concat(id) FROM ` + table).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left != "new" {
			t.Fatalf("%s keeps %.200s", table, left)
		}
	}
}

func TestOpenersOfOneFreshDatabaseWaitForEachOther(t *testing.T) {
	for range 10 {
		path := filepath.Join(t.TempDir(), "t.db")
		errs := make(chan error, 6)
		for range 6 {
			go func() {
				s, err := Open(path)
				if err == nil {
					err = s.Close()
				}
				errs <- err
			}()
		}
		for range 6 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTheTableScanRunsOnlyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	var logs bytes.Buffer
	def := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(def)
	open := func() *Store {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if _, err := s.db.Exec(`INSERT INTO events(id,ts,type,data) VALUES('A','2026-01-01T00:00:00.000Z','exec.end','not json'); PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for i, want := range []int{1, 1} {
		open().Close()
		if n := strings.Count(logs.String(), "unreadable data"); n != want {
			t.Fatalf("start %d: scanned %d times", i+1, n)
		}
	}
}

func TestAReplayedEventChangesNothing(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateSandbox(ctx, events.SandboxInfo{ID: "sbx", State: "destroyed"}, "h"); err != nil {
		t.Fatal(err)
	}
	ev := events.Event{ID: "new", Origin: "old", HostID: "h", SandboxID: "sbx", TS: "2026-01-01T00:00:00.000Z", Type: events.SandboxStarted, Data: []byte(`{}`)}
	added, err := s.InsertNewEvents(ctx, []events.Event{ev})
	if err != nil || len(added) != 1 {
		t.Fatalf("%v %v", added, err)
	}
	ev.ID = "newer"
	if added, err = s.InsertNewEvents(ctx, []events.Event{ev}); err != nil || len(added) != 0 {
		t.Fatalf("a replay: %v %v", added, err)
	}
	if sb, err := s.GetSandbox(ctx, "sbx"); err != nil || sb.State != "destroyed" {
		t.Fatalf("a late event must not change the state: %+v %v", sb, err)
	}
}
