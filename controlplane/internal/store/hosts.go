package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

var (
	ErrHostExists      = errors.New("host already exists")
	ErrHostCredentials = errors.New("forbidden")
)

type JoinToken struct {
	HostID    string   `json:"host_id"`
	ExpiresAt string   `json:"expires_at"`
	Tiers     []string `json:"tiers"` // what the host may offer, set by the admin
}

func secretHex() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func hostTokenHash(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (string, error) {
	var h sql.NullString
	err := q.QueryRowContext(ctx, `SELECT host_token_sha256 FROM host_credentials WHERE host_id=?`, id).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return h.String, err
}

// CreateJoinToken replaces a pending token and stores only its hash.
func (s *Store) CreateJoinToken(ctx context.Context, hostID string, tiers []string, ttl time.Duration) (token string, pending JoinToken, err error) {
	tiersJSON, err := json.Marshal(tiers)
	if err != nil {
		return "", pending, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", pending, err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)
		OR EXISTS(SELECT 1 FROM host_credentials WHERE host_id=? AND host_token_sha256 IS NOT NULL)`, hostID, hostID).Scan(&exists); err != nil {
		return "", pending, err
	}
	if exists {
		return "", pending, ErrHostExists
	}
	token = "qjt_" + secretHex()
	pending = JoinToken{HostID: hostID, ExpiresAt: stamp(time.Now().Add(ttl)), Tiers: tiers}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO host_credentials(host_id,join_sha256,join_expires_at,allowed_tiers) VALUES(?,?,?,?)`,
		hostID, sha256Hex(token), pending.ExpiresAt, string(tiersJSON)); err != nil {
		return "", pending, err
	}
	return token, pending, tx.Commit()
}

func (s *Store) ListJoinTokens(ctx context.Context) ([]JoinToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id,join_expires_at,allowed_tiers FROM host_credentials
		WHERE join_sha256 IS NOT NULL AND join_expires_at>? ORDER BY host_id`, stamp(time.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JoinToken{}
	for rows.Next() {
		var t JoinToken
		var tiers string
		if err := rows.Scan(&t.HostID, &t.ExpiresAt, &tiers); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tiers), &t.Tiers); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteJoinToken(ctx context.Context, hostID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM host_credentials WHERE host_id=? AND host_token_sha256 IS NULL`, hostID)
	return err
}

func (s *Store) JoinHost(ctx context.Context, hostID, joinToken string) (hostToken, workerToken string, ok bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", false, err
	}
	defer tx.Rollback()
	hostToken, workerToken = "qht_"+secretHex(), secretHex()
	now := stamp(time.Now())
	res, err := tx.ExecContext(ctx, `UPDATE host_credentials SET join_sha256=NULL, join_expires_at=NULL, host_token_sha256=?, token=?, joined_at=?
		WHERE host_id=? AND join_sha256=? AND join_expires_at>?`,
		sha256Hex(hostToken), workerToken, now, hostID, sha256Hex(joinToken), now)
	if err != nil {
		return "", "", false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", "", false, err
	}
	// A row registered with the shared token must not get the new worker token.
	if err := removeHost(ctx, tx, hostID); err != nil {
		return "", "", false, err
	}
	return hostToken, workerToken, true, tx.Commit()
}

func (s *Store) HostByToken(ctx context.Context, hostToken string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT host_id FROM host_credentials WHERE host_token_sha256=?`, sha256Hex(hostToken)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *Store) HostJoined(ctx context.Context, id string) (bool, error) {
	h, err := hostTokenHash(ctx, s.db, id)
	return h != "", err
}

// RegisterHost upserts h only if hostToken still owns the id; "" is the shared token.
func (s *Store) RegisterHost(ctx context.Context, h events.HostRegister, hostToken string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	have, err := hostTokenHash(ctx, tx, h.HostID)
	if err != nil {
		return err
	}
	want := ""
	if hostToken != "" {
		want = sha256Hex(hostToken)
	}
	if have != want {
		return ErrHostCredentials
	}
	if hostToken != "" {
		var tiers string
		if err := tx.QueryRowContext(ctx, `SELECT allowed_tiers FROM host_credentials WHERE host_id=?`, h.HostID).Scan(&tiers); err != nil {
			return err
		}
		var allowed []string
		if err := json.Unmarshal([]byte(tiers), &allowed); err != nil {
			return err
		}
		h.Tiers = slices.DeleteFunc(slices.Clone(h.Tiers), func(t string) bool { return !slices.Contains(allowed, t) })
	}
	if err := upsertHost(ctx, tx, h); err != nil {
		return err
	}
	return tx.Commit()
}

func removeHost(ctx context.Context, x execer, id string) error {
	if _, err := x.ExecContext(ctx, `DELETE FROM hosts WHERE id=?`, id); err != nil {
		return err
	}
	_, err := x.ExecContext(ctx, `UPDATE sandboxes SET state='destroyed', destroyed_at=COALESCE(destroyed_at, strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		state_changed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE host_id=? AND state!='destroyed'`, id)
	return err
}

// DeleteHost also marks the host's sandboxes destroyed.
func (s *Store) DeleteHost(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := removeHost(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_credentials WHERE host_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// OwnedEvents drops events that name another host's sandbox when either host has joined.
func (s *Store) OwnedEvents(ctx context.Context, evs []events.Event) ([]events.Event, error) {
	type key struct{ sandbox, host string }
	foreign := map[key]bool{}
	out := evs[:0:0]
	for _, e := range evs {
		k := key{e.SandboxID, e.HostID}
		bad, seen := foreign[k]
		if !seen && e.SandboxID != "" {
			if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sandboxes s JOIN host_credentials c
				ON c.host_token_sha256 IS NOT NULL AND c.host_id IN (s.host_id, ?) WHERE s.id=? AND s.host_id!=?)`,
				e.HostID, e.SandboxID, e.HostID).Scan(&bad); err != nil {
				return nil, err
			}
			foreign[k] = bad
		}
		if !bad {
			out = append(out, e)
		}
	}
	return out, nil
}
