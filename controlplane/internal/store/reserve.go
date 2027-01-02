package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

// This must be longer than the 600 s pod wait plus one heartbeat, to match a lost reply.
const freshReservation = `julianday(created_at) >= julianday('now','-20 minutes')`

// CreateRequest matches a repeat of a create; both fields are empty without a request_id.
type CreateRequest struct{ ID, Hash string }

// Reserve holds capacity and quota; `admit` runs in the transaction, so creates serialise.
func (s *Store) Reserve(ctx context.Context, hostID string, sb events.SandboxInfo, req CreateRequest,
	admit func(live, createdLastHour int, committed events.HostCommitted) error) (string, error) {
	labels, err := json.Marshal(sb.Labels)
	if err != nil {
		return "", err
	}
	limits, err := json.Marshal(sb.Limits)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE NOT `+freshReservation); err != nil {
		return "", err
	}
	var live, lastHour int
	if sb.ApiKeyID != "" {
		if live, lastHour, err = keyCounts(ctx, tx, sb.ApiKeyID, "-1 hours"); err != nil {
			return "", err
		}
	}
	committed, err := committedByHost(ctx, tx)
	if err != nil {
		return "", err
	}
	if err := admit(live, lastHour, committed[hostID]); err != nil {
		return "", err
	}
	id := events.NewULID()
	if _, err := tx.ExecContext(ctx, `INSERT INTO reservations(id,host_id,api_key_id,cpus,mem_mib,pi_session,name,labels,size,limits,
			request_id,request_hash,boot_id,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,COALESCE((SELECT boot_id FROM hosts WHERE id=?),''),strftime('%Y-%m-%dT%H:%M:%fZ','now'))`,
		id, hostID, sb.ApiKeyID, sb.Limits.Cpus, sb.Limits.MemMiB, sb.PiSession, sb.Name, string(labels), sb.Size, string(limits),
		req.ID, req.Hash, hostID); err != nil {
		return "", err
	}
	// Mark before the commit, so no heartbeat sees the row as abandoned.
	s.waiting.Store(id, true)
	if err := tx.Commit(); err != nil {
		s.waiting.Delete(id)
		return "", err
	}
	return id, nil
}

func (s *Store) Release(ctx context.Context, reservation string) error {
	defer s.waiting.Delete(reservation)
	_, err := s.db.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, reservation)
	return err
}

// Abandon keeps the reservation for a heartbeat, unless the worker registered again.
func (s *Store) Abandon(ctx context.Context, reservation string) error {
	// Delete first, so a concurrent register drops it itself.
	s.waiting.Delete(reservation)
	_, err := s.db.ExecContext(ctx, `DELETE FROM reservations WHERE id=? AND EXISTS(SELECT 1 FROM hosts
		WHERE hosts.id=reservations.host_id AND hosts.boot_id!='' AND hosts.boot_id!=reservations.boot_id)`, reservation)
	return err
}

// A new worker process runs no old create, so drop what nobody awaits.
func (s *Store) dropDeadReservations(ctx context.Context, tx *sql.Tx, hostID, bootID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM reservations WHERE host_id=? AND boot_id!=?`, hostID, bootID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var dead []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if _, awaited := s.waiting.Load(id); !awaited {
			dead = append(dead, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range dead {
		if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

type Request struct {
	Hash      string
	SandboxID string // empty while the create is open
	State     string
	Reply     string // without its token; empty if adopted
	CreatedAt string
}

// Use one statement, so a concurrent commit cannot slip between the two tables.
const findRequestSQL = `SELECT request_hash,id,state,create_reply,created_at FROM sandboxes
	WHERE api_key_id=?1 AND request_id=?2 AND request_id!=''
	UNION ALL SELECT request_hash,'','','','' FROM reservations
	WHERE api_key_id=?1 AND request_id=?2 AND ` + freshReservation + ` LIMIT 1`

// FindRequest returns nil for an unused request_id.
func (s *Store) FindRequest(ctx context.Context, apiKeyID, requestID string) (*Request, error) {
	var r Request
	err := s.db.QueryRowContext(ctx, findRequestSQL, apiKeyID, requestID).Scan(&r.Hash, &r.SandboxID, &r.State, &r.Reply, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

type reservation struct {
	id, apiKeyID, name, labels, size, limits, requestID, requestHash, createdAt string
}

type unowned struct{ id, name, seen string }

// adopt claims an unowned sandbox only when one unawaited reservation matches its session.
func (s *Store) adopt(ctx context.Context, tx *sql.Tx, hostID string) error {
	open := map[string][]reservation{}
	rows, err := tx.QueryContext(ctx, `SELECT pi_session,id,api_key_id,name,labels,size,limits,request_id,request_hash,created_at
		FROM reservations WHERE host_id=? AND pi_session!='' AND `+freshReservation, hostID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var session string
		var r reservation
		if err := rows.Scan(&session, &r.id, &r.apiKeyID, &r.name, &r.labels, &r.size, &r.limits, &r.requestID, &r.requestHash, &r.createdAt); err != nil {
			return err
		}
		open[session] = append(open[session], r)
	}
	if err := rows.Err(); err != nil || len(open) == 0 {
		return err
	}
	found := map[string][]unowned{}
	sbs, err := tx.QueryContext(ctx, `SELECT pi_session,id,name,unclaimed_since FROM sandboxes
		WHERE host_id=? AND unclaimed_since IS NOT NULL AND state!='destroyed'`, hostID)
	if err != nil {
		return err
	}
	defer sbs.Close()
	for sbs.Next() {
		var session string
		var u unowned
		if err := sbs.Scan(&session, &u.id, &u.name, &u.seen); err != nil {
			return err
		}
		// A sandbox seen before the create cannot be its result.
		if slices.ContainsFunc(open[session], func(r reservation) bool { return r.createdAt <= u.seen }) {
			found[session] = append(found[session], u)
		}
	}
	if err := sbs.Err(); err != nil {
		return err
	}
	awaited := func(r reservation) bool { _, ok := s.waiting.Load(r.id); return ok }
	for session, list := range found {
		candidates := open[session]
		switch {
		case len(candidates) > 1 || len(list) > 1:
			// An awaited reply claims its sandbox by id, so decide later.
			if slices.ContainsFunc(candidates, awaited) {
				continue
			}
			for _, u := range list {
				slog.Default().Warn("sandbox stays without an owner: more than one create or sandbox matches its session",
					"host_id", hostID, "sandbox_id", u.id, "pi_session", session)
				if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET unclaimed_since=NULL WHERE id=?`, u.id); err != nil {
					return err
				}
			}
		case !awaited(candidates[0]) && (candidates[0].name == "" || candidates[0].name == list[0].name):
			r := candidates[0]
			if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET api_key_id=?, name=COALESCE(NULLIF(?,''),name),
					labels=CASE WHEN ? IN ('null','{}') THEN labels ELSE ? END, size=?, limits=?, request_id=?, request_hash=?,
					created_at=?, unclaimed_since=NULL WHERE id=?`,
				r.apiKeyID, r.name, r.labels, r.labels, r.size, r.limits, r.requestID, r.requestHash, r.createdAt, list[0].id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, r.id); err != nil {
				return err
			}
			slog.Default().Info("sandbox attached to its create", "host_id", hostID, "sandbox_id", list[0].id, "api_key_id", r.apiKeyID)
		}
	}
	return nil
}

// CommitSandbox can meet a heartbeat row; never take another host's or owner's row.
func (s *Store) CommitSandbox(ctx context.Context, reservation string, sb events.SandboxInfo, hostID, reply string) error {
	args, err := sandboxInsertArgs(sb, hostID)
	if err != nil {
		return err
	}
	defer s.waiting.Delete(reservation)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var req CreateRequest
	if err := tx.QueryRowContext(ctx, `SELECT request_id,request_hash FROM reservations WHERE id=?`, reservation).
		Scan(&req.ID, &req.Hash); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, reservation); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO sandboxes(`+sandboxInsertCols+`) VALUES(`+sandboxInsertPlaceholders+`)
		ON CONFLICT(id) DO UPDATE SET api_key_id=excluded.api_key_id, pi_session=excluded.pi_session, name=excluded.name,
			labels=CASE WHEN excluded.labels != '{}' THEN excluded.labels ELSE sandboxes.labels END, unclaimed_since=NULL
		WHERE sandboxes.host_id=excluded.host_id AND sandboxes.unclaimed_since IS NOT NULL`, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errors.New("the worker answered with the id of another sandbox")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET request_id=?, request_hash=?, create_reply=? WHERE id=?`,
		req.ID, req.Hash, reply, sb.ID); err != nil {
		return err
	}
	return tx.Commit()
}
