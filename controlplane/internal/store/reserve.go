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

// Reserve holds capacity and quota; `admit` runs in the transaction, so creates serialise.
func (s *Store) Reserve(ctx context.Context, hostID string, sb events.SandboxInfo,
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO reservations(id,host_id,api_key_id,cpus,mem_mib,pi_session,name,labels,size,limits,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))`, id, hostID, sb.ApiKeyID, sb.Limits.Cpus, sb.Limits.MemMiB,
		sb.PiSession, sb.Name, string(labels), sb.Size, string(limits)); err != nil {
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

// Abandon keeps the reservation, so a heartbeat can match a create that the worker still finishes.
func (s *Store) Abandon(reservation string) { s.waiting.Delete(reservation) }

type reservation struct {
	id, apiKeyID, name, labels, size, limits, createdAt string
}

// adopt claims an unknown sandbox only when exactly one open reservation matches its session.
func (s *Store) adopt(ctx context.Context, tx *sql.Tx, hostID string, sbs []events.SandboxInfo) error {
	rows, err := tx.QueryContext(ctx, `SELECT pi_session,id,api_key_id,name,labels,size,limits,created_at FROM reservations
		WHERE host_id=? AND `+freshReservation, hostID)
	if err != nil {
		return err
	}
	defer rows.Close()
	open := map[string][]reservation{}
	for rows.Next() {
		var session string
		var r reservation
		if err := rows.Scan(&session, &r.id, &r.apiKeyID, &r.name, &r.labels, &r.size, &r.limits, &r.createdAt); err != nil {
			return err
		}
		open[session] = append(open[session], r)
	}
	if err := rows.Err(); err != nil || len(open) == 0 {
		return err
	}
	unknown := map[string][]int{}
	for i, sb := range sbs {
		var known bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sandboxes WHERE id=?)`, sb.ID).Scan(&known); err != nil {
			return err
		}
		if !known {
			unknown[sb.PiSession] = append(unknown[sb.PiSession], i)
		}
	}
	awaited := func(r reservation) bool { _, ok := s.waiting.Load(r.id); return ok }
	for session, found := range unknown {
		candidates := open[session]
		switch {
		case len(candidates) == 0:
		case len(candidates) > 1 || len(found) > 1:
			if slices.ContainsFunc(candidates, func(r reservation) bool { return !awaited(r) }) {
				for _, i := range found {
					slog.Default().Warn("sandbox stays without an owner: more than one create or sandbox matches its session",
						"host_id", hostID, "sandbox_id", sbs[i].ID, "pi_session", session)
				}
			}
		case !awaited(candidates[0]) && (candidates[0].name == "" || candidates[0].name == sbs[found[0]].Name):
			r, sb := candidates[0], &sbs[found[0]]
			sb.ApiKeyID, sb.Size, sb.CreatedAt = r.apiKeyID, r.size, r.createdAt
			if r.name != "" {
				sb.Name = r.name
			}
			var labels map[string]string
			if err := json.Unmarshal([]byte(r.labels), &labels); err != nil {
				return err
			}
			if len(labels) > 0 {
				sb.Labels = labels
			}
			if err := json.Unmarshal([]byte(r.limits), &sb.Limits); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, r.id); err != nil {
				return err
			}
			slog.Default().Info("sandbox attached to its create", "host_id", hostID, "sandbox_id", sb.ID, "api_key_id", r.apiKeyID)
		}
	}
	return nil
}

// A heartbeat can insert the row first without an owner; never take another host's or owner's row.
func (s *Store) CommitSandbox(ctx context.Context, reservation string, sb events.SandboxInfo, hostID string) error {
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM reservations WHERE id=?`, reservation); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO sandboxes(`+sandboxInsertCols+`) VALUES(`+sandboxInsertPlaceholders+`)
		ON CONFLICT(id) DO UPDATE SET api_key_id=excluded.api_key_id, pi_session=excluded.pi_session, name=excluded.name,
			labels=CASE WHEN excluded.labels != '{}' THEN excluded.labels ELSE sandboxes.labels END
		WHERE sandboxes.host_id=excluded.host_id AND COALESCE(sandboxes.api_key_id,'')=''`, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errors.New("the worker answered with the id of another sandbox")
	}
	return tx.Commit()
}
