package service

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/hollis-labs/libs/core/store"

	"github.com/hollis-labs/warden/internal/issuer"
	"github.com/hollis-labs/warden/internal/policy"
)

// Seat is an authority seat: an app principal the owner designated to connect apps to services for them,
// with one click, inside policy.SeatRefusal's limits. Its key is a parent credential family that mints
// aud=warden tokens carrying warden.connect.
type Seat struct {
	ID           string    `json:"id"`
	Principal    string    `json:"principal"`
	Display      string    `json:"display,omitempty"`
	GrantID      string    `json:"grant_id"`
	Family       string    `json:"family"`
	DesignatedBy string    `json:"designated_by"`
	CreatedAt    time.Time `json:"created_at"`
	// LastUsedAt is the seat's last decision; KeyLastUsedAt the last token its warden.connect grant minted.
	LastUsedAt    time.Time `json:"last_used_at,omitzero"`
	KeyLastUsedAt time.Time `json:"key_last_used_at,omitzero"`
	// GrantsCreated counts the grants this seat approved (revoked ones included).
	GrantsCreated int       `json:"grants_created"`
	RevokedAt     time.Time `json:"revoked_at,omitzero"`
	RevokedBy     string    `json:"revoked_by,omitempty"`
	Reason        string    `json:"revoke_reason,omitempty"`
}

// SeatScopes is the seat's grant on Warden: the base scopes plus warden.connect. A seat mints its key's
// tokens with exactly these scopes.
var SeatScopes = []string{policy.SeatScope, "warden.mcp", "warden.read", "warden.request"}

// SeatInput designates a seat.
type SeatInput struct {
	App     string `json:"app"` // the app principal's sub, e.g. app:basalisk-v3
	Display string `json:"display,omitempty"`
}

// SeatKey is a new seat and its key, shown once.
type SeatKey struct {
	Seat             Seat      `json:"seat"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	Family           string    `json:"family"`
	Audience         string    `json:"audience"`
	Scopes           []string  `json:"scopes"`
}

func owner(c Caller) bool { return c.Admin && c.Human }

const seatCols = `id, principal, display, grant_id, family, designated_by, created_at, last_used_at, revoked_at, revoked_by, revoke_reason`

func scanSeat(sc interface{ Scan(...any) error }) (Seat, error) {
	var st Seat
	var created string
	var used, revoked sql.NullString
	if err := sc.Scan(&st.ID, &st.Principal, &st.Display, &st.GrantID, &st.Family, &st.DesignatedBy, &created, &used, &revoked,
		&st.RevokedBy, &st.Reason); err != nil {
		return Seat{}, err
	}
	st.CreatedAt, st.LastUsedAt, st.RevokedAt = parseTS(created), nullTS(used), nullTS(revoked)
	return st, nil
}

// liveSeat returns the principal's live seat, if any.
func (s *Service) liveSeat(ctx context.Context, q store.Querier, sub string) (Seat, bool, error) {
	st, err := scanSeat(q.QueryRowContext(ctx, `SELECT `+seatCols+` FROM seats WHERE principal = ? AND revoked_at IS NULL`, sub))
	if errors.Is(err, sql.ErrNoRows) {
		return Seat{}, false, nil
	}
	if err != nil {
		return Seat{}, false, err
	}
	return st, true, nil
}

// seatFor reports whether c acts as an authority seat: an app principal whose token carries warden.connect
// and that holds a live seat. The owner is never a seat (the owner decides directly).
func (s *Service) seatFor(ctx context.Context, c *Caller) (Seat, bool, error) {
	if c == nil || c.Admin || c.Human || c.Kind != KindApp || !slices.Contains(c.Scopes, policy.SeatScope) {
		return Seat{}, false, nil
	}
	return s.liveSeat(ctx, s.st.Reader(), c.Sub)
}

// checkSeatEnroll refuses (403) what a seat may not do, so a seat's request is decided at once or not at
// all, never queued to Gatecrasher behind the owner's back. A seat admits NEW app principals only: never
// one that exists (itself, one it admitted earlier, or anyone else), because a new family for an existing
// principal mints every grant that principal holds, whoever granted it. A seat connects an existing app
// with a grant on the app's own family instead (CreateRequest).
func (s *Service) checkSeatEnroll(_ context.Context, c Caller, f policy.Facts, _ Principal, exists bool) error {
	if why := policy.SeatRefusal(f); why != "" {
		return wrap(ErrForbidden, "%s", why)
	}
	if c.OnBehalfOf == "" {
		return wrap(ErrInvalid, "an authority seat names the signed-in person it acts for (Warden-On-Behalf-Of)")
	}
	if exists {
		return wrap(ErrForbidden, "%s already exists; an authority seat admits new principals only (connect it with a grant, or the owner approves)", f.Principal)
	}
	return nil
}

// seatOwns reports whether a seat may grant p connections on p's existing families: p is the seat's own
// principal or one this seat admitted, an enabled app, and not another seat.
func (s *Service) seatOwns(ctx context.Context, seat Seat, p Principal) (bool, error) {
	if p.Kind != KindApp || p.Disabled || !strings.HasPrefix(p.Sub, "app:") {
		return false, nil
	}
	if p.Sub == seat.Principal {
		return true, nil
	}
	if _, held, err := s.liveSeat(ctx, s.st.Reader(), p.Sub); err != nil || held {
		return false, err
	}
	admitted, err := s.seatAdmitted(ctx, s.st.Reader(), seat.ID)
	return slices.Contains(admitted, p.Sub), err
}

// seatAdmitted are the principals a seat admitted (approved enrollments it decided).
func (s *Service) seatAdmitted(ctx context.Context, q store.Querier, seatID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT principal FROM requests WHERE action = 'enroll' AND status = 'approved' AND decided_by = ?`, seatID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// seatDecided records a seat decision: the seat's last use and an audit row naming who decided and for whom.
func (s *Service) seatDecided(ctx context.Context, seat Seat, c Caller, r Request, outcome string) error {
	return s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE seats SET last_used_at = ? WHERE id = ?`, ts(s.now()), seat.ID); err != nil {
			return err
		}
		cur, err := s.loadRequest(ctx, tx, r.ID)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, c.Sub, "seat.decide", r.Principal, map[string]any{"seat": seat.ID, "decided_by": seat.ID,
			"on_behalf_of": c.OnBehalfOf, "request": r.ID, "outcome": outcome, "audience": r.Audience, "scopes": r.Scopes, "grant": cur.GrantID})
	})
}

// DesignateSeat makes an app an authority seat and returns its key once. Owner only.
func (s *Service) DesignateSeat(ctx context.Context, c Caller, in SeatInput) (SeatKey, error) {
	if !owner(c) {
		return SeatKey{}, wrap(ErrForbidden, "only the owner designates an authority seat")
	}
	if !ValidSub(in.App) {
		return SeatKey{}, wrap(ErrInvalid, "app must be a principal id, e.g. app:basalisk-v3")
	}
	display := cleanText(in.Display, 128)
	var out SeatKey
	err := s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		out = SeatKey{}
		p, exists, err := s.principal(ctx, tx, in.App)
		if err != nil {
			return err
		}
		if exists && (p.Kind != KindApp || p.Disabled) {
			return wrap(ErrInvalid, "an authority seat is an enabled principal of kind app (%s is %s)", in.App, p.Kind)
		}
		if _, held, xerr := s.liveSeat(ctx, tx, in.App); xerr != nil || held {
			if xerr != nil {
				return xerr
			}
			return wrap(ErrConflict, "%s is already an authority seat", in.App)
		}
		if !exists {
			if err = s.createPrincipal(ctx, tx, Principal{Sub: in.App, Kind: KindApp, Display: display}); err != nil {
				return err
			}
		}
		id := newID("seat")
		if err = s.baseGrant(ctx, tx, in.App, id); err != nil {
			return err
		}
		g, err := s.insertGrant(ctx, tx, newGrant{Principal: in.App, Audience: Audience, Scopes: SeatScopes, Tier: string(policy.Critical),
			Rule: "seat", Approver: c.Sub, RequestID: id, Evidence: map[string]string{"seat_key": id}, TTL: s.cfg.MaxGrantTTL})
		if err != nil {
			return err
		}
		fid, secret, idle, err := s.newFamily(ctx, tx, in.App, "seat:"+id, nil)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err = tx.ExecContext(ctx, `INSERT INTO seats (id, principal, display, grant_id, family, designated_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id, in.App, display, g.ID, fid, c.Sub, ts(now)); err != nil {
			return err
		}
		out = SeatKey{Seat: Seat{ID: id, Principal: in.App, Display: display, GrantID: g.ID, Family: fid, DesignatedBy: c.Sub, CreatedAt: now},
			RefreshToken: secret, RefreshExpiresAt: idle, Family: fid, Audience: Audience, Scopes: SeatScopes}
		return s.audit(ctx, tx, c.Sub, "seat.designate", in.App, map[string]any{"seat": id, "grant": g.ID, "family": fid})
	})
	return out, err
}

// ListSeats lists every seat, newest first, with its use and the number of grants it created. Owner only.
func (s *Service) ListSeats(ctx context.Context, c Caller) ([]Seat, error) {
	if !owner(c) {
		return nil, wrap(ErrForbidden, "only the owner lists authority seats")
	}
	rd := s.st.Reader()
	rows, err := rd.QueryContext(ctx, `SELECT `+seatCols+` FROM seats ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	out := []Seat{}
	for rows.Next() {
		st, xerr := scanSeat(rows)
		if xerr != nil {
			_ = rows.Close()
			return nil, xerr
		}
		out = append(out, st)
	}
	_ = rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		var used sql.NullString
		if err = rd.QueryRowContext(ctx, `SELECT last_used_at FROM grants WHERE id = ?`, out[i].GrantID).Scan(&used); err != nil &&
			!errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out[i].KeyLastUsedAt = nullTS(used)
		gs, xerr := s.seatGrants(ctx, rd, out[i], false)
		if xerr != nil {
			return nil, xerr
		}
		out[i].GrantsCreated = len(gs)
	}
	return out, nil
}

// seatGrants are the grants a seat approved (approver is the seat id; live only, with liveOnly).
func (s *Service) seatGrants(ctx context.Context, q store.Querier, st Seat, liveOnly bool) ([]Grant, error) {
	query := `SELECT ` + grantCols + ` FROM grants WHERE approver = ?`
	if liveOnly {
		query += ` AND revoked_at IS NULL`
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY created_at`, st.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Grant
	for rows.Next() {
		g, xerr := scanGrant(rows)
		if xerr != nil {
			return nil, xerr
		}
		if g.Seat == st.ID {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// RevokeSeatResult is a revoked seat and the grants revoked with it.
type RevokeSeatResult struct {
	Seat          Seat     `json:"seat"`
	RevokedGrants []string `json:"revoked_grants"`
	// DisabledPrincipals are the principals the seat admitted, disabled with revoke_grants.
	DisabledPrincipals []string `json:"disabled_principals"`
}

// RevokeSeat ends a seat at once: its warden.connect grant and its key's family are revoked, so every token
// the key minted is denied. With revokeGrants, every grant the seat approved is revoked too. Owner only.
func (s *Service) RevokeSeat(ctx context.Context, c Caller, id, reason string, revokeGrants bool) (RevokeSeatResult, error) {
	if !owner(c) {
		return RevokeSeatResult{}, wrap(ErrForbidden, "only the owner revokes an authority seat")
	}
	reason = cleanText(firstNonEmpty(reason, "seat revoked by "+c.Sub), 256)
	var out RevokeSeatResult
	err := s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		out = RevokeSeatResult{RevokedGrants: []string{}, DisabledPrincipals: []string{}}
		st, err := scanSeat(tx.QueryRowContext(ctx, `SELECT `+seatCols+` FROM seats WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if st.RevokedAt.IsZero() {
			now := s.now()
			if _, err = tx.ExecContext(ctx, `UPDATE seats SET revoked_at = ?, revoked_by = ?, revoke_reason = ? WHERE id = ?`,
				ts(now), c.Sub, reason, id); err != nil {
				return err
			}
			st.RevokedAt, st.RevokedBy, st.Reason = now, c.Sub, reason
			if err = s.revokeGrantTx(ctx, tx, st.GrantID, reason, c.Sub, nil); err != nil {
				return err
			}
			if err = s.revokeFamilyTx(ctx, tx, st.Family, reason, c.Sub); err != nil {
				return err
			}
		}
		if revokeGrants {
			gs, xerr := s.seatGrants(ctx, tx, st, true)
			if xerr != nil {
				return xerr
			}
			for _, g := range gs {
				if err = s.revokeGrantTx(ctx, tx, g.ID, reason, c.Sub, map[string]any{"seat": id}); err != nil {
					return err
				}
				out.RevokedGrants = append(out.RevokedGrants, g.ID)
			}
			// Everything the seat admitted goes too: the principals (disabled, every credential family
			// revoked, their sub denied), so no family obtained through the seat outlives it.
			admitted, xerr := s.seatAdmitted(ctx, tx, st.ID)
			if xerr != nil {
				return xerr
			}
			for _, sub := range admitted {
				if sub == st.Principal {
					continue
				}
				if err = s.disableTx(ctx, tx, sub, reason, c.Sub, map[string]any{"seat": id}); err != nil {
					return err
				}
				out.DisabledPrincipals = append(out.DisabledPrincipals, sub)
			}
		}
		out.Seat = st
		return s.audit(ctx, tx, c.Sub, "seat.revoke", st.Principal, map[string]any{"seat": id, "reason": reason, "revoke_grants": revokeGrants,
			"revoked_grants": out.RevokedGrants, "disabled_principals": out.DisabledPrincipals})
	})
	if err != nil {
		return RevokeSeatResult{}, err
	}
	return out, s.reloadDeny(ctx)
}

// revokeGrantTx revokes one grant inside tx and denies every unexpired token it minted.
func (s *Service) revokeGrantTx(ctx context.Context, tx store.Tx, id, reason, actor string, extra map[string]any) error {
	var principal string
	if err := tx.QueryRowContext(ctx, `SELECT principal FROM grants WHERE id = ?`, id).Scan(&principal); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	now := s.now()
	res, err := tx.ExecContext(ctx, `UPDATE grants SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`, ts(now), reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // already revoked
	}
	var last sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT MAX(expires_at) FROM minted WHERE grant_id = ?`, id).Scan(&last); err != nil {
		return err
	}
	if until := nullTS(last); until.After(now) {
		if err = s.denyTx(ctx, tx, "sub", "grant:"+id, until.Add(issuer.Leeway), reason); err != nil {
			return err
		}
	}
	detail := map[string]any{"grant": id, "reason": reason}
	for k, v := range extra {
		detail[k] = v
	}
	return s.audit(ctx, tx, actor, "grant.revoke", principal, detail)
}
