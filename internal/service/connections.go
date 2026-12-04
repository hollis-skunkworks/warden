package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/hollis-labs/warden/internal/approval"
	"github.com/hollis-labs/warden/internal/policy"
)

// PendingConnection is an open request the owner (on the connect page) or an authority seat (from its
// Pending list) can decide: a connection enrollment, or a device sign-in (owner only).
type PendingConnection struct {
	Type            string    `json:"type"` // connection or device
	RequestID       string    `json:"request_id"`
	EnrollmentID    string    `json:"enrollment_id,omitempty"`
	UserCode        string    `json:"user_code"`
	Principal       string    `json:"principal"`
	Kind            string    `json:"kind"`
	Display         string    `json:"display,omitempty"`
	Requester       string    `json:"requester,omitempty"`
	Audience        string    `json:"audience,omitempty"`
	Scopes          []string  `json:"scopes,omitempty"`
	TTLSeconds      int64     `json:"ttl_seconds,omitempty"`
	Purpose         string    `json:"purpose,omitempty"`
	Tier            string    `json:"tier"`
	Rule            string    `json:"rule,omitempty"`
	PrincipalExists bool      `json:"principal_exists"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	// SeatMayApprove says whether an authority seat may approve it; SeatRefusal says why not.
	SeatMayApprove bool   `json:"seat_may_approve"`
	SeatRefusal    string `json:"seat_refusal,omitempty"`
}

// PendingConnections lists open connection enrollments and device sign-ins, oldest first, optionally the
// one with a user code. The owner and authority seats may list them.
func (s *Service) PendingConnections(ctx context.Context, c Caller, code string) ([]PendingConnection, error) {
	if !owner(c) {
		if _, isSeat, err := s.seatFor(ctx, &c); err != nil || !isSeat {
			if err != nil {
				return nil, err
			}
			return nil, wrap(ErrForbidden, "only the owner or an authority seat lists pending connections")
		}
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	now := ts(s.now())
	type ref struct{ typ, reqID, enrID, code string }
	var refs []ref
	collect := func(typ, q string, args ...any) error {
		rows, err := s.st.Reader().QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var r ref
			r.typ = typ
			if err := rows.Scan(&r.reqID, &r.enrID, &r.code); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	}
	eq, dq := `SELECT request_id, id, user_code FROM enrollments WHERE status = 'pending' AND user_code <> '' AND expires_at > ?`,
		`SELECT request_id, id, user_code FROM device_codes WHERE status = 'pending' AND expires_at > ?`
	args := []any{now}
	if code != "" {
		eq += ` AND user_code = ?`
		dq += ` AND user_code = ?`
		args = append(args, code)
	}
	if err := collect("connection", eq+` ORDER BY created_at LIMIT 100`, args...); err != nil {
		return nil, err
	}
	if err := collect("device", dq+` ORDER BY created_at LIMIT 100`, args...); err != nil {
		return nil, err
	}
	out := []PendingConnection{}
	for _, rf := range refs {
		r, err := s.loadRequest(ctx, s.st.Reader(), rf.reqID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if r.Status != string(approval.Pending) {
			continue
		}
		pc := PendingConnection{Type: rf.typ, RequestID: r.ID, UserCode: rf.code, Principal: r.Principal, Kind: r.PrincipalKind,
			Display: r.Evidence["display"], Requester: r.Requester, Audience: r.Audience, Scopes: r.Scopes, TTLSeconds: r.TTLSeconds,
			Purpose: r.Purpose, Tier: r.Tier, Rule: r.Rule, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
		if rf.typ == "connection" {
			pc.EnrollmentID = rf.enrID
		}
		_, pc.PrincipalExists, err = s.principal(ctx, s.st.Reader(), r.Principal)
		if err != nil {
			return nil, err
		}
		pc.SeatRefusal = seatRefusalFor(r, pc.PrincipalExists)
		pc.SeatMayApprove = pc.SeatRefusal == ""
		out = append(out, pc)
	}
	return out, nil
}

// seatRefusalFor is why a seat may not decide a queued request ("" when it may). Beyond SeatRefusal, a seat
// never hands a new parent credential for an existing principal to an anonymous requester: that is a
// re-enrollment, and the owner decides it.
func seatRefusalFor(r Request, exists bool) string {
	if policy.Action(r.Action) == policy.ActionDevice {
		return "a device sign-in is approved by the owner"
	}
	if why := policy.SeatRefusal(policy.Facts{Action: policy.Action(r.Action), Principal: r.Principal, Kind: r.PrincipalKind, Audience: r.Audience, Scopes: r.Scopes}); why != "" {
		return why
	}
	if exists {
		return "a new credential for an existing principal is approved by the owner"
	}
	return ""
}

// DecideConnection approves (allow) or denies a pending connection enrollment or device sign-in by its
// request id. The owner decides any of them directly (owner-direct, as on the connect page); an authority
// seat decides the connection enrollments seatRefusalFor allows (new app principals only), recorded with
// decided_by (the seat id) and on_behalf_of.
func (s *Service) DecideConnection(ctx context.Context, c Caller, requestID string, allow bool) (Request, error) {
	r, err := s.loadRequest(ctx, s.st.Reader(), requestID)
	if err != nil {
		return Request{}, err
	}
	act := policy.Action(r.Action)
	if act != policy.ActionEnroll && act != policy.ActionDevice {
		return Request{}, wrap(ErrInvalid, "request %s is not a connection or a device sign-in", requestID)
	}
	if act == policy.ActionEnroll && r.Evidence["user_code"] == "" {
		return Request{}, wrap(ErrInvalid, "request %s is not a connection enrollment", requestID)
	}
	seat, isSeat := Seat{}, false
	if !owner(c) {
		if seat, isSeat, err = s.seatFor(ctx, &c); err != nil {
			return Request{}, err
		}
		if !isSeat {
			return Request{}, wrap(ErrForbidden, "only the owner or an authority seat decides a connection")
		}
	}
	if r.Status != string(approval.Pending) {
		return Request{}, wrap(ErrConflict, "request is %s", r.Status)
	}
	if !s.now().Before(r.ExpiresAt) {
		_ = s.Sync(ctx, r.ID, 0)
		return Request{}, wrap(ErrConflict, "request expired")
	}
	outcome := "approved"
	if !allow {
		outcome = "denied"
	}
	changed := false
	if isSeat {
		_, exists, xerr := s.principal(ctx, s.st.Reader(), r.Principal)
		if xerr != nil {
			return Request{}, xerr
		}
		// A seat decides (approves or denies) only what it could approve, so it cannot quietly
		// empty the owner's queue.
		if why := seatRefusalFor(r, exists); why != "" {
			return Request{}, wrap(ErrForbidden, "%s", why)
		}
		if c.OnBehalfOf == "" {
			return Request{}, wrap(ErrInvalid, "an authority seat names the signed-in person it acts for (Warden-On-Behalf-Of)")
		}
		extra := map[string]string{"seat": seat.ID, "decided_by": seat.ID, "on_behalf_of": c.OnBehalfOf}
		if allow {
			changed, err = s.approveOnce(ctx, r, seat.ID, "", nil, extra, true)
		} else {
			changed, err = s.finishOnce(ctx, r.ID, string(approval.Denied), seat.ID, "")
		}
		if err == nil && changed {
			err = s.seatDecided(ctx, seat, c, r, outcome)
		}
	} else {
		if allow {
			changed, err = s.approveOnce(ctx, r, c.Sub, "", nil, nil, false)
		} else {
			changed, err = s.finishOnce(ctx, r.ID, string(approval.Denied), c.Sub, "")
		}
	}
	if err != nil {
		return Request{}, err
	}
	if !changed {
		return Request{}, wrap(ErrConflict, "request was decided meanwhile")
	}
	if s.approver != nil && r.ApprovalID != "" {
		_ = s.approver.Withdraw(ctx, r.ApprovalID) // decided here; the Gatecrasher card is no longer needed
	}
	return s.loadRequest(ctx, s.st.Reader(), r.ID)
}
