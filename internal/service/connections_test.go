package service_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hollis-labs/warden/internal/service"
)

func seatCaller(sub string) service.Caller {
	return service.Caller{Sub: sub, Kind: service.KindApp, Scopes: service.SeatScopes, OnBehalfOf: "user:1"}
}

func (h *harness) designate(app string) service.SeatKey {
	h.t.Helper()
	k, err := h.svc.DesignateSeat(h.ctx, h.owner, service.SeatInput{App: app, Display: "test seat"})
	if err != nil {
		h.t.Fatalf("designate %s: %v", app, err)
	}
	if k.RefreshToken == "" || k.Seat.ID == "" {
		h.t.Fatalf("designate %s: no key", app)
	}
	return k
}

func (h *harness) pending(c service.Caller, code string) []service.PendingConnection {
	h.t.Helper()
	ps, err := h.svc.PendingConnections(h.ctx, c, code)
	if err != nil {
		h.t.Fatalf("pending: %v", err)
	}
	return ps
}

func connectionEnroll(sub string) service.EnrollInput {
	return service.EnrollInput{Sub: sub, Kind: service.KindApp, Display: "Torque",
		Connection: &service.ConnectionInput{Audience: "tesseract", Scopes: []string{"tesseract.read"}}}
}

// CW-20261120-0182: an anonymous connection enrollment gets a user code and a connect-page link; the owner
// approves it there, the poll delivers the parent credential and the grant, and the pending list empties.
func TestConnectionApprovedByOwner(t *testing.T) {
	h := newHarness(t)
	e, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:torque"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Status != "pending" || e.UserCode == "" || !strings.HasSuffix(e.VerificationURI, "/v1/device?code="+e.UserCode) {
		t.Fatalf("enrollment %+v: want pending with a user code and a connect link", e)
	}
	ps := h.pending(h.owner, strings.ToLower(e.UserCode))
	if len(ps) != 1 || ps[0].RequestID != e.RequestID || ps[0].Audience != "tesseract" || ps[0].Type != "connection" || !ps[0].SeatMayApprove {
		t.Fatalf("pending by code: %+v", ps)
	}
	r, err := h.svc.DecideConnection(h.ctx, h.owner, e.RequestID, true)
	if err != nil || r.Status != "approved" || r.DecidedBy != "user:1" || r.GrantID == "" {
		t.Fatalf("approve: %+v %v", r, err)
	}
	if len(h.pending(h.owner, "")) != 0 {
		t.Fatal("decided request still pending")
	}
	got, col, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil || col == nil || col.RefreshToken == "" || col.GrantID != r.GrantID || col.Audience != "tesseract" {
		t.Fatalf("poll: %+v %+v %v", got, col, err)
	}
	gs, err := h.svc.ListGrants(h.ctx, h.owner, "app:torque")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range gs {
		if g.ID == r.GrantID {
			found = g.DecidedBy == "user:1" && g.Audience == "tesseract"
		}
	}
	if !found {
		t.Fatalf("grant %s missing or not decided by the owner: %+v", r.GrantID, gs)
	}
	tok := h.refresh(col.RefreshToken, "tesseract")
	if tok.Scope != "tesseract.read" {
		t.Fatalf("minted scope %q", tok.Scope)
	}
}

func TestConnectionDenied(t *testing.T) {
	h := newHarness(t)
	e, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:torque"))
	if err != nil {
		t.Fatal(err)
	}
	if r, derr := h.svc.DecideConnection(h.ctx, h.owner, e.RequestID, false); derr != nil || r.Status != "denied" || r.GrantID != "" {
		t.Fatalf("deny: %+v %v", r, derr)
	}
	got, col, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil || col != nil || got.Status != "refused" {
		t.Fatalf("poll after deny: %+v %v %v", got, col, err)
	}
	if _, err := h.svc.GetPrincipal(h.ctx, "app:torque"); err == nil {
		t.Fatal("a denied connection created the principal")
	}
	if _, err := h.svc.DecideConnection(h.ctx, h.owner, e.RequestID, true); err == nil {
		t.Fatal("a decided request was decided again")
	}
}

// Only the owner or a seat lists or decides connections.
func TestConnectionsNeedOwnerOrSeat(t *testing.T) {
	h := newHarness(t)
	e, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:torque"))
	if err != nil {
		t.Fatal(err)
	}
	other := as("app:other", service.KindApp)
	if _, err := h.svc.PendingConnections(h.ctx, other, ""); err == nil {
		t.Fatal("a plain principal listed pending connections")
	}
	wantErr(t, func() error { _, err := h.svc.DecideConnection(h.ctx, other, e.RequestID, true); return err }(), service.ErrForbidden, "plain approve")
	// warden.connect in the token is not enough without a live seat.
	wantErr(t, func() error {
		_, err := h.svc.DecideConnection(h.ctx, seatCaller("app:noseat"), e.RequestID, true)
		return err
	}(),
		service.ErrForbidden, "undesignated approve")
}

// CW-20261120-0183: a seat enrolls an app with a connection grant at once, recorded with decided_by and
// on_behalf_of on the grant and in the audit log.
func TestSeatConnectsAtOnce(t *testing.T) {
	h := newHarness(t)
	k := h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	e, err := h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:x"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Status != "ready" || e.DecidedBy != "app:basalisk" || e.OnBehalfOf != "user:1" || e.UserCode != "" {
		t.Fatalf("seat enrollment: %+v", e)
	}
	_, col, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil || col == nil || col.GrantID == "" {
		t.Fatalf("poll: %v", err)
	}
	g, err := h.svc.GetGrant(h.ctx, h.owner, col.GrantID)
	if err != nil {
		t.Fatal(err)
	}
	if g.DecidedBy != "app:basalisk" || g.OnBehalfOf != "user:1" || g.Seat != k.Seat.ID || g.Rule != "floor:seat-direct" {
		t.Fatalf("grant: %+v", g)
	}
	es, err := h.svc.Audit(h.ctx, h.owner, "app:x", 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, a := range es {
		if a.Action != "seat.decide" {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(a.Detail), &d)
		seen = a.Actor == "app:basalisk" && d["decided_by"] == "app:basalisk" && d["on_behalf_of"] == "user:1" && d["seat"] == k.Seat.ID
	}
	if !seen {
		t.Fatalf("no seat.decide audit row with decided_by and on_behalf_of: %+v", es)
	}
	// The seat connecting itself: a fresh family for its own principal.
	self := service.EnrollInput{Sub: "app:basalisk", Kind: service.KindApp, Connection: &service.ConnectionInput{Audience: "pipeline",
		Scopes: []string{"pipeline.capture", "pipeline.read"}}, TTLSeconds: 90 * 86400}
	if e, err = h.svc.Enroll(h.ctx, &seat, self); err != nil || e.Status != "ready" {
		t.Fatalf("seat self-connection: %+v %v", e, err)
	}
	// And re-connecting an app it enrolled.
	if e, err = h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:x")); err != nil || e.Status != "ready" {
		t.Fatalf("seat re-connect of its own app: %+v %v", e, err)
	}
	// The seat may disconnect (revoke) a grant it approved, and no other.
	if g, rerr := h.svc.RevokeGrant(h.ctx, seat, col.GrantID, "disconnect"); rerr != nil || g.RevokedAt.IsZero() {
		t.Fatalf("seat disconnect: %v", err)
	}
	h.enroll("app:owned", service.KindApp)
	r, err := h.svc.CreateRequest(h.ctx, h.owner, service.RequestInput{Principal: "app:owned", Audience: "tesseract", Scopes: []string{"tesseract.read"}})
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, func() error { _, err := h.svc.RevokeGrant(h.ctx, seat, r.GrantID, ""); return err }(), service.ErrNotFound, "seat revokes another grant")
}

// A seat key is refused for everything outside its limits.
func TestSeatLimits(t *testing.T) {
	h := newHarness(t)
	h.designate("app:basalisk")
	h.designate("app:surface")
	seat := seatCaller("app:basalisk")
	h.enroll("app:owned", service.KindApp)
	cases := map[string]service.EnrollInput{
		"agent":        {Sub: "agent:x", Kind: service.KindAgent},
		"machine":      {Sub: "machine:x", Kind: service.KindMachine},
		"admin scope":  {Sub: "app:a", Kind: service.KindApp, Connection: &service.ConnectionInput{Audience: "tesseract", Scopes: []string{"tesseract.admin"}}},
		"warden":       {Sub: "app:b", Kind: service.KindApp, Connection: &service.ConnectionInput{Audience: "warden", Scopes: []string{"warden.read"}}},
		"user data":    {Sub: "app:c", Kind: service.KindApp, Connection: &service.ConnectionInput{Audience: "tesseract", Scopes: []string{"tesseract.user"}}},
		"other's app":  {Sub: "app:owned", Kind: service.KindApp},
		"another seat": {Sub: "app:surface", Kind: service.KindApp},
	}
	for name, in := range cases {
		_, err := h.svc.Enroll(h.ctx, &seat, in)
		wantErr(t, err, service.ErrForbidden, name)
	}
	noOBO := seat
	noOBO.OnBehalfOf = ""
	_, err := h.svc.Enroll(h.ctx, &noOBO, connectionEnroll("app:y"))
	wantErr(t, err, service.ErrInvalid, "no on_behalf_of")
	wantErr(t, h.svc.DisablePrincipal(h.ctx, seat, "app:owned", ""), service.ErrForbidden, "disable")
	_, err = h.svc.RotateKeys(h.ctx, seat)
	wantErr(t, err, service.ErrForbidden, "rotate")
	_, err = h.svc.ApproveDevice(h.ctx, seat, "BCDF-GHJK", true)
	wantErr(t, err, service.ErrForbidden, "device approve")
	_, err = h.svc.DesignateSeat(h.ctx, seat, service.SeatInput{App: "app:z"})
	wantErr(t, err, service.ErrForbidden, "designate")
	_, err = h.svc.ListSeats(h.ctx, seat)
	wantErr(t, err, service.ErrForbidden, "list seats")
	// Designation is for app principals only.
	h.enroll("agent:a", service.KindAgent)
	_, err = h.svc.DesignateSeat(h.ctx, h.owner, service.SeatInput{App: "agent:a"})
	wantErr(t, err, service.ErrInvalid, "designate an agent")
	_, err = h.svc.DesignateSeat(h.ctx, h.owner, service.SeatInput{App: "app:basalisk"})
	wantErr(t, err, service.ErrConflict, "designate twice")
}

// A seat approves an unattended app's pending connection from its Pending list, but never a new credential
// for an existing principal.
func TestSeatApprovesPending(t *testing.T) {
	h := newHarness(t)
	h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	e, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:torque"))
	if err != nil {
		t.Fatal(err)
	}
	if ps := h.pending(seat, ""); len(ps) != 1 || !ps[0].SeatMayApprove {
		t.Fatalf("seat pending list: %+v", ps)
	}
	r, err := h.svc.DecideConnection(h.ctx, seat, e.RequestID, true)
	if err != nil || r.Status != "approved" || r.DecidedBy != "app:basalisk" || r.OnBehalfOf != "user:1" {
		t.Fatalf("seat approve: %+v %v", r, err)
	}
	h.enroll("app:existing", service.KindApp)
	e2, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:existing"))
	if err != nil {
		t.Fatal(err)
	}
	ps := h.pending(seat, e2.UserCode)
	if len(ps) != 1 || ps[0].SeatMayApprove || !ps[0].PrincipalExists {
		t.Fatalf("re-enrollment should not be seat-approvable: %+v", ps)
	}
	_, err = h.svc.DecideConnection(h.ctx, seat, e2.RequestID, true)
	wantErr(t, err, service.ErrForbidden, "seat approves a re-enrollment")
}

// Seat list shows use and grants created; revoke stops the key at once, and revoke_grants revokes what it
// created and puts the tokens on the deny-list.
func TestSeatListAndRevoke(t *testing.T) {
	h := newHarness(t)
	k := h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	seatTok := h.refresh(k.RefreshToken, "warden", service.SeatScopes...)
	e, err := h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:x"))
	if err != nil {
		t.Fatal(err)
	}
	_, col, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil {
		t.Fatal(err)
	}
	appTok := h.refresh(col.RefreshToken, "tesseract")
	ss, err := h.svc.ListSeats(h.ctx, h.owner)
	if err != nil || len(ss) != 1 {
		t.Fatalf("list: %+v %v", ss, err)
	}
	if s := ss[0]; s.GrantsCreated != 1 || s.LastUsedAt.IsZero() || s.KeyLastUsedAt.IsZero() || s.CreatedAt.IsZero() {
		t.Fatalf("seat row: %+v", s)
	}
	res, err := h.svc.RevokeSeat(h.ctx, h.owner, k.Seat.ID, "test", true)
	if err != nil || len(res.RevokedGrants) != 1 || res.RevokedGrants[0] != col.GrantID || res.Seat.RevokedAt.IsZero() {
		t.Fatalf("revoke: %+v %v", res, err)
	}
	if _, verr := h.svc.VerifyOwn(seatTok.AccessToken, "warden"); verr == nil {
		t.Fatal("the revoked seat's token still verifies")
	}
	if _, verr := h.svc.VerifyOwn(appTok.AccessToken, "tesseract"); verr == nil {
		t.Fatal("a token of a grant the seat created still verifies")
	}
	doc, _ := h.svc.DenyListDoc()
	if !strings.Contains(string(doc), appTok.JTI) {
		t.Fatal("the deny-list does not carry the revoked grant's token")
	}
	_, err = h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:y"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Refresh(h.ctx, seatTok.RefreshToken, service.MintRequest{Audience: "warden", Scopes: service.SeatScopes}); err == nil {
		t.Fatal("the revoked seat key still mints")
	}
	ss, _ = h.svc.ListSeats(h.ctx, h.owner)
	if ss[0].RevokedAt.IsZero() || ss[0].RevokedBy != "user:1" {
		t.Fatalf("listed seat not revoked: %+v", ss[0])
	}
}
