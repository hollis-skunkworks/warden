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
	if e.Status != "ready" || e.DecidedBy != k.Seat.ID || e.OnBehalfOf != "user:1" || e.UserCode != "" {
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
	if g.DecidedBy != k.Seat.ID || g.OnBehalfOf != "user:1" || g.Seat != k.Seat.ID || g.Rule != "floor:seat-direct" {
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
		seen = a.Actor == "app:basalisk" && d["decided_by"] == k.Seat.ID && d["on_behalf_of"] == "user:1" && d["seat"] == k.Seat.ID
	}
	if !seen {
		t.Fatalf("no seat.decide audit row with decided_by and on_behalf_of: %+v", es)
	}
	// The seat connects itself with a grant on its own family (never a new family): its key then
	// mints pipeline tokens.
	self, err := h.svc.CreateRequest(h.ctx, seat, service.RequestInput{Audience: "pipeline", Scopes: []string{"pipeline.capture", "pipeline.read"},
		TTLSeconds: 90 * 86400})
	if err != nil || self.Status != "approved" || self.DecidedBy != k.Seat.ID || self.OnBehalfOf != "user:1" || self.Rule != "floor:seat-direct" {
		t.Fatalf("seat self-connection: %+v %v", self, err)
	}
	if tok := h.refresh(k.RefreshToken, "pipeline", "pipeline.capture"); tok.Sub != "app:basalisk" {
		t.Fatalf("seat key mints for pipeline: %+v", tok)
	}
	// Re-connecting an app it admitted: a grant, at once, on the app's own family.
	if r, rerr := h.svc.CreateRequest(h.ctx, seat, service.RequestInput{Principal: "app:x", Audience: "search", Scopes: []string{"search.read"}}); rerr != nil ||
		r.Status != "approved" || r.DecidedBy != k.Seat.ID {
		t.Fatalf("seat grants its own app: %+v %v", r, rerr)
	}
	// Never a new family for an existing principal, itself or one it admitted.
	for _, sub := range []string{"app:basalisk", "app:x"} {
		_, err = h.svc.Enroll(h.ctx, &seat, service.EnrollInput{Sub: sub, Kind: service.KindApp})
		wantErr(t, err, service.ErrForbidden, "seat re-enrolls "+sub)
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
	k := h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	e, err := h.svc.Enroll(h.ctx, nil, connectionEnroll("app:torque"))
	if err != nil {
		t.Fatal(err)
	}
	if ps := h.pending(seat, ""); len(ps) != 1 || !ps[0].SeatMayApprove {
		t.Fatalf("seat pending list: %+v", ps)
	}
	r, err := h.svc.DecideConnection(h.ctx, seat, e.RequestID, true)
	if err != nil || r.Status != "approved" || r.DecidedBy != k.Seat.ID || r.OnBehalfOf != "user:1" {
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
	// Nor may it deny what it could not approve (the owner's queue is the owner's).
	_, err = h.svc.DecideConnection(h.ctx, seat, e2.RequestID, false)
	wantErr(t, err, service.ErrForbidden, "seat denies a re-enrollment")
	// A request decided meanwhile is a conflict, and no seat decision is recorded for it.
	_, err = h.svc.DecideConnection(h.ctx, seat, e.RequestID, true)
	wantErr(t, err, service.ErrConflict, "decide an approved request")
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

// Review blocker: a seat that admitted app:foo cannot later obtain a credential for it, so it can never
// mint what the owner granted app:foo afterwards; and it cannot raise app:foo above its own limits.
func TestSeatCannotReenrollAfterOwnerGrant(t *testing.T) {
	h := newHarness(t)
	h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	if _, err := h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:foo")); err != nil {
		t.Fatal(err)
	}
	if r, err := h.svc.CreateRequest(h.ctx, h.owner, service.RequestInput{Principal: "app:foo", Audience: "tesseract",
		Scopes: []string{"tesseract.admin"}}); err != nil || r.Status != "approved" {
		t.Fatalf("owner grant: %+v %v", r, err)
	}
	_, err := h.svc.Enroll(h.ctx, &seat, service.EnrollInput{Sub: "app:foo", Kind: service.KindApp})
	wantErr(t, err, service.ErrForbidden, "seat re-enrolls app:foo")
	_, err = h.svc.CreateRequest(h.ctx, seat, service.RequestInput{Principal: "app:foo", Audience: "tesseract", Scopes: []string{"tesseract.admin"}})
	wantErr(t, err, service.ErrForbidden, "seat grants an admin scope")
}

// Review should-fix: a seat cannot dress a person up as an app; a sub's prefix must agree with its kind.
func TestSeatAppPrefixAndKindAgreement(t *testing.T) {
	h := newHarness(t)
	h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	in := connectionEnroll("user:1")
	_, err := h.svc.Enroll(h.ctx, &seat, in)
	wantErr(t, err, service.ErrInvalid, "user:1 as an app")
	_, err = h.svc.Enroll(h.ctx, nil, in)
	wantErr(t, err, service.ErrInvalid, "user:1 as an app, anonymous")
	_, err = h.svc.Enroll(h.ctx, &seat, connectionEnroll("svc:thing"))
	wantErr(t, err, service.ErrForbidden, "seat enrolls a non-app: sub")
	_, err = h.svc.Enroll(h.ctx, nil, service.EnrollInput{Sub: "agent:a", Kind: service.KindApp})
	wantErr(t, err, service.ErrInvalid, "agent: as an app")
}

// Review blocker: revoke_grants undoes everything the seat created: the families it obtained are dead,
// the principals it admitted disabled.
func TestSeatRevokeKillsWhatItAdmitted(t *testing.T) {
	h := newHarness(t)
	k := h.designate("app:basalisk")
	seat := seatCaller("app:basalisk")
	e, err := h.svc.Enroll(h.ctx, &seat, connectionEnroll("app:x"))
	if err != nil {
		t.Fatal(err)
	}
	_, col, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil {
		t.Fatal(err)
	}
	wardenTok := h.refresh(col.RefreshToken, "warden")
	res, err := h.svc.RevokeSeat(h.ctx, h.owner, k.Seat.ID, "test", true)
	if err != nil || len(res.DisabledPrincipals) != 1 || res.DisabledPrincipals[0] != "app:x" {
		t.Fatalf("revoke: %+v %v", res, err)
	}
	if _, err := h.svc.Refresh(h.ctx, wardenTok.RefreshToken, service.MintRequest{Audience: "warden"}); err == nil {
		t.Fatal("a family obtained through the seat still mints")
	}
	if _, err := h.svc.VerifyOwn(wardenTok.AccessToken, "warden"); err == nil {
		t.Fatal("a token for a principal the seat admitted still verifies")
	}
	if p, err := h.svc.GetPrincipal(h.ctx, "app:x"); err != nil || !p.Disabled {
		t.Fatalf("admitted principal not disabled: %+v %v", p, err)
	}
}
