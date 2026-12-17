package service_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/warden/internal/service"
)

// A launcher agent enrolls the session it starts with the Ops baseline (ops.read, ops.write) at ground
// tier, with no approver. The token is what Ops' direct Warden check wants: aud ops, kind session, both
// scopes, sid == par. Revoking the session's family denies it by sid, and the sibling session keeps working.
func TestLauncherEnrollsOpsActorSessions(t *testing.T) {
	h := newHarness(t)
	h.enroll("agent:launcher", "agent")
	launcher := as("agent:launcher", "agent")
	enrollSession := func(sub string) string {
		t.Helper()
		e, err := h.svc.Enroll(h.ctx, &launcher, service.EnrollInput{Sub: sub, Kind: "session", Parent: "agent:launcher",
			Audience: "ops", Scopes: []string{"ops.read", "ops.write"}, TTLSeconds: int64((24 * time.Hour).Seconds())})
		if err != nil || e.Tier != "ground" {
			t.Fatalf("enroll %s: tier %q err %v", sub, e.Tier, err)
		}
		_, got, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
		if err != nil || got == nil || got.RefreshToken == "" {
			t.Fatalf("collect %s: %v", sub, err)
		}
		return got.RefreshToken
	}
	p1, p2 := enrollSession("session:one"), enrollSession("session:two")

	tok := h.refresh(p1, "ops")
	c, err := h.svc.Keys().Verify(tok.AccessToken, iss, h.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	scopes := strings.Fields(c.Scope)
	if c.Aud != "ops" || c.Kind != "session" || c.Sub != "session:one" || !slices.Contains(scopes, "ops.read") || !slices.Contains(scopes, "ops.write") {
		t.Fatalf("claims = %+v", c)
	}
	if c.SID == "" || c.SID != c.Par {
		t.Fatalf("sid %q par %q must match", c.SID, c.Par)
	}
	if tok.RefreshToken == "" || c.JTI == "" {
		t.Fatal("no rotation or jti")
	}
	// The same parent line cannot be turned into the other session's token.
	rev := as("session:one", "session")
	if err := h.svc.RevokeFamily(h.ctx, rev, c.SID, "session closed"); err != nil {
		t.Fatal(err)
	}
	body, _ := h.svc.DenyListDoc()
	var doc libauth.DenyListDoc
	if err := json.Unmarshal(body, &doc); err != nil || !slices.Contains(doc.SID, c.SID) {
		t.Fatalf("sid %s not on the deny-list: %v", c.SID, err)
	}
	tok2 := h.refresh(p2, "ops") // the sibling is untouched
	c2, _ := h.svc.Keys().Verify(tok2.AccessToken, iss, h.clock.Now())
	if c2.SID == c.SID || c2.Sub != "session:two" {
		t.Fatalf("sibling claims = %+v", c2)
	}
	if _, err := h.svc.Refresh(h.ctx, tok.RefreshToken, service.MintRequest{Audience: "ops"}); err == nil {
		t.Fatal("a revoked session minted again")
	}
}
