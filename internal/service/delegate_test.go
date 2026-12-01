package service_test

import (
	"testing"

	"github.com/hollis-labs/warden/internal/policy"
	"github.com/hollis-labs/warden/internal/service"
)

func TestDelegateEnrollsAtGroundAndDisablesItsOwn(t *testing.T) {
	h := newHarness(t)
	rules, err := policy.Parse([]byte(`version: 1
default: critical
rules:
  - id: enroll-workload
    actions: [enroll]
    kinds: [agent, app, machine]
    tier: elevated
delegates:
  - id: registry
    requester: app:registry
    principals: ["agent:*"]
    kinds: [agent]
    grants: {messaging: [messaging.agent]}
    revoke: true
`))
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetRules(rules)
	registry := as("app:registry", service.KindApp)

	e, err := h.svc.Enroll(h.ctx, &registry, service.EnrollInput{Sub: "agent:a", Kind: "agent", Audience: "messaging", Scopes: []string{"messaging.agent"}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Status != "ready" || e.Tier != "ground" {
		t.Fatalf("delegated enrollment %+v", e)
	}
	_, got, err := h.svc.PollEnrollment(h.ctx, e.ID, e.PollToken)
	if err != nil || got == nil {
		t.Fatalf("collect: %v", err)
	}
	tok := h.refresh(got.RefreshToken, "messaging", "messaging.agent")
	if tok.AccessToken == "" {
		t.Fatal("no messaging token")
	}
	req, err := h.svc.GetRequest(h.ctx, registry, e.RequestID)
	if err != nil || req.Rule != "delegate:registry" || req.Status != "approved" {
		t.Fatalf("request %+v %v", req, err)
	}

	// Outside the delegate's scope set: normal tiering (not ground).
	e2, err := h.svc.Enroll(h.ctx, &registry, service.EnrollInput{Sub: "agent:b", Kind: "agent", Audience: "messaging", Scopes: []string{"messaging.send"}})
	if err != nil {
		t.Fatal(err)
	}
	if e2.Tier == "ground" {
		t.Fatalf("out-of-set enrollment %+v", e2)
	}

	// Another workload may not disable agent:a; the delegate may, and it is audited as delegated.
	wantErr(t, h.svc.DisablePrincipal(h.ctx, as("app:other", service.KindApp), "agent:a", ""), service.ErrForbidden, "other disables")
	h.enroll("agent:owned-elsewhere", "agent")
	wantErr(t, h.svc.DisablePrincipal(h.ctx, registry, "agent:owned-elsewhere", ""), service.ErrForbidden, "delegate disables a principal it did not enroll")
	if err := h.svc.DisablePrincipal(h.ctx, registry, "agent:a", "offboarded"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Refresh(h.ctx, tok.RefreshToken, service.MintRequest{Audience: "messaging", Scopes: []string{"messaging.agent"}}); err == nil {
		t.Fatal("disabled principal still mints")
	}
	audit, err := h.svc.Audit(h.ctx, h.owner, "agent:a", 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	if !seen["enroll.delegated"] || !seen["principal.disable"] {
		t.Fatalf("audit %+v", audit)
	}
}
