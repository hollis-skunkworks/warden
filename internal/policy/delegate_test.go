package policy_test

import (
	"testing"

	"github.com/hollis-labs/warden/internal/policy"
)

const delegateRules = `version: 1
default: critical
rules:
  - id: enroll-workload
    actions: [enroll]
    kinds: [agent, app, machine]
    tier: elevated
delegates:
  - id: registry
    requester: app:registry
    principals: ["agent:*", "service:*", "mcp_server:*"]
    kinds: [agent, app]
    grants:
      messaging: [messaging.agent, messaging.mcp]
    revoke: true
`

func TestDelegatedEnrollmentIsGroundInsideItsSets(t *testing.T) {
	r, err := policy.Parse([]byte(delegateRules))
	if err != nil {
		t.Fatal(err)
	}
	base := policy.Facts{Action: policy.ActionEnroll, Principal: "agent:agent-system/orchestrator", Kind: "agent", Requester: "app:registry", RequesterKind: "app"}
	ground := map[string]policy.Facts{
		"no grant":        base,
		"messaging grant": withAud(base, "messaging", "messaging.agent"),
		"both scopes":     withAud(base, "messaging", "messaging.agent", "messaging.mcp"),
		"service app":     {Action: policy.ActionEnroll, Principal: "service:billing", Kind: "app", Requester: "app:registry", RequesterKind: "app"},
	}
	for name, f := range ground {
		if v := r.Classify(f); v.Tier != policy.Ground || v.Rule != "delegate:registry" {
			t.Errorf("%s: %+v, want delegated ground", name, v)
		}
	}
	notDelegated := map[string]policy.Facts{
		"other requester": func() policy.Facts { f := base; f.Requester = "app:other"; return f }(),
		"other prefix":    func() policy.Facts { f := base; f.Principal = "project:x"; return f }(),
		"bare prefix":     func() policy.Facts { f := base; f.Principal = "agent:"; return f }(),
		"kind":            func() policy.Facts { f := base; f.Kind = "machine"; return f }(),
		"scope outside":   withAud(base, "messaging", "messaging.agent", "messaging.send"),
		"other audience":  withAud(base, "torque", "torque.read"),
		"grant action":    func() policy.Facts { f := base; f.Action = policy.ActionGrant; return f }(),
		"human requester": func() policy.Facts { f := base; f.RequesterKind = "human"; return f }(),
		"anonymous":       func() policy.Facts { f := base; f.Requester = ""; return f }(),
	}
	for name, f := range notDelegated {
		if v := r.Classify(f); v.Rule == "delegate:registry" {
			t.Errorf("%s: delegated: %+v", name, v)
		}
	}
	// Floors still win: re-enrollment and admin scopes stay critical.
	re := base
	re.PrincipalExists = true
	if v := r.Classify(re); v.Tier != policy.Critical {
		t.Errorf("re-enroll %+v", v)
	}
	if v := r.Classify(withAud(base, "messaging", "messaging.admin")); v.Tier != policy.Critical {
		t.Errorf("admin %+v", v)
	}
	if _, ok := r.MayRevoke("app:registry", "agent:agent-system/orchestrator"); !ok {
		t.Error("revoke not allowed")
	}
	if _, ok := r.MayRevoke("app:registry", "app:warden"); ok {
		t.Error("revoke outside the patterns allowed")
	}
}

func TestDelegateValidation(t *testing.T) {
	for name, block := range map[string]string{
		"no id":         "  - requester: app:r\n    principals: [\"agent:*\"]\n    kinds: [agent]\n",
		"human":         "  - id: d\n    requester: user:1\n    principals: [\"agent:*\"]\n    kinds: [agent]\n",
		"star only":     "  - id: d\n    requester: app:r\n    principals: [\"*\"]\n    kinds: [agent]\n",
		"session kind":  "  - id: d\n    requester: app:r\n    principals: [\"agent:*\"]\n    kinds: [session]\n",
		"foreign scope": "  - id: d\n    requester: app:r\n    principals: [\"agent:*\"]\n    kinds: [agent]\n    grants: {messaging: [torque.read]}\n",
		"wildcard":      "  - id: d\n    requester: app:r\n    principals: [\"agent:*\"]\n    kinds: [agent]\n    grants: {messaging: [\"messaging.*\"]}\n",
	} {
		if _, err := policy.Parse([]byte("version: 1\ndelegates:\n" + block)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func withAud(f policy.Facts, aud string, sc ...string) policy.Facts {
	f.Audience, f.Scopes = aud, sc
	return f
}
