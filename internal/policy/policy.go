// Package policy sorts a credential request into a tier: ground (auto-approved), elevated (an approver
// agent decides) or critical (the owner decides), or refuses it. The tier comes from a declarative rules
// file, under fixed floors that no rules file can lower. It is exposed as a libs/security/policy PDP, so
// the host evaluates it through policy.Evaluator and every decision is audited.
package policy

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	libpolicy "github.com/hollis-labs/libs/security/policy"
	"gopkg.in/yaml.v3"
)

// Tier is how a request is approved.
type Tier string

const (
	Ground   Tier = "ground"
	Elevated Tier = "elevated"
	Critical Tier = "critical"
	Refused  Tier = "deny"
)

// Action is what a request asks for.
type Action string

const (
	ActionGrant  Action = "grant"  // a grant for an existing principal
	ActionEnroll Action = "enroll" // a new principal and its first parent credential
	ActionDevice Action = "device" // a device-code (RFC 8628) sign-in for an app
)

// Facts are what the host knows about a request, already verified. Nothing here is a caller's claim
// about itself except Purpose (free text, never used to decide).
type Facts struct {
	Action    Action
	Principal string // the sub the credential is for
	Kind      string // its kind
	Requester string // the verified caller's sub ("" for an unauthenticated enrollment)
	// RequesterKind and RequesterAdmin describe the caller; an admin caller is the owner.
	RequesterKind  string
	RequesterAdmin bool
	// ParentOfPrincipal is true when the requester is the recorded parent of the principal (an agent asking
	// for its own session).
	ParentOfPrincipal bool
	Audience          string
	Scopes            []string
	TTL               time.Duration
	// Renewal is true when an existing grant of the same principal and audience already covers the scopes.
	Renewal bool
	// PrincipalExists is true when an enrollment names a principal Warden already knows.
	PrincipalExists bool
	// RequesterSeat is true when the requester is a live authority seat (a warden.connect holder) and the
	// host has already checked the request against SeatRefusal.
	RequesterSeat bool
}

// SeatScope is the scope an authority seat holds on Warden. It is narrower than warden.admin: it counts as
// the owner's own decision only for what SeatRefusal allows.
const SeatScope = "warden.connect"

// SeatRefusal says why an authority seat may not decide f on the owner's behalf, or "" when it may. A seat
// decides only enrollments and grants of app principals (kind app and sub app:<name>) whose scopes are not
// admin or wildcard, do not touch Warden itself and do not cover user/* data; never a human principal.
// The host adds what the facts cannot show: a seat admits new principals only, and grants only to itself
// and the apps it admitted.
func SeatRefusal(f Facts) string {
	if f.Action != ActionEnroll && f.Action != ActionGrant {
		return "an authority seat decides connection enrollments and grants only"
	}
	if f.Kind != "app" || !strings.HasPrefix(f.Principal, "app:") {
		return "an authority seat connects app principals (app:<name>) only"
	}
	if f.Audience == "warden" {
		return "an authority seat cannot grant authority over Warden"
	}
	for _, s := range f.Scopes {
		verb := s[strings.Index(s, ".")+1:]
		if verb == "admin" || strings.HasSuffix(verb, ".admin") || strings.HasPrefix(verb, "admin.") || strings.Contains(s, "*") {
			return "an authority seat cannot grant an admin or wildcard scope"
		}
		if verb == "user" || strings.HasPrefix(verb, "user.") || strings.Contains(verb, "user/") || strings.HasSuffix(verb, ".user") ||
			strings.HasPrefix(s, "warden.") {
			return "an authority seat cannot grant user/* data or Warden scopes"
		}
	}
	return ""
}

// Self reports whether the requester asks for itself (or for its own session).
func (f Facts) Self() bool {
	return f.Requester != "" && (f.Requester == f.Principal || f.ParentOfPrincipal)
}

// Verdict is the classification.
type Verdict struct {
	Tier          Tier
	Rule          string // the rule or floor that decided
	Reason        string
	ApproverClass string // elevated only: the approve.<class> an approver must hold
}

// BaseScopes are what every principal holds on Warden itself: read its own state, file requests, use MCP.
var BaseScopes = []string{"warden.mcp", "warden.read", "warden.request"}

// Rule is one entry of the rules file.
type Rule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Actions     []Action `yaml:"actions"`
	Kinds       []string `yaml:"kinds"`
	Audience    string   `yaml:"audience"`
	Scopes      []string `yaml:"scopes"`
	// Verbs, when set, requires every requested scope's verb to be one of them (read, list, ...).
	Verbs         []string      `yaml:"verbs"`
	MaxTTL        time.Duration `yaml:"max_ttl"`
	Self          bool          `yaml:"self"`
	Tier          Tier          `yaml:"tier"`
	ApproverClass string        `yaml:"approver_class"`
}

// Rules is a parsed rules file.
type Rules struct {
	Version   int        `yaml:"version"`
	Default   Tier       `yaml:"default"`
	Rules     []Rule     `yaml:"rules"`
	Delegates []Delegate `yaml:"delegates"`
}

// Delegate lets one configured requester (an intermediary such as the Registry) enroll principals on
// their behalf at ground tier: the principal's sub matches one of Principals, its kind is in Kinds, and
// the first grant, if any, stays inside Grants for its audience. The fixed floors still run first
// (re-enrollment, humans, admin or wildcard scopes, authority over Warden stay critical), sessions are
// never delegated, and anything outside the delegate's sets falls through to the normal rules. With
// Revoke the delegate may also disable the principals it enrolled.
type Delegate struct {
	ID          string `yaml:"id"`
	Description string `yaml:"description"`
	// Requester is the delegate's own sub (its Warden principal), never a human or an owner key.
	Requester string `yaml:"requester"`
	// Principals are exact subs or prefixes ending in "*" (agent:*, service:*).
	Principals []string `yaml:"principals"`
	Kinds      []string `yaml:"kinds"`
	// Grants is the base scope set per audience the first grant may carry.
	Grants map[string][]string `yaml:"grants"`
	Revoke bool                `yaml:"revoke"`
}

// DelegateRulePrefix starts the Rule of a delegated decision ("delegate:<id>").
const DelegateRulePrefix = "delegate:"

func (d Delegate) covers(sub string) bool {
	for _, p := range d.Principals {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(sub, prefix) && len(sub) > len(prefix) {
				return true
			}
		} else if p == sub {
			return true
		}
	}
	return false
}

// delegation finds the delegate that may enroll f's principal at ground tier.
func (r *Rules) delegation(f Facts) (Delegate, bool) {
	if f.Action != ActionEnroll || f.Requester == "" || f.RequesterAdmin || f.RequesterKind == "human" || f.PrincipalExists ||
		f.Kind == "session" || f.Kind == "human" || f.Requester == f.Principal {
		return Delegate{}, false
	}
	for _, d := range r.Delegates {
		if d.Requester != f.Requester || !d.covers(f.Principal) || !slices.Contains(d.Kinds, f.Kind) {
			continue
		}
		if f.Audience == "" && len(f.Scopes) == 0 {
			return d, true
		}
		if allowed, ok := d.Grants[f.Audience]; ok && len(f.Scopes) > 0 && subset(f.Scopes, allowed) {
			return d, true
		}
	}
	return Delegate{}, false
}

// MayRevoke reports whether requester is a delegate allowed to disable sub (one it may enroll). The
// caller still checks that requester actually enrolled sub.
func (r *Rules) MayRevoke(requester, sub string) (Delegate, bool) {
	for _, d := range r.Delegates {
		if d.Revoke && d.Requester == requester && d.covers(sub) {
			return d, true
		}
	}
	return Delegate{}, false
}

//go:embed default-rules.yaml
var defaultRules []byte

// Default returns the embedded starter rules.
func Default() (*Rules, error) { return Parse(defaultRules) }

// Load reads a rules file; an empty path is the embedded default.
func Load(path string) (*Rules, error) {
	if path == "" {
		return Default()
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: an operator-configured path
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse validates a rules document. Unknown keys, tiers and actions are errors.
func Parse(b []byte) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("policy: rules: %w", err)
	}
	if r.Version != 1 {
		return nil, errors.New("policy: rules: version must be 1")
	}
	if r.Default == "" {
		r.Default = Critical
	}
	if !validTier(r.Default) || r.Default == Ground {
		return nil, errors.New("policy: rules: default must be elevated, critical or deny")
	}
	seen := map[string]bool{}
	for i, rule := range r.Rules {
		if rule.ID == "" || seen[rule.ID] {
			return nil, fmt.Errorf("policy: rules[%d]: a unique id is required", i)
		}
		seen[rule.ID] = true
		if !validTier(rule.Tier) {
			return nil, fmt.Errorf("policy: rule %s: tier must be ground, elevated, critical or deny", rule.ID)
		}
		if len(rule.Actions) == 0 {
			r.Rules[i].Actions = []Action{ActionGrant}
		}
		for _, a := range r.Rules[i].Actions {
			if a != ActionGrant && a != ActionEnroll && a != ActionDevice {
				return nil, fmt.Errorf("policy: rule %s: unknown action %q", rule.ID, a)
			}
		}
		if rule.Tier == Elevated && rule.ApproverClass == "" {
			r.Rules[i].ApproverClass = "approve.credentials"
		}
	}
	for i, d := range r.Delegates {
		if d.ID == "" || seen["delegate:"+d.ID] {
			return nil, fmt.Errorf("policy: delegates[%d]: a unique id is required", i)
		}
		seen["delegate:"+d.ID] = true
		if strings.TrimSpace(d.Requester) == "" || strings.HasPrefix(d.Requester, "user:") || strings.HasPrefix(d.Requester, "human:") {
			return nil, fmt.Errorf("policy: delegate %s: requester must be a workload principal's sub", d.ID)
		}
		if len(d.Principals) == 0 || len(d.Kinds) == 0 {
			return nil, fmt.Errorf("policy: delegate %s: principals and kinds are required", d.ID)
		}
		for _, p := range d.Principals {
			prefix, wild := strings.CutSuffix(p, "*")
			if strings.Contains(prefix, "*") || (wild && len(prefix) < 2) || p == "" {
				return nil, fmt.Errorf("policy: delegate %s: principal pattern %q must be a sub or a prefix ending in *", d.ID, p)
			}
		}
		for _, k := range d.Kinds {
			if k != "agent" && k != "app" && k != "machine" {
				return nil, fmt.Errorf("policy: delegate %s: kinds must be agent, app or machine", d.ID)
			}
		}
		for aud, sc := range d.Grants {
			if aud == "" || len(sc) == 0 {
				return nil, fmt.Errorf("policy: delegate %s: every grant needs an audience and scopes", d.ID)
			}
			for _, s := range sc {
				if !strings.HasPrefix(s, aud+".") || strings.Contains(s, "*") {
					return nil, fmt.Errorf("policy: delegate %s: scope %q must be %s.<verb> without a wildcard", d.ID, s, aud)
				}
			}
		}
	}
	return &r, nil
}

func validTier(t Tier) bool { return t == Ground || t == Elevated || t == Critical || t == Refused }

// Classify applies the floors, then the rules in order (first match wins), then the default.
func (r *Rules) Classify(f Facts) Verdict {
	if v, ok := floor(f); ok {
		return v
	}
	if d, ok := r.delegation(f); ok {
		return Verdict{Tier: Ground, Rule: DelegateRulePrefix + d.ID, Reason: "delegated enrollment by " + d.Requester}
	}
	for _, rule := range r.Rules {
		if rule.matches(f) {
			return Verdict{Tier: rule.Tier, Rule: rule.ID, Reason: rule.Description, ApproverClass: rule.ApproverClass}
		}
	}
	v := Verdict{Tier: r.Default, Rule: "default", Reason: "no rule matched"}
	if v.Tier == Elevated {
		v.ApproverClass = "approve.credentials"
	}
	return v
}

func (rule Rule) matches(f Facts) bool {
	if !slices.Contains(rule.Actions, f.Action) {
		return false
	}
	if len(rule.Kinds) > 0 && !slices.Contains(rule.Kinds, f.Kind) {
		return false
	}
	if rule.Audience != "" && rule.Audience != "*" && rule.Audience != f.Audience {
		return false
	}
	if len(rule.Scopes) > 0 && !subset(f.Scopes, rule.Scopes) {
		return false
	}
	for _, s := range f.Scopes {
		if len(rule.Verbs) > 0 && !slices.Contains(rule.Verbs, s[strings.Index(s, ".")+1:]) {
			return false
		}
	}
	if rule.MaxTTL > 0 && (f.TTL <= 0 || f.TTL > rule.MaxTTL) {
		return false
	}
	if rule.Self && !f.Self() {
		return false
	}
	return true
}

// floor holds the owner's fixed rulings (decision 2026-11-19): what is always critical, and what is always
// ground. Rules files cannot lower a critical floor.
func floor(f Facts) (Verdict, bool) {
	crit := func(rule, reason string) (Verdict, bool) {
		return Verdict{Tier: Critical, Rule: "floor:" + rule, Reason: reason}, true
	}
	// The owner's own request is the critical approval itself.
	if f.RequesterAdmin && f.RequesterKind == "human" {
		return Verdict{Tier: Critical, Rule: "floor:owner-direct", Reason: "requested by the owner"}, true
	}
	for _, s := range f.Scopes {
		verb := s[strings.Index(s, ".")+1:]
		if verb == "admin" || strings.HasSuffix(verb, ".admin") || strings.HasPrefix(verb, "admin.") || strings.Contains(s, "*") {
			return crit("admin-scope", "admin or wildcard scope")
		}
		if strings.Contains(verb, "user/") || strings.HasSuffix(verb, ".user") {
			return crit("user-data", "owner (user/*) data")
		}
	}
	if f.Audience == "warden" && !subset(f.Scopes, BaseScopes) {
		return crit("warden-authority", "authority over Warden itself")
	}
	if f.Kind == "human" {
		return crit("human", "credentials for a human principal")
	}
	// An authority seat acting for the signed-in owner, inside SeatRefusal's limits: the owner's decision,
	// made through the seat. It sits below the admin, user-data, Warden and human floors on purpose.
	if f.RequesterSeat && SeatRefusal(f) == "" {
		return Verdict{Tier: Critical, Rule: "floor:seat-direct", Reason: "decided by an authority seat for the owner"}, true
	}
	switch f.Action {
	case ActionDevice:
		return crit("device", "device sign-in is approved by the owner")
	case ActionEnroll:
		if f.PrincipalExists {
			return crit("re-enroll", "a new parent credential for an existing principal")
		}
	case ActionGrant:
		if !f.Self() {
			return crit("other-principal", "credentials for another principal")
		}
		if f.Renewal {
			return Verdict{Tier: Ground, Rule: "floor:renewal", Reason: "renewal inside an existing grant"}, true
		}
	}
	return Verdict{}, false
}

func subset(want, have []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// PDP adapts Rules to libs/security/policy. Context carries the Facts under "facts". Ground is Allow,
// elevated and critical are Ask with an approval obligation whose reference is "tier:<tier>", deny is Deny.
type PDP struct{ Rules *Rules }

// FactsKey is the policy.Request Context key holding Facts.
const FactsKey = "facts"

// Evaluate implements libpolicy.PDP.
func (p PDP) Evaluate(_ context.Context, req libpolicy.Request) (libpolicy.Decision, error) {
	f, ok := req.Context[FactsKey].(Facts)
	if !ok || p.Rules == nil {
		return libpolicy.Decision{}, errors.New("policy: no facts")
	}
	v := p.Rules.Classify(f)
	match := []libpolicy.PolicyMatch{{ID: v.Rule, Source: "warden-rules", Reason: v.Reason}}
	switch v.Tier {
	case Ground:
		return libpolicy.Decision{Effect: libpolicy.Allow, Reason: "ground", MatchedPolicies: match}, nil
	case Elevated, Critical:
		return libpolicy.Decision{Effect: libpolicy.Ask, Reason: string(v.Tier), MatchedPolicies: match,
			Obligations: []libpolicy.Obligation{{Kind: libpolicy.Approval, PolicyID: v.Rule, Reference: "tier:" + string(v.Tier)}}}, nil
	default:
		return libpolicy.Decision{Effect: libpolicy.Deny, Reason: "deny", MatchedPolicies: match}, nil
	}
}

// TierOf reads the tier back from an evaluated decision.
func TierOf(d libpolicy.Decision) Tier {
	switch d.Effect {
	case libpolicy.Allow:
		return Ground
	case libpolicy.Ask:
		for _, o := range d.Obligations {
			if ref, ok := strings.CutPrefix(o.Reference, "tier:"); ok && o.Kind == libpolicy.Approval {
				return Tier(ref)
			}
		}
		return Critical
	default:
		return Refused
	}
}
