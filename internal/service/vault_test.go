package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hollis-labs/warden/internal/issuer"
	"github.com/hollis-labs/warden/internal/policy"
	"github.com/hollis-labs/warden/internal/service"
	"github.com/hollis-labs/warden/internal/vault"
)

// Fake values only: none of these is a real key.
const (
	fakeV1 = "fake-design-openai-value-one"
	fakeV2 = "fake-design-openai-value-two"
	fakeRF = "fake-recraft-value"
)

func (h *harness) put(ref, value string) service.SecretMeta {
	h.t.Helper()
	m, err := h.svc.PutSecret(h.ctx, h.owner, service.SecretPut{Ref: ref, Value: value})
	if err != nil {
		h.t.Fatalf("put %s: %v", ref, err)
	}
	return m
}

func (h *harness) allow(target, sub string) {
	h.t.Helper()
	if _, err := h.svc.AllowSecret(h.ctx, h.owner, target, sub); err != nil {
		h.t.Fatalf("allow %s to %s: %v", target, sub, err)
	}
}

// noValueAnywhere fails if any audit row or any stored vault row holds one of the values.
func (h *harness) noValueAnywhere(values ...string) {
	h.t.Helper()
	es, err := h.svc.Audit(h.ctx, h.owner, "", 500)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range es {
		for _, v := range values {
			if strings.Contains(e.Detail, v) || strings.Contains(e.Subject, v) || strings.Contains(e.Actor, v) {
				h.t.Fatalf("audit row %d (%s) holds a secret value", e.ID, e.Action)
			}
		}
	}
	rows, err := h.st.Reader().QueryContext(h.ctx, `SELECT ref, kind, alg, kek_id, wrapped_dek, nonce, ciphertext, created_by FROM vault_secrets`)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		cols := make([]string, 8)
		ptrs := make([]any, len(cols))
		for i := range cols {
			ptrs[i] = &cols[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			h.t.Fatal(err)
		}
		for _, c := range cols {
			for _, v := range values {
				if strings.Contains(c, v) {
					h.t.Fatalf("vault_secrets row %s stores a value in plaintext", cols[0])
				}
			}
		}
	}
}

func audits(t *testing.T, h *harness, subject string) []string {
	t.Helper()
	es, err := h.svc.Audit(h.ctx, h.owner, subject, 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(es) - 1; i >= 0; i-- {
		out = append(out, es[i].Actor+" "+es[i].Action)
	}
	return out
}

func TestVaultPutFetchRotateAudit(t *testing.T) {
	h := newHarness(t)
	h.enroll("service:design-suite", service.KindApp)
	h.enroll("service:audio-suite", service.KindApp)
	design := as("service:design-suite", service.KindApp)
	audio := as("service:audio-suite", service.KindApp)

	m := h.put("warden://design-suite/openai_api_key", fakeV1)
	if m.Version != 1 || m.Env != "OPENAI_API_KEY" || m.Scope != "design-suite" || m.Kind != "api_key" || m.KEKID != h.kek.ID() {
		t.Fatalf("put: %+v", m)
	}
	h.put("warden://design-suite/recraft_api_key", fakeRF)

	// Nobody reads before an allow, the owner included.
	_, err := h.svc.FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "fetch before allow")
	_, err = h.svc.FetchSecrets(h.ctx, h.owner, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "owner fetch without an allow")

	h.allow("warden://design-suite/*", "service:design-suite")
	got, err := h.svc.FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	if err != nil || len(got) != 2 {
		t.Fatalf("fetch: %+v %v", got, err)
	}
	if got[0].Env != "OPENAI_API_KEY" || got[0].Value != fakeV1 || got[1].Env != "RECRAFT_API_KEY" || got[1].Value != fakeRF {
		t.Fatalf("fetch values: %+v", got)
	}

	// Another principal is refused, by scope and by reference.
	_, err = h.svc.FetchSecrets(h.ctx, audio, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "other principal, scope")
	_, err = h.svc.FetchSecrets(h.ctx, audio, service.SecretFetch{Refs: []string{"warden://design-suite/openai_api_key"}})
	wantErr(t, err, service.ErrForbidden, "other principal, ref")

	// Rotation: version 2 is what a reader gets.
	m2 := h.put("warden://design-suite/openai_api_key", fakeV2)
	if m2.Version != 2 || m2.RotatedAt.IsZero() || !m2.CreatedAt.Equal(m.CreatedAt) {
		t.Fatalf("rotate: %+v", m2)
	}
	got, err = h.svc.FetchSecrets(h.ctx, design, service.SecretFetch{Refs: []string{"warden://design-suite/openai_api_key"}})
	if err != nil || len(got) != 1 || got[0].Value != fakeV2 || got[0].Version != 2 {
		t.Fatalf("fetch after rotate: %+v %v", got, err)
	}

	// One allowed reference does not open its neighbors.
	h.allow("warden://design-suite/recraft_api_key", "service:audio-suite")
	got, err = h.svc.FetchSecrets(h.ctx, audio, service.SecretFetch{Scope: "design-suite"})
	if err != nil || len(got) != 1 || got[0].Env != "RECRAFT_API_KEY" {
		t.Fatalf("single-ref allow: %+v %v", got, err)
	}
	_, err = h.svc.FetchSecrets(h.ctx, audio, service.SecretFetch{Refs: []string{"warden://design-suite/recraft_api_key", "warden://design-suite/openai_api_key"}})
	wantErr(t, err, service.ErrForbidden, "a fetch with one unreadable reference")

	// Disallow takes effect at once.
	if err = h.svc.DisallowSecret(h.ctx, h.owner, "warden://design-suite/recraft_api_key", "service:audio-suite"); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.FetchSecrets(h.ctx, audio, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "after disallow")

	// The audit trail names who, what and which version, and never a value.
	want := []string{"user:1 vault.put", "user:1 vault.rotate", "service:design-suite vault.read", "service:design-suite vault.read",
		"service:audio-suite vault.read.denied"}
	trail := strings.Join(audits(t, h, "warden://design-suite/openai_api_key"), "|")
	for _, w := range want[:4] {
		if !strings.Contains(trail, w) {
			t.Errorf("audit for the openai key lacks %q: %s", w, trail)
		}
	}
	if denied := strings.Join(audits(t, h, "warden://design-suite/*"), "|"); !strings.Contains(denied, want[4]) {
		t.Errorf("refused scope read not audited: %s", denied)
	}
	h.noValueAnywhere(fakeV1, fakeV2, fakeRF)
}

func TestVaultOwnerOnlyWrites(t *testing.T) {
	h := newHarness(t)
	h.enroll("service:design-suite", service.KindApp)
	design := as("service:design-suite", service.KindApp)
	_, err := h.svc.PutSecret(h.ctx, design, service.SecretPut{Ref: "warden://design-suite/openai_api_key", Value: fakeV1})
	wantErr(t, err, service.ErrForbidden, "a principal puts a secret")
	h.put("warden://design-suite/openai_api_key", fakeV1)
	_, err = h.svc.AllowSecret(h.ctx, design, "warden://design-suite/*", "service:design-suite")
	wantErr(t, err, service.ErrForbidden, "a principal allows itself")
	wantErr(t, h.svc.DeleteSecret(h.ctx, design, "warden://design-suite/openai_api_key"), service.ErrForbidden, "a principal deletes")
	_, err = h.svc.AllowSecret(h.ctx, h.owner, "warden://design-suite/*", "service:nobody")
	wantErr(t, err, service.ErrNotFound, "allow to an unknown principal")

	// A principal lists only what it may read; the owner lists everything.
	if ms, _ := h.svc.ListSecrets(h.ctx, design, ""); len(ms) != 0 {
		t.Fatalf("listed before allow: %+v", ms)
	}
	h.allow("warden://design-suite/*", "service:design-suite")
	if ms, _ := h.svc.ListSecrets(h.ctx, design, ""); len(ms) != 1 {
		t.Fatalf("list after allow: %+v", ms)
	}

	// Delete removes every version.
	h.put("warden://design-suite/openai_api_key", fakeV2)
	if err = h.svc.DeleteSecret(h.ctx, h.owner, "warden://design-suite/openai_api_key"); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "fetch after delete")
	if ms, _ := h.svc.ListSecrets(h.ctx, h.owner, ""); len(ms) != 0 {
		t.Fatalf("deleted secret still listed: %+v", ms)
	}
}

func TestVaultRefusesBadInput(t *testing.T) {
	h := newHarness(t)
	for _, in := range []service.SecretPut{
		{Ref: "warden://design-suite/openai_api_key"},                          // empty value
		{Ref: "design-suite/openai_api_key", Value: "x"},                       // no scheme
		{Ref: "warden://design-suite/9key", Value: "x"},                        // no valid env name
		{Ref: "warden://design-suite/key", Value: "x", Kind: "rocket"},         // unknown kind
		{Ref: "warden://design-suite/key", Value: strings.Repeat("x", 33<<10)}, // too large
	} {
		if _, err := h.svc.PutSecret(h.ctx, h.owner, in); err == nil {
			t.Errorf("put %q accepted", in.Ref)
		}
	}
	_, err := h.svc.FetchSecrets(h.ctx, h.owner, service.SecretFetch{})
	wantErr(t, err, service.ErrInvalid, "fetch without scope or refs")
}

// A disabled principal reads nothing, even with an allow entry.
func TestVaultDisabledPrincipal(t *testing.T) {
	h := newHarness(t)
	h.enroll("service:design-suite", service.KindApp)
	h.put("warden://design-suite/openai_api_key", fakeV1)
	h.allow("warden://design-suite/*", "service:design-suite")
	if err := h.svc.DisablePrincipal(h.ctx, h.owner, "service:design-suite", "test"); err != nil {
		t.Fatal(err)
	}
	_, err := h.svc.FetchSecrets(h.ctx, as("service:design-suite", service.KindApp), service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "disabled principal")
}

// Records survive a restart (a new Service on the same store) and open under an old KEK after rotation;
// without the KEK they do not open, and without any KEK the vault is off.
func TestVaultDurableAndKEKRotation(t *testing.T) {
	h := newHarness(t)
	h.enroll("service:design-suite", service.KindApp)
	h.put("warden://design-suite/openai_api_key", fakeV1)
	h.allow("warden://design-suite/*", "service:design-suite")
	design := as("service:design-suite", service.KindApp)

	reopen := func(s *vault.Sealer) *service.Service {
		keys, err := issuer.Open(t.TempDir(), 0)
		if err != nil {
			t.Fatal(err)
		}
		rules, _ := policy.Default()
		svc, err := service.New(context.Background(), service.Options{Store: h.st, Keys: keys, Rules: rules, Vault: s})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	next, _, _ := vault.GenerateKEK()
	rotated := reopen(&vault.Sealer{Active: next, Old: []vault.KEK{h.kek}})
	got, err := rotated.FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	if err != nil || len(got) != 1 || got[0].Value != fakeV1 {
		t.Fatalf("fetch under a rotated KEK: %+v %v", got, err)
	}
	stranger, _, _ := vault.GenerateKEK()
	_, err = reopen(&vault.Sealer{Active: stranger}).FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrUnavailable, "fetch without the sealing KEK")

	off := reopen(nil)
	_, err = off.FetchSecrets(h.ctx, design, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrUnavailable, "fetch with the vault off")
	_, err = off.PutSecret(h.ctx, h.owner, service.SecretPut{Ref: "warden://design-suite/x", Value: "y"})
	wantErr(t, err, service.ErrUnavailable, "put with the vault off")
}

func TestEnvNames(t *testing.T) {
	r, err := service.RefForEnv("design-suite", "OPENAI_API_KEY")
	if err != nil || r.String() != "warden://design-suite/openai_api_key" || service.EnvName(r) != "OPENAI_API_KEY" {
		t.Fatalf("%v %v", r, err)
	}
	r, _ = vault.ParseRef("warden://avatars/openrouter-key")
	if service.EnvName(r) != "OPENROUTER_KEY" {
		t.Fatal(service.EnvName(r))
	}
	if _, err := service.RefForEnv("design-suite", "lower"); err == nil {
		t.Fatal("a lowercase env name accepted")
	}
}

// The vault operator (warden.vault.write) manages the vault and nothing else: it puts and allows, but it
// reads no value, cannot allow itself, and is no admin elsewhere. Asking for the scope is critical tier.
func TestVaultOperator(t *testing.T) {
	h := newHarness(t)
	h.enroll("service:design-suite", service.KindApp)
	h.enroll("app:warden-vault-operator", service.KindApp)
	op := service.Caller{Sub: "app:warden-vault-operator", Kind: service.KindApp, Scopes: []string{"warden.read", service.VaultScope}}

	if _, err := h.svc.PutSecret(h.ctx, op, service.SecretPut{Ref: "warden://design-suite/openai_api_key", Value: fakeV1}); err != nil {
		t.Fatalf("operator put: %v", err)
	}
	if _, err := h.svc.AllowSecret(h.ctx, op, "warden://design-suite/*", "service:design-suite"); err != nil {
		t.Fatalf("operator allow: %v", err)
	}
	_, err := h.svc.AllowSecret(h.ctx, op, "warden://design-suite/*", "app:warden-vault-operator")
	wantErr(t, err, service.ErrForbidden, "operator allows itself")
	_, err = h.svc.FetchSecrets(h.ctx, op, service.SecretFetch{Scope: "design-suite"})
	wantErr(t, err, service.ErrForbidden, "operator reads a value")
	if ms, _ := h.svc.ListSecrets(h.ctx, op, ""); len(ms) != 1 {
		t.Fatalf("operator list: %+v", ms)
	}
	if rs, rerr := h.svc.ListReaders(h.ctx, op, ""); rerr != nil || len(rs) != 1 {
		t.Fatalf("operator readers: %+v %v", rs, rerr)
	}
	if _, err = h.svc.Audit(h.ctx, op, "", 10); err == nil {
		t.Fatal("the vault operator read the audit log (an admin route)")
	}
	got, err := h.svc.FetchSecrets(h.ctx, as("service:design-suite", service.KindApp), service.SecretFetch{Scope: "design-suite"})
	if err != nil || len(got) != 1 || got[0].Value != fakeV1 {
		t.Fatalf("reader after operator put: %v", err)
	}
	if trail := strings.Join(audits(t, h, "warden://design-suite/openai_api_key"), "|"); !strings.Contains(trail, "app:warden-vault-operator vault.put") {
		t.Fatalf("operator put not audited under its sub: %s", trail)
	}

	// Asking for the scope is never ground: the owner decides it (Gatecrasher card).
	r, err := h.svc.CreateRequest(h.ctx, as("app:warden-vault-operator", service.KindApp),
		service.RequestInput{Audience: "warden", Scopes: []string{"warden.read", service.VaultScope}})
	if err != nil || r.Tier != "critical" || r.Status != "pending" {
		t.Fatalf("vault scope request: %+v %v", r, err)
	}
}
