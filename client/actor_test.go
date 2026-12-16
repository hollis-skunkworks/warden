package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"
)

// fakeWarden answers the calls an ActorHolder makes: authenticated enroll, poll, token, family revoke.
type fakeWarden struct {
	mu       sync.Mutex
	parents  map[string]string // current parent -> principal
	gen      int
	enrolled []EnrollInput
	bearers  []string
	revoked  []string
	minted   []string // aud
	tier     string
}

func jwt(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func (f *fakeWarden) next(sub string) string {
	f.gen++
	p := "wdn_p_" + sub + "_" + string(rune('a'+f.gen%26)) + strings.Repeat("x", 24) + time.Now().Format("150405.000000000")
	f.parents[p] = sub
	return p
}

func (f *fakeWarden) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/.well-known/oauth-authorization-server":
		_, _ = w.Write([]byte(`{"issuer":"x","mint_retry_window_seconds":259200}`))
	case r.URL.Path == "/api/v1/enroll":
		f.bearers = append(f.bearers, r.Header.Get("Authorization"))
		var in EnrollInput
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.enrolled = append(f.enrolled, in)
		_ = json.NewEncoder(w).Encode(map[string]any{"enrollment_id": "enr_1", "status": "pending", "tier": f.tier, "poll_token": "poll", "interval": 1})
	case strings.HasSuffix(r.URL.Path, "/poll"):
		if f.tier != "ground" {
			_, _ = w.Write([]byte(`{"status":"pending"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "delivered", "sub": "s", "refresh_token": f.next(f.enrolled[0].Sub)})
	case r.URL.Path == "/v1/token":
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_ = r.ParseForm()
		sub, ok := f.parents[r.Form.Get("refresh_token")]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		delete(f.parents, r.Form.Get("refresh_token"))
		aud := r.Form.Get("audience")
		f.minted = append(f.minted, sub+" "+aud+" "+r.Form.Get("scope"))
		exp := time.Now().Add(15 * time.Minute)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": jwt(map[string]any{"jti": "jti-" + strconv.Itoa(len(f.minted)), "sid": "fam_1", "par": "fam_1", "aud": aud}),
			"expires_at":   exp, "aud": aud, "refresh_token": f.next(sub), "grant": "grt_1"})
	case strings.HasPrefix(r.URL.Path, "/api/v1/families/") && strings.HasSuffix(r.URL.Path, "/revoke"):
		f.revoked = append(f.revoked, strings.Split(r.URL.Path, "/")[4])
		_, _ = w.Write([]byte(`{"revoked":"fam_1"}`))
	default:
		http.NotFound(w, r)
	}
}

func newHolder(t *testing.T, f *fakeWarden) (*ActorHolder, string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent.parent")
	f.mu.Lock()
	p := f.next("agent:launcher")
	f.mu.Unlock()
	if err := tokenfile.Write(agent, p); err != nil {
		t.Fatal(err)
	}
	return &ActorHolder{
		Client: &Client{BaseURL: srv.URL}, Agent: &Minter{Client: &Client{BaseURL: srv.URL}, ParentFile: agent, Audience: "warden"},
		ParentSub: "agent:launcher", Sub: "session:s1", StateDir: filepath.Join(dir, "state"),
		TokenFile: filepath.Join(dir, "out", "ops.token"), StatusFile: filepath.Join(dir, "out", "status.json"),
	}, dir
}

func TestActorHolderIssuesAndRevokes(t *testing.T) {
	f := &fakeWarden{parents: map[string]string{}, tier: "ground"}
	h, _ := newHolder(t, f)
	ctx := context.Background()
	if err := h.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Ensure(ctx); err != nil { // idempotent: no second enrollment
		t.Fatal(err)
	}
	if len(f.enrolled) != 1 || f.enrolled[0].Kind != "session" || f.enrolled[0].Parent != "agent:launcher" ||
		f.enrolled[0].Audience != "ops" || strings.Join(f.enrolled[0].Scopes, " ") != "ops.read ops.write" {
		t.Fatalf("enrollment = %+v", f.enrolled)
	}
	if !strings.HasPrefix(f.bearers[0], "Bearer ") {
		t.Fatal("enrollment was not authenticated as the launcher")
	}
	st, err := h.Issue(ctx, ActorStatus{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(h.TokenFile)
	if !strings.HasPrefix(string(b), "e30.") || st.Seq != 1 || st.JTI != st.FirstJTI || st.Family != "fam_1" {
		t.Fatalf("token file %q status %+v", b, st)
	}
	if fi, _ := os.Stat(h.TokenFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", fi.Mode())
	}
	st2, err := h.Issue(ctx, st) // rotation: new jti, first jti kept
	if err != nil || st2.Seq != 2 || st2.JTI == st.JTI || st2.FirstJTI != st.JTI {
		t.Fatalf("rotation = %+v %v", st2, err)
	}
	sb, _ := os.ReadFile(h.StatusFile)
	if strings.Contains(string(sb), "e30.") || strings.Contains(string(sb), "wdn_p_") {
		t.Fatal("status file carries a credential")
	}
	if err := h.Revoke(ctx, st2); err != nil || len(f.revoked) != 1 || f.revoked[0] != "fam_1" {
		t.Fatalf("revoke = %v %v", f.revoked, err)
	}
	for _, m := range f.minted {
		if !strings.HasPrefix(m, "agent:launcher warden") && !strings.HasPrefix(m, "session:s1 ") {
			t.Fatalf("unexpected mint %q", m)
		}
	}
}

func TestActorHolderRunRenewsAndStopsWithoutRevoking(t *testing.T) {
	f := &fakeWarden{parents: map[string]string{}, tier: "ground"}
	h, _ := newHolder(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	sleeps := 0
	h.Sleep = func(ctx context.Context, d time.Duration) error {
		sleeps++
		if sleeps == 3 {
			cancel() // the session closed
		}
		return ctx.Err()
	}
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countPrefix(f.minted, "session:s1 ops"); n != 3 {
		t.Fatalf("ops tokens minted = %d, want 3 (%v)", n, f.minted)
	}
	if len(f.revoked) != 0 {
		t.Fatalf("a stop revoked the family: %v", f.revoked)
	}
	// The closure is a separate step, from the status file alone.
	if err := h.RevokeFromStatus(context.Background()); err != nil || len(f.revoked) != 1 || f.revoked[0] != "fam_1" {
		t.Fatalf("revoke = %v %v", f.revoked, err)
	}
	if err := h.RevokeFromStatus(context.Background()); err != nil || len(f.revoked) != 1 {
		t.Fatalf("second revoke = %v %v", f.revoked, err) // already revoked: nothing sent
	}
	if _, err := os.Stat(h.TokenFile); !os.IsNotExist(err) {
		t.Fatal("token file survived the close")
	}
}

func TestActorHolderPendingEnrollmentIsAnError(t *testing.T) {
	f := &fakeWarden{parents: map[string]string{}, tier: "critical"}
	h, _ := newHolder(t, f)
	now := time.Now()
	h.Now = func() time.Time { now = now.Add(time.Minute); return now }
	h.Sleep = func(context.Context, time.Duration) error { return nil }
	err := h.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "approver") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(h.TokenFile); serr == nil {
		t.Fatal("a token file exists without an approved enrollment")
	}
}

func countPrefix(ss []string, p string) int {
	n := 0
	for _, s := range ss {
		if strings.HasPrefix(s, p) {
			n++
		}
	}
	return n
}
