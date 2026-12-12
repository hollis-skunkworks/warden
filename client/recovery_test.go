package client

// End-to-end recovery tests: the Minter against the real service and its /v1/token and discovery handlers,
// behind a proxy the test controls (Caddy in production). These are the done-checks of the mint-recovery
// change; the fake issuer in minter_test.go covers the client's own rules.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hollis-labs/libs/core/store/migrate"
	"github.com/hollis-labs/libs/core/store/storetest"
	"github.com/hollis-labs/libs/security/secrets/tokenfile"

	"github.com/hollis-labs/warden/internal/api"
	"github.com/hollis-labs/warden/internal/approval"
	wissuer "github.com/hollis-labs/warden/internal/issuer"
	"github.com/hollis-labs/warden/internal/policy"
	"github.com/hollis-labs/warden/internal/service"
	"github.com/hollis-labs/warden/internal/storage"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// proxy stands in front of Warden. down: it answers 502 and Warden never sees the request (Warden is
// restarting). drop: Warden handles /v1/token and commits, and the proxy answers 502 instead of the 200.
type proxy struct {
	warden     http.Handler
	down, drop atomic.Bool
	tokenCalls atomic.Int64 // /v1/token requests that reached Warden
	mu         sync.Mutex
	lost       []service.Token // the answers the proxy dropped (only the test sees them)
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.down.Load() {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
		return
	}
	if r.URL.Path != "/v1/token" {
		p.warden.ServeHTTP(w, r)
		return
	}
	p.tokenCalls.Add(1)
	if !p.drop.Load() {
		p.warden.ServeHTTP(w, r)
		return
	}
	rec := httptest.NewRecorder()
	p.warden.ServeHTTP(rec, r)
	if rec.Code == http.StatusOK {
		var t service.Token
		_ = json.Unmarshal(rec.Body.Bytes(), &t)
		p.mu.Lock()
		p.lost = append(p.lost, t)
		p.mu.Unlock()
	}
	w.WriteHeader(http.StatusBadGateway)
}

type wardenEnv struct {
	t     *testing.T
	ctx   context.Context
	svc   *service.Service
	clock *testClock
	px    *proxy
	srv   *httptest.Server
	file  string
	sub   string
	owner service.Caller
	logs  *bytes.Buffer
	errs  []error
}

func newWardenEnv(t *testing.T, cfg service.Config) *wardenEnv {
	t.Helper()
	ctx := context.Background()
	st := storetest.SQLite(t)
	fsys, root := storage.Migrations()
	if err := migrate.UpStore(ctx, st, migrate.Source{FS: fsys, Root: root}); err != nil {
		t.Fatal(err)
	}
	keys, err := wissuer.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Default()
	if err != nil {
		t.Fatal(err)
	}
	clk := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	fake := approval.NewFake()
	fake.Now = clk.Now
	cfg.Issuer = "https://warden.test"
	svc, err := service.New(ctx, service.Options{Store: st, Keys: keys, Rules: rules, Approver: fake, DecisionKeys: fake.Keys(),
		Config: cfg, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, m := range api.New(svc, api.Metadata{Issuer: cfg.Issuer, BaseURL: "https://warden.test"}, nil).Mounts() {
		mux.Handle(m.Pattern, m.Handler)
	}
	e := &wardenEnv{t: t, ctx: ctx, svc: svc, clock: clk, px: &proxy{warden: mux}, sub: "app:studio", logs: &bytes.Buffer{},
		owner: service.Caller{Sub: "user:1", Kind: service.KindHuman, Scopes: []string{"*"}, Admin: true, Human: true}}
	e.srv = httptest.NewServer(e.px)
	t.Cleanup(e.srv.Close)
	en, err := svc.Enroll(ctx, &e.owner, service.EnrollInput{Sub: e.sub, Kind: service.KindApp})
	if err != nil {
		t.Fatal(err)
	}
	_, got, err := svc.PollEnrollment(ctx, en.ID, en.PollToken)
	if err != nil || got == nil {
		t.Fatalf("collect: %v", err)
	}
	e.file = filepath.Join(t.TempDir(), "warden.token")
	if err := tokenfile.Write(e.file, got.RefreshToken); err != nil {
		t.Fatal(err)
	}
	old := clock
	clock = clk.Now
	t.Cleanup(func() { clock = old })
	t.Cleanup(e.assertNoSecrets)
	return e
}

func (e *wardenEnv) minter() *Minter {
	return &Minter{Client: &Client{BaseURL: e.srv.URL}, ParentFile: e.file, Audience: "warden",
		Log: slog.New(slog.NewTextHandler(syncWriter{e.logs}, nil))}
}

func (e *wardenEnv) mint() (Token, error) {
	t, err := e.minter().MintToken(e.ctx)
	if err != nil {
		e.errs = append(e.errs, err)
	}
	return t, err
}

func (e *wardenEnv) readMarker() (marker, bool) {
	raw, err := os.ReadFile(e.file + MarkerSuffix)
	if err != nil {
		return marker{}, false
	}
	var mk marker
	if err := json.Unmarshal(raw, &mk); err != nil {
		e.t.Fatalf("marker: %v", err)
	}
	return mk, true
}

func (e *wardenEnv) family() service.Family {
	e.t.Helper()
	fams, err := e.svc.ListFamilies(e.ctx, e.owner, e.sub)
	if err != nil || len(fams) != 1 {
		e.t.Fatalf("families: %+v %v", fams, err)
	}
	return fams[0]
}

func (e *wardenEnv) wantLive() {
	e.t.Helper()
	if f := e.family(); !f.RevokedAt.IsZero() {
		e.t.Fatalf("family revoked (%s), want live", f.Reason)
	}
}

// No parent, mint id or token in an error or a log line.
func (e *wardenEnv) assertNoSecrets() {
	mk, _ := e.readMarker()
	for _, err := range e.errs {
		if strings.Contains(err.Error(), "wdn_") || mk.MintID != "" && strings.Contains(err.Error(), mk.MintID) {
			e.t.Errorf("an error carries a credential or the mint id: %v", err)
		}
	}
	if strings.Contains(e.logs.String(), "wdn_") || strings.Contains(e.logs.String(), "eyJ") {
		e.t.Errorf("a log line carries a credential or the mint id:\n%s", e.logs.String())
	}
}

func wantRetrying(t *testing.T, err error) *RotationUncertainError {
	t.Helper()
	var ue *RotationUncertainError
	if !errors.As(err, &ue) || !ue.Retrying || ue.NextAttempt.IsZero() {
		t.Fatalf("got %v, want a RotationUncertainError the Minter retries", err)
	}
	return ue
}

// Done-check a: Warden is down (restarting behind the proxy): the proxy answers 502 and Warden never sees
// the request. The Minter keeps the marker and its mint id, paces its retries (a paced call and a probe of
// a still-down Warden send no parent), and the next MintToken after Warden is back succeeds with no
// operator: the family stays live and the marker is gone.
func TestRecoveryWardenDown(t *testing.T) {
	e := newWardenEnv(t, service.Config{})
	if _, err := e.mint(); err != nil {
		t.Fatal(err)
	}
	e.px.down.Store(true)
	_, err := e.mint()
	wantRetrying(t, err)
	mk, ok := e.readMarker()
	if !ok || mk.State != stateInflight || !mintIDRe.MatchString(mk.MintID) || mk.Attempts != 1 {
		t.Fatalf("marker %+v (present %v)", mk, ok)
	}
	if strings.Contains(err.Error(), mk.MintID) {
		t.Fatal("the error carries the mint id")
	}
	calls := e.px.tokenCalls.Load()
	if calls != 1 {
		t.Fatalf("Warden saw %d token calls, want 1 (the first mint only)", calls)
	}
	// Paced: an immediate call sends nothing and writes nothing.
	_, err = e.mint()
	ue := wantRetrying(t, err)
	if !strings.Contains(ue.Cause, "waiting to retry") {
		t.Fatalf("cause %q", ue.Cause)
	}
	if mk2, _ := e.readMarker(); mk2.Attempts != 1 {
		t.Fatalf("a paced call wrote the marker: %+v", mk2)
	}
	// Past the backoff, Warden still down: the probe fails, the parent is not sent, the attempt is counted.
	e.clock.Add(RetryBaseDelay)
	_, err = e.mint()
	ue = wantRetrying(t, err)
	if !strings.Contains(ue.Cause, "not answering") {
		t.Fatalf("cause %q", ue.Cause)
	}
	if mk2, _ := e.readMarker(); mk2.Attempts != 2 || mk2.MintID != mk.MintID {
		t.Fatalf("marker after a failed probe: attempts %d, same mint id %v", mk2.Attempts, mk2.MintID == mk.MintID)
	}
	if e.px.tokenCalls.Load() != calls {
		t.Fatal("a parent was sent while Warden was down")
	}
	// Warden is back.
	e.px.down.Store(false)
	e.clock.Add(retryDelay(2))
	tok, err := e.mint()
	if err != nil || tok.AccessToken == "" {
		t.Fatalf("after Warden is up: %v", err)
	}
	if _, ok := e.readMarker(); ok {
		t.Fatal("the marker is still there")
	}
	e.wantLive()
	if _, err = e.svc.VerifyOwn(tok.AccessToken, "warden"); err != nil {
		t.Fatalf("token: %v", err)
	}
	if _, err = e.mint(); err != nil {
		t.Fatalf("the next ordinary mint: %v", err)
	}
	if !strings.Contains(e.logs.String(), "retried and settled") {
		t.Fatalf("no recovery log line:\n%s", e.logs.String())
	}
}

// Done-check b: Warden committed the rotation and the proxy dropped the 200. A retry with the same mint id
// gets a working successor; the token of the lost answer is denied; the family stays live; the lost
// successor is refused afterwards.
func TestRecoveryLostAnswer(t *testing.T) {
	e := newWardenEnv(t, service.Config{})
	e.px.drop.Store(true)
	_, err := e.mint()
	wantRetrying(t, err)
	if len(e.px.lost) != 1 || e.px.lost[0].RefreshToken == "" {
		t.Fatalf("the proxy dropped %d answers", len(e.px.lost))
	}
	lost := e.px.lost[0]
	e.px.drop.Store(false)
	e.clock.Add(RetryBaseDelay)
	tok, err := e.mint()
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, ok := e.readMarker(); ok {
		t.Fatal("the marker is still there")
	}
	e.wantLive()
	saved, _ := tokenfile.Read(e.file)
	if saved == lost.RefreshToken {
		t.Fatal("the file holds the lost successor")
	}
	if _, err = e.svc.VerifyOwn(tok.AccessToken, "warden"); err != nil {
		t.Fatalf("the retry's token: %v", err)
	}
	if _, err = e.svc.VerifyOwn(lost.AccessToken, ""); err == nil {
		t.Fatal("the lost answer's token still verifies")
	}
	for range 2 {
		if _, err = e.mint(); err != nil {
			t.Fatalf("an ordinary mint after recovery: %v", err)
		}
	}
	e.wantLive()
	// The lost successor is refused (and, being a replay of a spent credential, revokes the family: nobody
	// legitimately holds it once the retry superseded it).
	_, err = (&Client{BaseURL: e.srv.URL}).Refresh(e.ctx, lost.RefreshToken, "warden", nil, 0)
	if !DeadParent(err) {
		t.Fatalf("the lost successor: %v", err)
	}
	if strings.Contains(err.Error(), "wdn_") {
		t.Fatalf("credential in error: %v", err)
	}
}

// Done-check e: a retry after the window is refused safely: Warden treats it as reuse and revokes the
// family (whose only live parent is the lost successor nobody holds), and the Minter records the parent
// as dead: the same end state, and the same operator step (re-enroll), as before mint ids.
func TestRecoveryAfterTheWindowIsDead(t *testing.T) {
	e := newWardenEnv(t, service.Config{MintRetryWindow: 2 * time.Hour})
	e.px.drop.Store(true)
	_, err := e.mint()
	wantRetrying(t, err)
	e.px.drop.Store(false)
	e.clock.Add(2*time.Hour + time.Second)
	_, err = e.mint()
	if !errors.Is(err, ErrParentDead) || !IsCode(err, "invalid_grant") {
		t.Fatalf("retry after the window: %v", err)
	}
	if mk, ok := e.readMarker(); !ok || mk.State != stateDead {
		t.Fatalf("marker %+v", mk)
	}
	if f := e.family(); f.RevokedAt.IsZero() {
		t.Fatal("family live after a retry past the window")
	}
	calls := e.px.tokenCalls.Load()
	if _, err = e.mint(); !errors.Is(err, ErrParentDead) || e.px.tokenCalls.Load() != calls {
		t.Fatalf("a dead marker must fail fast: %v", err)
	}
}

// Done-check f (client side): a marker written before mint ids (no mint_id) keeps today's behavior: every
// mint fails at once, nothing is sent, and the error asks for an operator.
func TestRecoveryPreChangeMarkerBlocks(t *testing.T) {
	e := newWardenEnv(t, service.Config{})
	parent, _ := tokenfile.Read(e.file)
	pre := `{"version":1,"state":"inflight","started_at":"2026-12-12T06:33:07Z","audience":"warden","parent_fingerprint":"` +
		fingerprint(parent) + `","pid":4242}` + "\n"
	if err := writeDurable(e.file+MarkerSuffix, []byte(pre)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.clock.Add(time.Hour)
		_, err := e.mint()
		var ue *RotationUncertainError
		if !errors.As(err, &ue) || ue.Retrying || !strings.Contains(err.Error(), "install a new parent") {
			t.Fatalf("pre-change marker: %v", err)
		}
	}
	if e.px.tokenCalls.Load() != 0 {
		t.Fatal("a parent was sent under a pre-change marker")
	}
	e.wantLive()
}

// Done-check f (old client): a client that sends no mint id against the new server rotates as before, and
// a replay still revokes the family.
func TestRecoveryOldClientAgainstNewServer(t *testing.T) {
	e := newWardenEnv(t, service.Config{})
	c := &Client{BaseURL: e.srv.URL}
	p0, _ := tokenfile.Read(e.file)
	t1, err := c.Refresh(e.ctx, p0, "warden", nil, 0)
	if err != nil || t1.RefreshToken == "" {
		t.Fatalf("old client refresh: %v", err)
	}
	if _, err := c.Refresh(e.ctx, t1.RefreshToken, "warden", nil, 0); err != nil {
		t.Fatalf("old client second refresh: %v", err)
	}
	e.wantLive()
	if _, err := c.Refresh(e.ctx, p0, "warden", nil, 0); !DeadParent(err) {
		t.Fatalf("old client replay: %v", err)
	}
	if f := e.family(); f.RevokedAt.IsZero() || f.Reason != "reuse detected" {
		t.Fatalf("family after an old client's replay: %+v", f)
	}
}

// Discovery advertises the window the client checks before retrying.
func TestMetadataAdvertisesMintRetryWindow(t *testing.T) {
	for want, cfg := range map[int64]service.Config{259200: {}, 3600: {MintRetryWindow: time.Hour}, 0: {MintRetryWindow: -1}} {
		e := newWardenEnv(t, cfg)
		md, err := (&Client{BaseURL: e.srv.URL}).Metadata(e.ctx)
		if err != nil || md.MintRetryWindowSeconds != want {
			t.Fatalf("window %d: %+v %v", want, md, err)
		}
	}
}
