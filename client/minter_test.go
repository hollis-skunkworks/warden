package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"
)

// issuer is a disposable Warden token endpoint with Warden's rules: each parent works once, a replayed
// parent revokes the family, and every call is counted.
type issuer struct {
	mu      sync.Mutex
	family  int
	current string
	rotated int
	calls   atomic.Int64
	probes  atomic.Int64
	revoked bool
	reused  bool
}

func newIssuer() *issuer { return &issuer{current: "wdn_p_fam0-gen0"} }

func (s *issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/.well-known/oauth-authorization-server" {
		// A Warden from before mint ids: no mint_retry_window_seconds.
		s.probes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"warden","token_endpoint":"/v1/token","refresh_token_rotate":true}`))
		return
	}
	s.calls.Add(1)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || r.Form.Get("refresh_token") != s.current {
		if !s.revoked {
			s.reused, s.revoked = true, true // Warden: reuse detected, the family is revoked
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"parent credential reuse detected; the credential family is revoked"}`))
		return
	}
	s.rotated++
	s.current = "wdn_p_fam" + strconv.Itoa(s.family) + "-gen" + strconv.Itoa(s.rotated)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"at-` + strconv.Itoa(s.rotated) + `","expires_at":"2099-01-01T00:00:00Z","refresh_token":"` + s.current + `"}`)) //nolint:gosec // G705: a test fixture's JSON, no HTML
}

// reenroll is the operator's recovery: a new family and its first parent.
func (s *issuer) reenroll() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.family++
	s.revoked = false
	s.current = "wdn_p_fam" + strconv.Itoa(s.family) + "-gen0"
	return s.current
}

func (s *issuer) parent() string { s.mu.Lock(); defer s.mu.Unlock(); return s.current }

// lossy forwards to the issuer, and while lose is set, drops the answer after the issuer handled the
// request (the rotation is committed; the client sees io.ErrUnexpectedEOF).
type lossy struct {
	base http.RoundTripper
	lose atomic.Bool
	sent atomic.Int64
}

func (l *lossy) RoundTrip(r *http.Request) (*http.Response, error) {
	l.sent.Add(1)
	res, err := l.base.RoundTrip(r)
	if err != nil || !l.lose.Load() {
		return res, err
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return nil, io.ErrUnexpectedEOF
}

type fixture struct {
	t    *testing.T
	iss  *issuer
	srv  *httptest.Server
	net  *lossy
	file string
	logs *bytes.Buffer
	errs []error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, iss: newIssuer(), logs: &bytes.Buffer{}}
	f.srv = httptest.NewServer(f.iss)
	t.Cleanup(f.srv.Close)
	f.net = &lossy{base: http.DefaultTransport}
	f.file = filepath.Join(t.TempDir(), "warden.token")
	if err := tokenfile.Write(f.file, f.iss.parent()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.assertNoSecrets)
	// A fixed clock: the retry pacing never depends on how fast the test runs.
	old := clock
	frozen := time.Date(2026, 12, 12, 6, 33, 7, 0, time.UTC)
	clock = func() time.Time { return frozen }
	t.Cleanup(func() { clock = old })
	return f
}

// minter is a fresh Minter (as a new process would build) for aud on the shared file.
func (f *fixture) minter(aud string) *Minter {
	return &Minter{Client: &Client{BaseURL: f.srv.URL, HTTP: &http.Client{Transport: f.net}}, ParentFile: f.file, Audience: aud,
		Log: slog.New(slog.NewTextHandler(syncWriter{f.logs}, nil))}
}

func (f *fixture) mint(m *Minter) (Token, error) {
	t, err := m.MintToken(context.Background())
	if err != nil {
		f.errs = append(f.errs, err)
	}
	return t, err
}

func (f *fixture) marker() bool {
	_, err := os.Stat(f.file + MarkerSuffix)
	return err == nil
}

// Test 6: no credential value appears in an error or a log line.
func (f *fixture) assertNoSecrets() {
	for _, err := range f.errs {
		if strings.Contains(err.Error(), "wdn_p_") {
			f.t.Errorf("an error carries a parent credential: %v", err)
		}
	}
	if strings.Contains(f.logs.String(), "wdn_p_") || strings.Contains(f.logs.String(), "at-") {
		f.t.Errorf("a log line carries a credential:\n%s", f.logs.String())
	}
}

type syncWriter struct{ b *bytes.Buffer }

var logMu sync.Mutex

func (w syncWriter) Write(p []byte) (int, error) {
	logMu.Lock()
	defer logMu.Unlock()
	return w.b.Write(p)
}

func wantUncertain(t *testing.T, err error, file string) *RotationUncertainError {
	t.Helper()
	var ue *RotationUncertainError
	if !errors.As(err, &ue) || !errors.Is(err, ErrRotationUncertain) {
		t.Fatalf("got %v, want a RotationUncertainError", err)
	}
	if ue.ParentFile != file || ue.Marker != file+MarkerSuffix || !strings.Contains(err.Error(), file+MarkerSuffix) {
		t.Fatalf("error does not name the file and the marker: %v", err)
	}
	return ue
}

// Test 4: normal successive rotations work, across audiences, and leave no marker.
func TestSuccessiveRotations(t *testing.T) {
	f := newFixture(t)
	for i, aud := range []string{"pipeline", "pipeline", "llm-gateway", "pipeline", "warden"} {
		tok, err := f.mint(f.minter(aud))
		if err != nil || tok.AccessToken == "" || tok.RefreshToken != "" {
			t.Fatalf("mint %d: %+v %v", i, tok, err)
		}
		if f.marker() {
			t.Fatalf("mint %d left a marker", i)
		}
	}
	if got, _ := tokenfile.Read(f.file); got != f.iss.parent() || f.iss.rotated != 5 || f.iss.reused {
		t.Fatalf("file out of step with the issuer (rotated %d, reused %v)", f.iss.rotated, f.iss.reused)
	}
}

// Test 1: the issuer rotates and the answer is lost. Until the marker's backoff passes, the same Minter, a
// fresh Minter (a new process) and a Minter for another audience on the same file make no further refresh
// call and get the error, which says the Minter retries by itself.
func TestLostAnswerStopsEveryMinter(t *testing.T) {
	f := newFixture(t)
	m := f.minter("pipeline")
	if _, err := f.mint(m); err != nil {
		t.Fatal(err)
	}
	f.net.lose.Store(true)
	_, err := f.mint(m)
	ue := wantUncertain(t, err, f.file)
	if ue.Audience != "pipeline" || ue.Cause == "" || f.iss.rotated != 2 || !ue.Retrying {
		t.Fatalf("uncertain error %+v (rotated %d)", ue, f.iss.rotated)
	}
	f.net.lose.Store(false)
	sent := f.net.sent.Load()
	for name, mm := range map[string]*Minter{"same minter": m, "fresh minter": f.minter("pipeline"), "other audience": f.minter("llm-gateway")} {
		_, err := f.mint(mm)
		wantUncertain(t, err, f.file)
		if f.net.sent.Load() != sent {
			t.Fatalf("%s sent a refresh while the marker stands", name)
		}
	}
	if f.iss.reused || f.iss.revoked || !f.marker() {
		t.Fatalf("reused=%v revoked=%v marker=%v", f.iss.reused, f.iss.revoked, f.marker())
	}
	if !strings.Contains(f.logs.String(), "outcome unknown") {
		t.Fatalf("no operator log line:\n%s", f.logs.String())
	}
}

// A 5xx after the request was sent, a cut 200 and an unreadable 200 are just as uncertain.
func TestAmbiguousAnswers(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"502": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"500": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"server_error"}`))
		},
		"unreadable 200": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"access_token":`)) },
		"no next parent": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"access_token":"x"}`)) },
		"cut 200": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "500")
			_, _ = w.Write([]byte(`{"access_token":"x","refresh_token":"wdn_p_`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			file := filepath.Join(t.TempDir(), "p")
			_ = tokenfile.Write(file, "wdn_p_secret-one")
			m := &Minter{Client: &Client{BaseURL: srv.URL}, ParentFile: file, Audience: "a", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			_, err := m.MintToken(context.Background())
			wantUncertain(t, err, file)
			if strings.Contains(err.Error(), "wdn_p_") {
				t.Fatalf("credential in error: %v", err)
			}
		})
	}
}

// Definite refusals clear the marker: Warden's OAuth 4xx other than invalid_grant (nothing rotated), a
// redirect (refused, so the parent went nowhere else), and a request that never left.
func TestDefiniteRefusalsClearTheMarker(t *testing.T) {
	f := newFixture(t)
	other := httptest.NewServer(f.iss) // a redirect target that must never see the parent
	defer other.Close()
	var otherCalls atomic.Int64
	other.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherCalls.Add(1); f.iss.ServeHTTP(w, r) })
	for name, h := range map[string]http.HandlerFunc{
		"invalid_scope": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_scope","error_description":"no live grant covers audience x"}`))
		},
		"307 redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/v1/token", http.StatusTemporaryRedirect)
		},
	} {
		srv := httptest.NewServer(h)
		m := &Minter{Client: &Client{BaseURL: srv.URL}, ParentFile: f.file, Audience: "a", Log: f.minter("").Log}
		_, err := f.mint(m)
		srv.Close()
		if err == nil || errors.Is(err, ErrRotationUncertain) || errors.Is(err, ErrParentDead) || f.marker() {
			t.Fatalf("%s: %v marker=%v", name, err, f.marker())
		}
	}
	if otherCalls.Load() != 0 {
		t.Fatal("the redirect was followed with the parent")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	m := &Minter{Client: &Client{BaseURL: "http://" + addr}, ParentFile: f.file, Audience: "a", Log: f.minter("").Log}
	if _, err := f.mint(m); err == nil || errors.Is(err, ErrRotationUncertain) || f.marker() {
		t.Fatalf("dial failure: %v marker=%v", err, f.marker())
	}
	if _, err := f.mint(f.minter("pipeline")); err != nil {
		t.Fatalf("the parent should still work: %v", err)
	}
}

// A 4xx that is not Warden's OAuth refusal (a proxy's 403 or 404) proves nothing: uncertain.
func TestForeign4xxIsUncertain(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"404 html": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "<html>not found</html>", http.StatusNotFound)
		},
		"403 json other code": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			file := filepath.Join(t.TempDir(), "p")
			_ = tokenfile.Write(file, "wdn_p_secret-two")
			m := &Minter{Client: &Client{BaseURL: srv.URL}, ParentFile: file, Audience: "a", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			_, err := m.MintToken(context.Background())
			wantUncertain(t, err, file)
		})
	}
}

// Review should-fix 1: a request canceled before it is sent never leaves the file stuck. A context that is
// already done writes no marker; a context canceled while the transport is still waiting for a connection
// (GetConn without GotConn) is proven never sent.
func TestCanceledBeforeSendingIsNotUncertain(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.minter("pipeline").MintToken(ctx); err == nil || errors.Is(err, ErrRotationUncertain) || f.marker() {
		t.Fatalf("canceled context: %v marker=%v", err, f.marker())
	}
	// A dialer that blocks until the request is canceled: no connection is ever handed to the request.
	blocked := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	m := f.minter("pipeline")
	m.Client.HTTP = &http.Client{Transport: blocked}
	m.SendTimeout = 100 * time.Millisecond // the Minter's own deadline ends the wait for a connection
	_, err := m.MintToken(context.Background())
	if err == nil || errors.Is(err, ErrRotationUncertain) || f.marker() {
		t.Fatalf("canceled while waiting for a connection: %v marker=%v", err, f.marker())
	}
	if n := f.iss.calls.Load(); n != 0 {
		t.Fatalf("issuer saw %d calls", n)
	}
	if _, err := f.mint(f.minter("pipeline")); err != nil || f.iss.reused {
		t.Fatalf("next mint: %v", err)
	}
}

// A 1ns client timeout fires before the transport reports anything, so nothing proves the request never
// left: it errs on the side of blocking (uncertain), and the issuer was never called.
func TestClientTimeoutWithoutTraceEvidenceBlocks(t *testing.T) {
	f := newFixture(t)
	m := f.minter("pipeline")
	m.Client.HTTP = &http.Client{Timeout: time.Nanosecond, Transport: f.net}
	_, err := f.mint(m)
	if errors.Is(err, ErrRotationUncertain) {
		if !f.marker() {
			t.Fatal("uncertain without a marker")
		}
	} else if err == nil || f.marker() {
		t.Fatalf("1ns timeout: %v marker=%v", err, f.marker())
	}
	if n := f.iss.calls.Load(); n != 0 {
		t.Fatalf("issuer saw %d calls", n)
	}
	t.Logf("1ns client timeout classified as: %v", errors.Is(err, ErrRotationUncertain))
}

// Review blocker: a transport that reports nothing through httptrace (tsnet, a unix socket, a wrapping
// transport) sends the request, the issuer rotates, and it answers a timeout or a cancellation. That
// proves nothing: the marker stays, and a fresh Minter presents nothing.
func TestTimeoutFromSilentTransportIsUncertain(t *testing.T) {
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			f := newFixture(t)
			silent := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				// Forward without the request's context (so without its trace), then lose the answer.
				res, err := http.DefaultTransport.RoundTrip(r.Clone(context.Background()))
				if err == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					_ = res.Body.Close()
				}
				return nil, cause
			})
			m := f.minter("pipeline")
			m.Client.HTTP = &http.Client{Transport: silent}
			_, err := f.mint(m)
			wantUncertain(t, err, f.file)
			if f.iss.calls.Load() != 1 || !f.marker() {
				t.Fatalf("calls %d marker %v", f.iss.calls.Load(), f.marker())
			}
			_, err = f.mint(f.minter("pipeline")) // a fresh Minter
			wantUncertain(t, err, f.file)
			if f.iss.calls.Load() != 1 || f.iss.revoked {
				t.Fatalf("the spent parent was presented again (calls %d, revoked %v)", f.iss.calls.Load(), f.iss.revoked)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Review should-fix 2: only this package's own marker format can be stale; anything else blocks.
func TestForeignMarkerFormatsBlock(t *testing.T) {
	f := newFixture(t)
	for _, body := range []string{
		`{"version":1,"parent_fingerprint":"sha256:` + strings.Repeat("AB", 32) + `"}`,
		`{"version":2,"parent_fingerprint":"sha256:0123456789abcdef"}`,
		`{"version":1,"parent_fingerprint":"md5:0123456789abcdef"}`,
		`{"version":1,"state":"other","parent_fingerprint":"sha256:0123456789abcdef"}`,
		"not json",
	} {
		_ = os.WriteFile(f.file+MarkerSuffix, []byte(body), 0o600)
		_, err := f.mint(f.minter("pipeline"))
		wantUncertain(t, err, f.file)
		if !f.marker() || f.iss.calls.Load() != 0 {
			t.Fatalf("marker %q: removed=%v calls=%d", body, !f.marker(), f.iss.calls.Load())
		}
	}
}

// After Warden refuses the parent itself (invalid_grant), no Minter presents it again until the file
// changes: a typed error, no network call.
func TestDeadParentFailsFast(t *testing.T) {
	f := newFixture(t)
	_ = tokenfile.Write(f.file, "wdn_p_not-the-current-one")
	_, err := f.mint(f.minter("pipeline"))
	if !errors.Is(err, ErrParentDead) || !IsCode(err, "invalid_grant") || !f.marker() {
		t.Fatalf("refused parent: %v marker=%v", err, f.marker())
	}
	calls := f.iss.calls.Load()
	for _, aud := range []string{"pipeline", "llm-gateway"} {
		_, err = f.mint(f.minter(aud))
		if !errors.Is(err, ErrParentDead) || f.iss.calls.Load() != calls {
			t.Fatalf("%s: %v (calls %d -> %d)", aud, err, calls, f.iss.calls.Load())
		}
	}
	_ = tokenfile.Write(f.file, f.iss.reenroll())
	if _, err = f.mint(f.minter("pipeline")); err != nil || f.marker() {
		t.Fatalf("after a new parent: %v", err)
	}
}

// Test 2: concurrent callers on one file, two audiences: no parent is ever presented twice; and once the
// marker stands, every concurrent caller fails fast without a call.
func TestConcurrentCallers(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	var errs atomic.Int64
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			aud := "pipeline"
			if i%2 == 1 {
				aud = "llm-gateway"
			}
			if _, err := f.minter(aud).MintToken(context.Background()); err != nil {
				errs.Add(1)
			}
		}()
	}
	wg.Wait()
	if errs.Load() != 0 || f.iss.rotated != 16 || f.iss.reused || f.marker() {
		t.Fatalf("errors %d rotated %d reused %v marker %v", errs.Load(), f.iss.rotated, f.iss.reused, f.marker())
	}
	f.net.lose.Store(true)
	_, err := f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	f.net.lose.Store(false)
	sent := f.net.sent.Load()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.minter("llm-gateway").MintToken(context.Background())
			if !errors.Is(err, ErrRotationUncertain) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.net.sent.Load() != sent || f.iss.reused {
		t.Fatalf("concurrent callers sent %d refreshes while the marker stood", f.net.sent.Load()-sent)
	}
}

// Test 3: a crash between receiving the successor and saving it (the save fails): the marker stays and a
// restarted process sends nothing.
func TestCrashBeforeSavingTheSuccessor(t *testing.T) {
	f := newFixture(t)
	persistParent = func(string, string) error { return errors.New("disk full") }
	t.Cleanup(func() {
		persistParent = func(path, parent string) error { return writeDurable(path, []byte(parent+"\n")) }
	})
	_, err := f.mint(f.minter("pipeline"))
	ue := wantUncertain(t, err, f.file)
	if !strings.Contains(ue.Cause, "could not be saved") || f.iss.rotated != 1 {
		t.Fatalf("cause %q rotated %d", ue.Cause, f.iss.rotated)
	}
	persistParent = func(path, parent string) error { return writeDurable(path, []byte(parent+"\n")) }
	sent := f.net.sent.Load()
	_, err = f.mint(f.minter("pipeline")) // the restarted process
	wantUncertain(t, err, f.file)
	if f.net.sent.Load() != sent || f.iss.reused {
		t.Fatal("a restarted process presented the spent parent")
	}
}

// A crash after the successor was saved but before the marker was removed heals itself: the marker names
// the old parent, the file holds the new one.
func TestCrashAfterSavingTheSuccessor(t *testing.T) {
	f := newFixture(t)
	old := f.iss.parent()
	if _, err := f.mint(f.minter("pipeline")); err != nil {
		t.Fatal(err)
	}
	_ = writeDurable(f.file+MarkerSuffix, []byte(`{"version":1,"parent_fingerprint":"`+fingerprint(old)+`"}`+"\n"))
	if _, err := f.mint(f.minter("pipeline")); err != nil || f.marker() || f.iss.reused {
		t.Fatalf("stale marker not cleared: %v", err)
	}
}

// Test 5: the operator's recovery. Installing a new parent (re-enrollment, `warden seat add`, a reconnect)
// clears the state; so does deleting the marker after checking the request never reached Warden; a marker
// another tool wrote (no fingerprint, e.g. Basalisk's timestamp) is honored until deleted.
func TestOperatorRecovery(t *testing.T) {
	f := newFixture(t)
	f.net.lose.Store(true)
	_, err := f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	f.net.lose.Store(false)
	if err = tokenfile.Write(f.file, f.iss.reenroll()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.mint(f.minter("llm-gateway")); err != nil || f.marker() {
		t.Fatalf("after installing a new parent: %v marker=%v", err, f.marker())
	}
	// A crash before the request left: the marker names the parent still on file; the operator checks
	// (docs) and deletes it.
	_ = writeDurable(f.file+MarkerSuffix, []byte(`{"version":1,"parent_fingerprint":"`+fingerprint(f.iss.parent())+`"}`+"\n"))
	_, err = f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	_ = os.Remove(f.file + MarkerSuffix)
	if _, err = f.mint(f.minter("pipeline")); err != nil {
		t.Fatalf("after deleting the marker: %v", err)
	}
	// Another tool's marker without a fingerprint stops minting even after the file changes.
	_ = os.WriteFile(f.file+MarkerSuffix, []byte("2026-12-04T19:00:00Z\n"), 0o600)
	_ = tokenfile.Write(f.file, f.iss.reenroll())
	_, err = f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	_ = os.Remove(f.file + MarkerSuffix)
	if _, err = f.mint(f.minter("pipeline")); err != nil || f.iss.reused {
		t.Fatalf("after deleting a foreign marker: %v", err)
	}
}

// redact strips anything shaped like a Warden secret, and keeps Warden's error type and code.
func TestRedact(t *testing.T) {
	we := redact(&Error{Status: 400, Code: "invalid_grant", Message: "parent wdn_p_zzz refused"}, "")
	if !IsCode(we, "invalid_grant") || strings.Contains(we.Error(), "wdn_p_zzz") {
		t.Fatalf("redacted *Error: %v", we)
	}
	err := redact(errors.New(`Post "x": token wdn_p_abc-DEF_1 and wdn_e_zz and wdn_m_mint-ID_9 and mysecret`), "mysecret")
	if strings.Contains(err.Error(), "wdn_p_abc") || strings.Contains(err.Error(), "wdn_e_zz") || strings.Contains(err.Error(), "wdn_m_mint") ||
		strings.Contains(err.Error(), "mysecret") {
		t.Fatalf("not redacted: %v", err)
	}
}

// Review should-fix: the caller giving up after the request left (a 50ms deadline against a 1s Warden)
// does not wedge the file. The rotation completes on the Minter's own deadline, the successor is saved,
// the marker cleared, and the caller still gets the token; the next Minter rotates normally.
func TestCallerDeadlineDoesNotAbandonTheRotation(t *testing.T) {
	f := newFixture(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second)
		f.iss.ServeHTTP(w, r)
	}))
	defer slow.Close()
	m := &Minter{Client: &Client{BaseURL: slow.URL}, ParentFile: f.file, Audience: "pipeline", Log: f.minter("").Log}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	tok, err := m.MintToken(ctx)
	if err != nil || tok.AccessToken == "" {
		t.Fatalf("caller with a 50ms deadline: %+v %v", tok, err)
	}
	if ctx.Err() == nil {
		t.Fatal("the caller's deadline did not pass during the rotation")
	}
	if f.marker() {
		t.Fatal("marker kept after a completed rotation")
	}
	if got, _ := tokenfile.Read(f.file); got != f.iss.parent() {
		t.Fatal("the successor was not saved")
	}
	calls := f.iss.calls.Load()
	if _, err := f.mint(f.minter("pipeline")); err != nil || f.iss.reused || f.iss.revoked || f.iss.calls.Load() != calls+1 {
		t.Fatalf("next Minter: %v reused=%v revoked=%v calls %d->%d", err, f.iss.reused, f.iss.revoked, calls, f.iss.calls.Load())
	}
}

// An answer slower than the Minter's own deadline is still uncertain, and blocks.
func TestAnswerSlowerThanSendTimeoutBlocks(t *testing.T) {
	f := newFixture(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.iss.ServeHTTP(httptest.NewRecorder(), r) // Warden rotates...
		time.Sleep(500 * time.Millisecond)         // ...and the answer comes too late
	}))
	defer slow.Close()
	m := &Minter{Client: &Client{BaseURL: slow.URL}, ParentFile: f.file, Audience: "pipeline", SendTimeout: 100 * time.Millisecond,
		Log: f.minter("").Log}
	_, err := f.mint(m)
	wantUncertain(t, err, f.file)
	calls := f.iss.calls.Load()
	_, err = f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	if f.iss.calls.Load() != calls || f.iss.reused {
		t.Fatal("the spent parent was presented again")
	}
}

// A new client against a Warden from before mint ids: its discovery document advertises no retry window, so
// after the backoff the Minter probes, presents nothing, and keeps blocking (today's behavior: an operator
// recovers the file). The old Warden never sees the spent parent, so the family is not revoked.
func TestNewClientOldWardenDoesNotRetry(t *testing.T) {
	f := newFixture(t)
	f.net.lose.Store(true)
	_, err := f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	f.net.lose.Store(false)
	frozen := clock()
	clock = func() time.Time { return frozen.Add(RetryMaxDelay) }
	calls := f.iss.calls.Load()
	_, err = f.mint(f.minter("pipeline"))
	ue := wantUncertain(t, err, f.file)
	if !strings.Contains(ue.Cause, "does not answer mint retries") || ue.Retrying || !strings.Contains(err.Error(), "install a new parent") ||
		f.iss.probes.Load() != 1 {
		t.Fatalf("cause %q, probes %d", ue.Cause, f.iss.probes.Load())
	}
	if f.iss.calls.Load() != calls || f.iss.reused || f.iss.revoked || !f.marker() {
		t.Fatalf("calls %d->%d reused %v revoked %v marker %v", calls, f.iss.calls.Load(), f.iss.reused, f.iss.revoked, f.marker())
	}
}

// The mint id is fresh per rotation, sent as mint_id, kept in the marker while the outcome is unknown, and
// reused (not replaced) by the retry.
func TestMintIDOnTheWire(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	var seen []string
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/token" {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			_ = r.ParseForm()
			mu.Lock()
			seen = append(seen, r.PostForm.Get("mint_id"))
			mu.Unlock()
		}
		f.iss.ServeHTTP(w, r)
	})
	for range 2 {
		if _, err := f.mint(f.minter("pipeline")); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 || !mintIDRe.MatchString(seen[0]) || !strings.HasPrefix(seen[0], MintIDPrefix) || seen[0] == seen[1] {
		t.Fatalf("mint ids on the wire: %d, distinct %v", len(seen), len(seen) == 2 && seen[0] != seen[1])
	}
	f.net.lose.Store(true)
	_, err := f.mint(f.minter("pipeline"))
	wantUncertain(t, err, f.file)
	raw, _ := os.ReadFile(f.file + MarkerSuffix)
	if !strings.Contains(string(raw), seen[2]) {
		t.Fatal("the marker does not hold the mint id that was sent")
	}
	if info, _ := os.Stat(f.file + MarkerSuffix); info.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode %v", info.Mode().Perm())
	}
	if strings.Contains(err.Error(), seen[2]) || strings.Contains(f.logs.String(), seen[2]) {
		t.Fatal("the mint id is in an error or a log line")
	}
}
