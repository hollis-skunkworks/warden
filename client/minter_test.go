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
	revoked bool
	reused  bool
}

func newIssuer() *issuer { return &issuer{current: "wdn_p_fam0-gen0"} }

func (s *issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

// Test 1: the issuer rotates and the answer is lost. The same Minter, a fresh Minter (a new process) and a
// Minter for another audience on the same file make no further refresh call and get the recovery error.
func TestLostAnswerStopsEveryMinter(t *testing.T) {
	f := newFixture(t)
	m := f.minter("pipeline")
	if _, err := f.mint(m); err != nil {
		t.Fatal(err)
	}
	f.net.lose.Store(true)
	_, err := f.mint(m)
	ue := wantUncertain(t, err, f.file)
	if ue.Audience != "pipeline" || ue.Cause == "" || f.iss.rotated != 2 {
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

// Definite refusals clear the marker: Warden's 4xx (nothing rotated), and a request that never left.
func TestDefiniteRefusalsClearTheMarker(t *testing.T) {
	f := newFixture(t)
	_ = tokenfile.Write(f.file, "wdn_p_not-the-current-one")
	_, err := f.mint(f.minter("pipeline"))
	if !IsCode(err, "invalid_grant") || errors.Is(err, ErrRotationUncertain) || f.marker() {
		t.Fatalf("4xx: %v marker=%v", err, f.marker())
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	m := &Minter{Client: &Client{BaseURL: "http://" + addr}, ParentFile: f.file, Audience: "a", Log: f.minter("").Log}
	if _, err = f.mint(m); err == nil || errors.Is(err, ErrRotationUncertain) || f.marker() {
		t.Fatalf("dial failure: %v marker=%v", err, f.marker())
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

// redact strips anything shaped like a Warden secret.
func TestRedact(t *testing.T) {
	err := redact(errors.New(`Post "x": token wdn_p_abc-DEF_1 and wdn_e_zz and mysecret`), "mysecret")
	if strings.Contains(err.Error(), "wdn_p_abc") || strings.Contains(err.Error(), "wdn_e_zz") || strings.Contains(err.Error(), "mysecret") {
		t.Fatalf("not redacted: %v", err)
	}
}
