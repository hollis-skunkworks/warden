package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"

	"github.com/hollis-labs/warden/client"
	"github.com/hollis-labs/warden/internal/vault"
)

// Fake values only.
const fakeKey = "fake-openai-value-for-tests"

func TestParseEnvFile(t *testing.T) {
	es, err := parseEnvFile([]byte("# comment\n\nOPENAI_API_KEY=" + fakeKey + "\nexport HF_KEY=\"fake hf\"\nEL_KEY='fake=el'\nEMPTY=\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range es {
		got[e.Key] = string(e.Value)
	}
	if got["OPENAI_API_KEY"] != fakeKey || got["HF_KEY"] != "fake hf" || got["EL_KEY"] != "fake=el" || got["EMPTY"] != "" || len(got) != 4 {
		t.Fatalf("%v", got)
	}
	_, err = parseEnvFile([]byte("GOOD=1\nnot a pair " + fakeKey + "\n"))
	if err == nil || strings.Contains(err.Error(), fakeKey) || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("a bad line: %v", err)
	}
}

func TestReadValue(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v")
	if err := os.WriteFile(p, []byte(fakeKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readValue(p, nil)
	if err != nil || string(b) != fakeKey {
		t.Fatalf("%q %v", b, err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: the test loosens the file on purpose
		t.Fatal(err)
	}
	if _, err := readValue(p, nil); err == nil {
		t.Fatal("a world-readable value file was accepted")
	}
	if b, err := readValue("", strings.NewReader(fakeKey+"\r\n")); err != nil || string(b) != fakeKey {
		t.Fatalf("stdin: %q %v", b, err)
	}
	if _, err := readValue("", strings.NewReader("\n")); err == nil {
		t.Fatal("an empty value was accepted")
	}
}

// fakeWarden serves a rotating token endpoint and a vault fetch that fails `failures` times first.
type fakeWarden struct {
	mu       sync.Mutex
	failures int
	status   int // the failure status
	secrets  []client.Secret
	fetches  int
	parent   string
}

func (f *fakeWarden) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/token":
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_ = r.ParseForm()
		if r.Form.Get("refresh_token") != f.parent {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		f.parent += "x"
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_at": time.Now().Add(time.Hour), "refresh_token": f.parent})
	case "/api/v1/vault/fetch":
		f.fetches++
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.fetches <= f.failures {
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"down"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secrets": f.secrets})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newFake(t *testing.T, f *fakeWarden) (url, parentFile string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.parent = "wdn_p_fake"
	parentFile = filepath.Join(t.TempDir(), "service.parent")
	if err := tokenfile.Write(parentFile, f.parent); err != nil {
		t.Fatal(err)
	}
	return srv.URL, parentFile
}

func noSleep(t *testing.T) {
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = old })
}

func TestFetchRetriesThenDelivers(t *testing.T) {
	noSleep(t)
	f := &fakeWarden{failures: 2, status: http.StatusServiceUnavailable,
		secrets: []client.Secret{{Ref: "warden://design-suite/openai_api_key", Env: "OPENAI_API_KEY", Version: 1, Value: fakeKey}}}
	url, _ := newFake(t, f)
	cl := &client.Client{BaseURL: url, Bearer: func(context.Context) (string, error) { return "tok", nil }}
	var log bytes.Buffer
	ss, err := fetch(context.Background(), cl, &fetchOpts{scope: "design-suite", retryFor: time.Minute, require: []string{"OPENAI_API_KEY"}}, &log)
	if err != nil || len(ss) != 1 || f.fetches != 3 {
		t.Fatalf("%v %v fetches=%d", ss, err, f.fetches)
	}
	if strings.Contains(log.String(), fakeKey) {
		t.Fatal("the retry log holds a value")
	}
}

func TestFetchFailsClosed(t *testing.T) {
	noSleep(t)
	opts := func() *fetchOpts { return &fetchOpts{scope: "design-suite", retryFor: time.Minute} }
	tok := func(context.Context) (string, error) { return "tok", nil }

	// A refusal is definite: one try, an error.
	f := &fakeWarden{failures: 100, status: http.StatusForbidden}
	url, _ := newFake(t, f)
	if _, err := fetch(context.Background(), &client.Client{BaseURL: url, Bearer: tok}, opts(), &bytes.Buffer{}); err == nil || f.fetches != 1 {
		t.Fatalf("403: %v after %d fetches", err, f.fetches)
	}
	// Warden down for longer than retry-for: an error, never an empty set.
	f = &fakeWarden{failures: 100, status: http.StatusBadGateway}
	url, _ = newFake(t, f)
	o := opts()
	o.retryFor = 5 * time.Second
	if _, err := fetch(context.Background(), &client.Client{BaseURL: url, Bearer: tok}, o, &bytes.Buffer{}); err == nil {
		t.Fatal("an unreachable Warden returned success")
	}
	// Nothing delivered, or a required name missing: an error.
	f = &fakeWarden{}
	url, _ = newFake(t, f)
	if _, err := fetch(context.Background(), &client.Client{BaseURL: url, Bearer: tok}, opts(), &bytes.Buffer{}); err == nil {
		t.Fatal("an empty delivery returned success")
	}
	f = &fakeWarden{secrets: []client.Secret{{Env: "HF_KEY", Value: "fake"}}}
	url, _ = newFake(t, f)
	o = opts()
	o.require = []string{"HF_KEY", "EL_KEY"}
	if _, err := fetch(context.Background(), &client.Client{BaseURL: url, Bearer: tok}, o, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "EL_KEY") {
		t.Fatalf("missing required name: %v", err)
	}
	// A parent whose rotation is uncertain is never retried.
	if !definite(&client.RotationUncertainError{}) || !definite(&client.ParentDeadError{}) || definite(errors.New("connection refused")) ||
		definite(fmt.Errorf("wrapped: %w", &client.RotationUncertainError{Retrying: true})) {
		t.Fatal("definite() misclassifies")
	}
}

// exec mints from the service's parent credential, fetches, and execs the command with the secrets in its
// environment; the value is in no argument and in no output.
func TestSecretExec(t *testing.T) {
	f := &fakeWarden{secrets: []client.Secret{{Ref: "warden://design-suite/openai_api_key", Env: "OPENAI_API_KEY", Version: 2, Value: fakeKey}}}
	url, parent := newFake(t, f)
	var gotPath string
	var gotArgs, gotEnv []string
	old := execve
	execve = func(path string, args, env []string) error {
		gotPath, gotArgs, gotEnv = path, args, env
		return nil
	}
	t.Cleanup(func() { execve = old })
	t.Setenv("OPENAI_API_KEY", "inherited-stale")

	cmd := secretExecCmd()
	var out, errb bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"--url", url, "--credential", parent, "--scope", "design-suite", "--require", "OPENAI_API_KEY", "--", "sh", "-c", "true"})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(gotPath) != "sh" || !slices.Equal(gotArgs, []string{"sh", "-c", "true"}) {
		t.Fatalf("exec %s %v", gotPath, gotArgs)
	}
	n := 0
	for _, kv := range gotEnv {
		if strings.HasPrefix(kv, "OPENAI_API_KEY=") {
			n++
			if kv != "OPENAI_API_KEY="+fakeKey {
				t.Fatal("the inherited variable was not replaced")
			}
		}
	}
	if n != 1 {
		t.Fatalf("OPENAI_API_KEY set %d times", n)
	}
	if strings.Contains(out.String()+errb.String(), fakeKey) || slices.ContainsFunc(gotArgs, func(a string) bool { return strings.Contains(a, fakeKey) }) {
		t.Fatal("a value leaked into output or arguments")
	}
	if b, _ := os.ReadFile(parent); string(b) == "wdn_p_fake" { //nolint:gosec // G304: the test's own file
		t.Fatal("the parent credential was not rotated")
	}
}

func TestWriteEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secrets.env")
	if err := writeEnvFile(p, []client.Secret{{Env: "OPENAI_API_KEY", Value: fakeKey}, {Env: "HF_KEY", Value: "fake hf"}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	b, _ := os.ReadFile(p) //nolint:gosec // G304: the test's own file
	if string(b) != "OPENAI_API_KEY="+fakeKey+"\nHF_KEY=fake hf\n" {
		t.Fatalf("%q", b)
	}
	if err := writeEnvFile(p, []client.Secret{{Env: "PEM", Value: "a\nb"}}); err == nil {
		t.Fatal("a multi-line value went into an env file")
	}
}

func TestKEKGenerate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.kek")
	cmd := secretKEKCmd()
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--out", p})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.LoadKEKFile(p); err != nil {
		t.Fatalf("the generated KEK does not load: %v", err)
	}
	cmd = secretKEKCmd()
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--out", p})
	if err := cmd.Execute(); err == nil {
		t.Fatal("an existing KEK file was overwritten")
	}
}
