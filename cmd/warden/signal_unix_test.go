//go:build unix

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"

	"github.com/hollis-labs/warden/client"
)

// TestHelperWardenMain is not a test: re-executed with WARDEN_TEST_MAIN=1, this test binary runs warden's
// real main (its signal handling included) with the arguments after "--".
func TestHelperWardenMain(t *testing.T) {
	if os.Getenv("WARDEN_TEST_MAIN") != "1" {
		t.Skip("helper process for TestTokenExitsOnSignalWhileWaitingForTheLock")
	}
	i := slices.Index(os.Args, "--")
	if i < 0 {
		t.Fatal("no -- in the helper's arguments")
	}
	os.Args = append([]string{"warden"}, os.Args[i+1:]...)
	main()
	os.Exit(0)
}

// Done-check g: `warden token` blocked on a parent file's .lock (held by another process) exits within 2s
// of SIGTERM (and of SIGINT), writes no marker and sends nothing. Before, it sat in a blocking flock that
// ignored the signal until kill -9.
func TestTokenExitsOnSignalWhileWaitingForTheLock(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			dir := t.TempDir()
			parent := filepath.Join(dir, "app.token")
			if err := tokenfile.Write(parent, "wdn_p_fake-parent-for-the-signal-test"); err != nil {
				t.Fatal(err)
			}
			// Another process's lock on the parent file (an flock on a separate open file description).
			lock, err := os.OpenFile(parent+".lock", os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: the test's own temp file
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Close() }()
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // G115: fd fits in int
				t.Fatal(err)
			}
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusTeapot)
			}))
			defer srv.Close()

			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWardenMain$", "--", //nolint:gosec // G204: this test binary
				"token", "--credential", parent, "--url", srv.URL)
			cmd.Env = helperEnv(t)
			var stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &bytes.Buffer{}, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()

			// Positive control: with the lock held, the command is still waiting after a second.
			select {
			case err := <-done:
				t.Fatalf("the command did not wait for the lock: %v\n%s", err, stderr.String())
			case <-time.After(time.Second):
			}
			if _, err := os.Stat(parent + client.MarkerSuffix); !os.IsNotExist(err) {
				t.Fatalf("a marker exists while waiting for the lock: %v", err)
			}

			sent := time.Now()
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if took := time.Since(sent); took > 2*time.Second {
					t.Fatalf("exited %v after %s, want within 2s", took, sig)
				}
				if err == nil {
					t.Fatal("exit status 0 after a signal, want a failure")
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatalf("still running 5s after %s", sig)
			}
			if _, err := os.Stat(parent + client.MarkerSuffix); !os.IsNotExist(err) {
				t.Fatalf("a marker was written: %v", err)
			}
			if calls.Load() != 0 {
				t.Fatal("the parent was sent")
			}
			out := stderr.String()
			if !strings.Contains(out, "mint not started") || strings.Contains(out, "wdn_") {
				t.Fatalf("stderr: %s", out)
			}
		})
	}
}

// helperEnv is this environment without any WARDEN_ or SUBSTRATE_ setting, with home, config, state and data
// under the test's temp dir: the helper reads no operator config and touches no real file.
func helperEnv(t *testing.T) []string {
	home := t.TempDir()
	env := []string{"WARDEN_TEST_MAIN=1", "HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "config"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"), "XDG_DATA_HOME=" + filepath.Join(home, "data"), dataDirEnv + "=" + filepath.Join(home, "warden")}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "WARDEN_") || strings.HasPrefix(k, "SUBSTRATE_") || strings.HasPrefix(k, "XDG_") || k == "HOME" {
			continue
		}
		env = append(env, kv)
	}
	return env
}
