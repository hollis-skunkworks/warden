package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	libauth "github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/libs/security/secrets/tokenfile"
)

// Minter mints tokens for one audience from a parent-credential file, rotating the file on every use.
//
// Warden's parent credentials are rotate-on-use: every mint answers the next parent, and presenting a
// parent that was already spent revokes the whole family (every audience minted from that file). So a
// Minter never presents a parent whose last rotation has an unknown outcome:
//
//   - It holds an exclusive lock on <ParentFile>.lock (and a process-wide mutex for the same path)
//     around read, mint and save, so callers, audiences and processes sharing the file take turns.
//   - Under that lock, before sending, it durably writes <ParentFile>.inflight (temp file, fsync,
//     rename, fsync of the directory) naming a fingerprint of the parent it is about to present.
//   - It removes the marker only once the outcome is certain: the successor parent is durably
//     installed, or Warden definitely refused before rotating (see Definite).
//   - When the outcome is unknown (a transport error after the request may have left, a 5xx, a cut or
//     unreadable 200, or a failure saving the successor), the marker stays. Every later mint by any
//     Minter on that file, in any process, fails at once with a *RotationUncertainError and sends
//     nothing, until an operator installs a new parent in the file (which clears the marker) or
//     deletes the marker after checking the request never reached Warden.
//
// Neither the parent nor any token is ever put in an error or a log line.
type Minter struct {
	Client     *Client
	ParentFile string
	Audience   string
	Scopes     []string
	TTL        time.Duration
	// Log gets operator messages (never a credential); nil: slog.Default().
	Log *slog.Logger
	// SendTimeout bounds a rotation once it started (the marker is written). The caller's context is
	// honored only before that point: afterwards the rotation runs to completion on its own deadline, so a
	// caller giving up (a shutdown, a short request deadline) does not leave the outcome unknown. Default
	// the Client's HTTP timeout, else 30s.
	SendTimeout time.Duration
}

// DefaultSendTimeout bounds a rotation when neither SendTimeout nor the HTTP client's Timeout is set.
const DefaultSendTimeout = 30 * time.Second

func (m *Minter) sendTimeout() time.Duration {
	switch {
	case m.SendTimeout > 0:
		return m.SendTimeout
	case m.Client != nil && m.Client.HTTP != nil && m.Client.HTTP.Timeout > 0:
		return m.Client.HTTP.Timeout
	}
	return DefaultSendTimeout
}

// ErrRotationUncertain is the class of RotationUncertainError (errors.Is).
var ErrRotationUncertain = errors.New("warden: parent rotation outcome unknown")

// RotationUncertainError says a parent file's last rotation has an unknown outcome, so the parent in it
// may be spent and presenting it again could revoke its family. It names the files, never a credential.
type RotationUncertainError struct {
	// ParentFile is the parent-credential file; Marker is its in-flight marker.
	ParentFile, Marker string
	// StartedAt and Audience describe the rotation whose outcome is unknown (zero/empty for a marker
	// written by another tool).
	StartedAt time.Time
	Audience  string
	// Cause is why the outcome is unknown, credential-free ("" when the marker was found on disk).
	Cause string
}

func (e *RotationUncertainError) Error() string {
	var b strings.Builder
	b.WriteString("warden: the outcome of the last parent rotation")
	if e.Audience != "" {
		fmt.Fprintf(&b, " (audience %s", e.Audience)
		if !e.StartedAt.IsZero() {
			fmt.Fprintf(&b, ", started %s", e.StartedAt.UTC().Format(time.RFC3339))
		}
		b.WriteString(")")
	}
	b.WriteString(" is unknown")
	if e.Cause != "" {
		fmt.Fprintf(&b, " (%s)", e.Cause)
	}
	fmt.Fprintf(&b, "; the parent credential in %s may be spent, and presenting it again could revoke its whole family, "+
		"so minting from it is stopped. Recover: install a new parent in %s (re-enroll, `warden seat add`, or reconnect the app), "+
		"which clears the marker; or, only if you have verified the request never reached Warden, delete %s. "+
		"See the warden repository's docs/runbook.md, \"Recovering a rotation with an unknown outcome\".", e.ParentFile, e.ParentFile, e.Marker)
	return b.String()
}

// Is makes errors.Is(err, ErrRotationUncertain) true.
func (e *RotationUncertainError) Is(target error) bool { return target == ErrRotationUncertain }

// MarkerSuffix names a parent file's in-flight marker (<ParentFile>.inflight), the same file Surface's
// and Basalisk's wardentoken packages use.
const MarkerSuffix = ".inflight"

// marker is the in-flight marker's content: no credential, only a fingerprint (a truncated SHA-256) that
// tells whether the parent in the file is still the one that was presented.
type marker struct {
	Version   int       `json:"version"`
	State     string    `json:"state,omitempty"` // inflight (outcome unknown) or dead (Warden refused the parent)
	StartedAt time.Time `json:"started_at"`
	Audience  string    `json:"audience,omitempty"`
	Parent    string    `json:"parent_fingerprint"`
	PID       int       `json:"pid"`
}

const (
	markerVersion = 1
	stateInflight = "inflight"
	stateDead     = "dead"
)

var fingerprintRe = regexp.MustCompile(`^sha256:[0-9a-f]{16}$`)

func writeMarker(path string, mk marker) error {
	b, err := json.Marshal(mk)
	if err != nil {
		return err
	}
	return writeDurable(path, append(b, '\n'))
}

// fingerprint is not a credential: 64 bits of the parent's SHA-256, enough to notice it was replaced.
func fingerprint(parent string) string {
	sum := sha256.Sum256([]byte(parent))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// pathLocks serializes Minters on one parent file inside this process (the flock does it across
// processes; this keeps callers in one process from relying on flock semantics between descriptors).
var pathLocks sync.Map // abs path -> *sync.Mutex

func pathLock(path string) *sync.Mutex {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	mu, _ := pathLocks.LoadOrStore(path, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// Mint implements libauth.MintFunc: use it as RefresherConfig.Mint.
func (m *Minter) Mint(ctx context.Context) (libauth.Issued, error) {
	t, err := m.MintToken(ctx)
	if err != nil {
		return libauth.Issued{}, err
	}
	return libauth.Issued{Token: t.AccessToken, ExpiresAt: t.ExpiresAt}, nil
}

func (m *Minter) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// Hooks for tests: persisting the successor (a failure there simulates a crash between the answer and
// the save) and the clock.
var (
	persistParent = func(path, parent string) error { return writeDurable(path, []byte(parent+"\n")) }
	clock         = time.Now
)

// MintToken mints and returns the full answer (the next parent is already saved).
//
// ctx is honored until the rotation starts (before the in-flight marker is written). Once started, the
// rotation completes on the Minter's own deadline (SendTimeout) even if ctx ends, the successor is saved,
// and the token is returned: the work is done and the token is valid, so a caller that gave up can still
// use it (libs auth's Refresher stores it).
//
// The Client's HTTP client must not retry (a retrying transport would present the parent twice, which
// the Minter cannot see). Redirects are refused on the token call.
func (m *Minter) MintToken(ctx context.Context) (Token, error) {
	if err := ctx.Err(); err != nil {
		return Token{}, fmt.Errorf("warden: mint not started: %w", err)
	}
	mu := pathLock(m.ParentFile)
	mu.Lock()
	defer mu.Unlock()
	unlock, err := lockFile(m.ParentFile + ".lock")
	if err != nil {
		return Token{}, fmt.Errorf("warden: lock parent credential: %w", err)
	}
	defer unlock()
	mark := m.ParentFile + MarkerSuffix
	parent, err := tokenfile.Read(m.ParentFile)
	if err != nil {
		return Token{}, fmt.Errorf("warden: parent credential: %w", redact(err, ""))
	}
	if err = m.checkMarker(mark, parent); err != nil {
		return Token{}, err
	}
	if err = ctx.Err(); err != nil { // waited on the lock: still nothing sent, no marker written
		return Token{}, fmt.Errorf("warden: mint not started: %w", err)
	}
	started := clock().UTC()
	if err = writeMarker(mark, marker{Version: markerVersion, State: stateInflight, StartedAt: started, Audience: m.Audience,
		Parent: fingerprint(parent), PID: os.Getpid()}); err != nil {
		return Token{}, fmt.Errorf("warden: write the in-flight marker %s (nothing was sent): %w", mark, redact(err, parent))
	}
	uncertain := func(cause string) error {
		e := &RotationUncertainError{ParentFile: m.ParentFile, Marker: mark, StartedAt: started, Audience: m.Audience, Cause: cause}
		m.log().Error("warden: parent rotation outcome unknown; minting from this file is stopped until an operator recovers it",
			"parent_file", m.ParentFile, "marker", mark, "audience", m.Audience, "cause", cause)
		return e
	}
	// The trace proves a request never left only by positive evidence: the transport started looking for
	// a connection (GetConn) and never handed one to this request (no GotConn). No trace events at all (a
	// transport that does not report through httptrace) proves nothing, and neither does a timeout or a
	// cancellation by itself: on HTTP/2 the writer can still flush the request after RoundTrip returned.
	// The hooks may run on other goroutines, hence the atomics.
	var getConn, gotConn atomic.Bool
	// From here the caller's cancellation no longer applies: a rotation abandoned after the request left
	// would leave the file wedged. It runs on its own deadline (SendTimeout) and is saved either way.
	sctx, cancelSend := context.WithTimeout(context.WithoutCancel(ctx), m.sendTimeout())
	defer cancelSend()
	tctx := httptrace.WithClientTrace(sctx, &httptrace.ClientTrace{
		GetConn: func(string) { getConn.Store(true) },
		GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) },
	})
	t, err := m.Client.Refresh(tctx, parent, m.Audience, m.Scopes, m.TTL)
	if err != nil {
		notSent := getConn.Load() && !gotConn.Load() && !isHTTPAnswer(err)
		switch {
		case DeadParent(err):
			// Warden refused the parent itself (spent, revoked, expired, principal disabled): it will never
			// work again. Record that, so no caller presents it again until the file changes.
			if werr := writeMarker(mark, marker{Version: markerVersion, State: stateDead, StartedAt: started, Audience: m.Audience,
				Parent: fingerprint(parent), PID: os.Getpid()}); werr != nil {
				return Token{}, uncertain("Warden refused the parent but the marker could not be updated: " + redact(werr, parent).Error())
			}
			m.log().Error("warden: Warden refused the parent credential; minting from this file is stopped until a new parent is installed",
				"parent_file", m.ParentFile, "marker", mark, "audience", m.Audience)
			return Token{}, &ParentDeadError{ParentFile: m.ParentFile, Marker: mark, Cause: redact(err, parent)}
		case notSent || Definite(err):
			// Nothing rotated (Warden refused before rotating, or the request never left): unchanged parent.
			if rerr := removeDurable(mark); rerr != nil {
				return Token{}, uncertain("the refusal was definite but the marker could not be removed: " + redact(rerr, parent).Error())
			}
			return Token{}, redact(err, parent)
		}
		return Token{}, uncertain(redact(err, parent).Error())
	}
	if t.RefreshToken == "" {
		return Token{}, uncertain("the answer carries no next parent credential")
	}
	if err := persistParent(m.ParentFile, t.RefreshToken); err != nil {
		// The old parent is spent and the successor is not saved: the marker stays.
		return Token{}, uncertain("the successor parent could not be saved: " + redact(redact(err, parent), t.RefreshToken).Error())
	}
	if err := removeDurable(mark); err != nil {
		// The successor is installed: the next mint sees a new fingerprint and clears the marker itself.
		m.log().Warn("warden: could not remove the in-flight marker after a successful rotation", "marker", mark, "err", redact(err, ""))
	}
	t.RefreshToken = ""
	return t, nil
}

// checkMarker fails fast while a marker covers the parent in the file. Only a marker in this package's
// own format (version 1, a sha256:<16 hex> fingerprint) that names ANOTHER parent is stale (the file was
// replaced since: an operator installed a new parent) and removed. Anything else blocks: the same parent
// (in flight or dead), or a marker another tool wrote.
func (m *Minter) checkMarker(mark, parent string) error {
	raw, err := os.ReadFile(mark) //nolint:gosec // G304: beside the configured parent file
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("warden: read the in-flight marker %s: %w", mark, err)
	}
	var mk marker
	own := json.Unmarshal(raw, &mk) == nil && mk.Version == markerVersion && fingerprintRe.MatchString(mk.Parent) &&
		(mk.State == stateInflight || mk.State == stateDead || mk.State == "")
	if own && mk.Parent != fingerprint(parent) {
		if err := removeDurable(mark); err != nil {
			return fmt.Errorf("warden: remove the stale in-flight marker %s: %w", mark, err)
		}
		m.log().Info("warden: the parent file was replaced since; cleared its marker", "parent_file", m.ParentFile, "marker", mark)
		return nil
	}
	if own && mk.State == stateDead {
		return &ParentDeadError{ParentFile: m.ParentFile, Marker: mark}
	}
	if !own {
		mk = marker{}
	}
	return &RotationUncertainError{ParentFile: m.ParentFile, Marker: mark, StartedAt: mk.StartedAt, Audience: mk.Audience}
}

// ErrParentDead is the class of ParentDeadError (errors.Is).
var ErrParentDead = errors.New("warden: the parent credential is refused")

// ParentDeadError says Warden refused the parent in a file (invalid_grant: spent, replayed and its family
// revoked, expired, or its principal disabled). No Minter presents it again; installing a new parent in
// the file clears the state.
type ParentDeadError struct {
	ParentFile, Marker string
	// Cause is Warden's refusal (an *Error with code invalid_grant), nil when found on disk.
	Cause error
}

func (e *ParentDeadError) Error() string {
	msg := fmt.Sprintf("warden: Warden refused the parent credential in %s (spent, revoked, expired or its principal disabled); "+
		"minting from it is stopped. Install a new parent in %s (re-enroll, `warden seat add`, or reconnect the app), which clears %s",
		e.ParentFile, e.ParentFile, e.Marker)
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Is makes errors.Is(err, ErrParentDead) true.
func (e *ParentDeadError) Is(target error) bool { return target == ErrParentDead }

// Unwrap exposes Warden's refusal (IsCode(err, "invalid_grant")).
func (e *ParentDeadError) Unwrap() error { return e.Cause }

// wardenRefusals are the OAuth error codes Warden's /v1/token answers when it refused before rotating.
var wardenRefusals = map[string]bool{"invalid_grant": true, "invalid_scope": true, "invalid_request": true, "unsupported_grant_type": true}

// DeadParent reports whether Warden refused the parent itself (OAuth invalid_grant on a 400).
func DeadParent(err error) bool {
	var we *Error
	return errors.As(err, &we) && we.Status == 400 && we.Code == "invalid_grant"
}

// Definite reports whether a failed refresh certainly did not rotate the parent, so presenting it again is
// safe (or, for invalid_grant, pointless). Warden's /v1/token mints and rotates in one transaction and
// writes nothing on a refusal; its refusals are 400 with an OAuth error body (invalid_grant,
// invalid_scope, invalid_request, unsupported_grant_type); a replayed parent is a 400 invalid_grant after
// Warden revoked the family. So a 4xx is definite only with one of those codes; any other 4xx (a proxy's
// or another server's) is not. A 3xx is definite: redirects are refused on the token call, so the parent
// went nowhere else, and Warden never redirects. Anything that proves the request never left (it was
// never built, the dial or DNS lookup failed, the TLS certificate was refused) is definite. A 5xx is not
// (a proxy may answer 502/504 after Warden committed), nor a transport error once the request may have
// left, nor a 200 whose body is cut or unreadable.
func Definite(err error) bool {
	var we *Error
	if errors.As(err, &we) {
		if we.Status >= 300 && we.Status < 400 {
			return true
		}
		return we.Status >= 400 && we.Status < 500 && wardenRefusals[we.Code]
	}
	if errors.Is(err, errNotSent) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	var unk x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &unk) || errors.As(err, &host) || errors.As(err, &inv) || errors.As(err, &cv)
}

func isHTTPAnswer(err error) bool {
	var we *Error
	return errors.As(err, &we)
}

// errNotSent marks a failure before the request left this process.
var errNotSent = errors.New("the request was not sent")

// redact removes secret from err's text. Warden's errors never carry a credential; this guards against a
// transport echoing one.
func redact(err error, secret string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false
	if secret != "" && strings.Contains(msg, secret) {
		msg, changed = strings.ReplaceAll(msg, secret, "[redacted]"), true
	}
	for _, prefix := range []string{"wdn_p_", "wdn_e_", "wdn_d_"} {
		for i := strings.Index(msg, prefix); i >= 0; i = strings.Index(msg, prefix) {
			j := i + len(prefix)
			for j < len(msg) && (msg[j] == '-' || msg[j] == '_' || msg[j] >= '0' && msg[j] <= '9' || msg[j] >= 'a' && msg[j] <= 'z' || msg[j] >= 'A' && msg[j] <= 'Z') {
				j++
			}
			msg, changed = msg[:i]+"[redacted]"+msg[j:], true
		}
	}
	if !changed {
		return err
	}
	var we *Error
	if errors.As(err, &we) {
		// Keep the type, status and code (errors.As, IsCode); only the text is cleaned.
		c := *we
		c.Message = redact(errors.New(we.Message), secret).Error()
		return &c
	}
	return errors.New(msg)
}

// writeDurable replaces path atomically with mode 0600: temp file, fsync, rename, fsync of the directory.
func writeDurable(path string, data []byte) error {
	dir := filepath.Dir(path)
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(b))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: beside the configured parent file
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// removeDurable removes path (absent is fine) and fsyncs its directory.
func removeDurable(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the configured file's directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
