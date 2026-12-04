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
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	StartedAt time.Time `json:"started_at"`
	Audience  string    `json:"audience,omitempty"`
	Parent    string    `json:"parent_fingerprint"`
	PID       int       `json:"pid"`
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
func (m *Minter) MintToken(ctx context.Context) (Token, error) {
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
	started := clock().UTC()
	b, _ := json.Marshal(marker{Version: 1, StartedAt: started, Audience: m.Audience, Parent: fingerprint(parent), PID: os.Getpid()})
	if err = writeDurable(mark, append(b, '\n')); err != nil {
		return Token{}, fmt.Errorf("warden: write the in-flight marker %s (nothing was sent): %w", mark, redact(err, parent))
	}
	uncertain := func(cause string) error {
		e := &RotationUncertainError{ParentFile: m.ParentFile, Marker: mark, StartedAt: started, Audience: m.Audience, Cause: cause}
		m.log().Error("warden: parent rotation outcome unknown; minting from this file is stopped until an operator recovers it",
			"parent_file", m.ParentFile, "marker", mark, "audience", m.Audience, "cause", cause)
		return e
	}
	t, err := m.Client.Refresh(ctx, parent, m.Audience, m.Scopes, m.TTL)
	if err != nil {
		if Definite(err) {
			// Warden (or something in front of it) refused before rotating: the parent is unchanged.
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

// checkMarker fails fast while a marker names the parent in the file. A marker naming another parent is
// stale (the file was replaced since: an operator installed a new parent) and is removed.
func (m *Minter) checkMarker(mark, parent string) error {
	raw, err := os.ReadFile(mark) //nolint:gosec // G304: beside the configured parent file
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("warden: read the in-flight marker %s: %w", mark, err)
	}
	var mk marker
	if json.Unmarshal(raw, &mk) == nil && mk.Parent != "" && mk.Parent != fingerprint(parent) {
		if err := removeDurable(mark); err != nil {
			return fmt.Errorf("warden: remove the stale in-flight marker %s: %w", mark, err)
		}
		m.log().Info("warden: the parent file was replaced since an uncertain rotation; cleared its in-flight marker",
			"parent_file", m.ParentFile, "marker", mark)
		return nil
	}
	// The same parent, or a marker without a fingerprint (another tool's): the parent may be spent.
	return &RotationUncertainError{ParentFile: m.ParentFile, Marker: mark, StartedAt: mk.StartedAt, Audience: mk.Audience}
}

// Definite reports whether a failed refresh certainly did not rotate the parent, so presenting it again is
// safe. Warden's /v1/token mints and rotates in one transaction and writes nothing else on a refusal; every
// refusal is a 4xx (invalid_grant, invalid_scope, invalid_request, unsupported_grant_type: 400). A replayed
// parent is also a 400 invalid_grant, after Warden revoked the family: that is definite too (the parent is
// dead, and the next mint gets the same refusal). Anything that proves the request never reached Warden
// (it was never built, the dial or DNS lookup failed, the TLS certificate was refused) is definite. A 5xx
// is not (a proxy in front of Warden may answer 502/504 after Warden committed), nor is a transport error
// once the request may have left, nor a 200 whose body is cut or unreadable.
func Definite(err error) bool {
	var we *Error
	if errors.As(err, &we) {
		return we.Status >= 300 && we.Status < 500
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
