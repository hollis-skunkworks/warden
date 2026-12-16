package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"
)

// ActorHolder is the trusted holder of one launched actor's Warden credentials (actor-access-renewal.md,
// "Keep credentials outside the model"). A launcher (Seat Host) runs one per session, outside the model:
//
//   - Ensure enrolls the session principal under the launcher's agent, once, and keeps its rotating
//     parent credential in StateDir. The model never sees the parent.
//   - Issue mints a short access token for the session's audience (ops by default) and writes it
//     atomically to TokenFile (0600), with a status document (token id, family, expiry; never a
//     credential) to StatusFile, so the launcher can record token_jti on the Registry correlation.
//   - Run repeats Issue before each token expires, so the session's client always finds a live token in
//     TokenFile, and revokes the session's credential family when stopped.
//
// Every mint goes through a Minter, so the rotate-on-use and retry contract of mint-retry-contract.md hold.
type ActorHolder struct {
	// Client reaches Warden. Its Bearer is ignored; Agent supplies the launcher's identity for enrollment.
	Client *Client
	// Agent mints the launcher's own warden-audience tokens (the enrolling caller). Its ParentFile is the
	// launcher agent's parent credential.
	Agent *Minter
	// ParentSub is the launcher agent's sub (the session's parent); Sub is the session principal.
	ParentSub, Sub string
	Display        string
	Audience       string   // default ops
	Scopes         []string // default ops.read, ops.write
	// GrantTTL bounds the session's grant (the launch lease); 0: Warden's default.
	GrantTTL time.Duration
	// TokenTTL is the access token's lifetime; 0: Warden's default for a session (15 minutes).
	TokenTTL time.Duration
	// StateDir holds the session parent credential (<StateDir>/session.parent), 0700.
	StateDir string
	// RevokeOnStop revokes the session's family when Run stops. Off by default: a launcher that restarts
	// stops its holders too, and the session must keep its credentials. Revoke a closed session with
	// RevokeFromStatus (warden actor revoke).
	RevokeOnStop bool
	TokenFile    string
	StatusFile   string
	Purpose      string
	Evidence     map[string]string
	Log          *slog.Logger
	// Now and Sleep are test seams.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

// ActorStatus is the status document: identifiers only.
type ActorStatus struct {
	Sub       string    `json:"sub"`
	Audience  string    `json:"audience"`
	Scopes    []string  `json:"scopes"`
	Family    string    `json:"family"`
	JTI       string    `json:"jti"`
	FirstJTI  string    `json:"first_jti"`
	Grant     string    `json:"grant,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Seq       int       `json:"seq"`
	State     string    `json:"state"` // active, revoked
}

func (h *ActorHolder) defaults() {
	if h.Audience == "" {
		h.Audience = "ops"
	}
	if len(h.Scopes) == 0 {
		h.Scopes = []string{"ops.read", "ops.write"}
	}
	if h.Log == nil {
		h.Log = slog.Default()
	}
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.Sleep == nil {
		h.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
}

func (h *ActorHolder) parentFile() string { return filepath.Join(h.StateDir, "session.parent") }

func (h *ActorHolder) validate() error {
	switch {
	case h.Client == nil || h.Agent == nil:
		return errors.New("actor holder: Client and Agent are required")
	case !strings.HasPrefix(h.Sub, "session:") || h.ParentSub == "":
		return errors.New("actor holder: Sub must be session:<id> and ParentSub the launcher agent")
	case h.StateDir == "" || h.TokenFile == "":
		return errors.New("actor holder: StateDir and TokenFile are required")
	}
	return nil
}

// Ensure enrolls the session once. A parent credential already in StateDir means it is enrolled.
func (h *ActorHolder) Ensure(ctx context.Context) error {
	h.defaults()
	if err := h.validate(); err != nil {
		return err
	}
	dirs := []string{h.StateDir, filepath.Dir(h.TokenFile)}
	if h.StatusFile != "" {
		dirs = append(dirs, filepath.Dir(h.StatusFile))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if _, err := os.Stat(h.parentFile()); err == nil {
		return nil
	}
	cl := *h.Client
	cl.Bearer = h.agentBearer()
	e, err := cl.Enroll(ctx, EnrollInput{Sub: h.Sub, Kind: "session", Display: h.Display, Parent: h.ParentSub,
		Audience: h.Audience, Scopes: h.Scopes, TTLSeconds: int64(h.GrantTTL.Seconds()), Purpose: h.Purpose, Evidence: h.Evidence})
	if err != nil {
		return fmt.Errorf("enroll %s: %w", h.Sub, err)
	}
	if e.Status == "refused" {
		return fmt.Errorf("enroll %s: refused by policy (tier %s)", h.Sub, e.Tier)
	}
	pc := &Client{BaseURL: h.Client.BaseURL, HTTP: h.Client.HTTP}
	for deadline := h.Now().Add(2 * time.Minute); ; {
		p, err := pc.PollEnrollment(ctx, e.ID, e.PollToken)
		if err != nil {
			return fmt.Errorf("poll enrollment %s: %w", e.ID, err)
		}
		if p.RefreshToken != "" {
			return tokenfile.Write(h.parentFile(), p.RefreshToken)
		}
		if p.Status == "refused" {
			return errors.New("enrollment refused")
		}
		if h.Now().After(deadline) {
			return fmt.Errorf("enrollment %s still %s (tier %s): an approver has to decide it; the session cannot be issued a token", e.ID, p.Status, e.Tier)
		}
		if err := h.Sleep(ctx, time.Duration(max(p.Interval, 1))*time.Second); err != nil {
			return err
		}
	}
}

func (h *ActorHolder) agentBearer() func(context.Context) (string, error) {
	var tok string
	var exp time.Time
	return func(ctx context.Context) (string, error) {
		if tok != "" && time.Until(exp) > 30*time.Second {
			return tok, nil
		}
		t, err := h.Agent.MintToken(ctx)
		if err != nil {
			return "", err
		}
		tok, exp = t.AccessToken, t.ExpiresAt
		return tok, nil
	}
}

func (h *ActorHolder) sessionMinter(aud string, scopes []string, ttl time.Duration) *Minter {
	return &Minter{Client: &Client{BaseURL: h.Client.BaseURL, HTTP: h.Client.HTTP}, ParentFile: h.parentFile(),
		Audience: aud, Scopes: scopes, TTL: ttl, Log: h.Log}
}

// Issue mints one token and publishes it. prev is the previous status (zero for the first issuance).
func (h *ActorHolder) Issue(ctx context.Context, prev ActorStatus) (ActorStatus, error) {
	h.defaults()
	t, err := h.sessionMinter(h.Audience, h.Scopes, h.TokenTTL).MintToken(ctx)
	if err != nil {
		return prev, err
	}
	claims, err := unverifiedClaims(t.AccessToken)
	if err != nil {
		return prev, err
	}
	st := ActorStatus{Sub: h.Sub, Audience: h.Audience, Scopes: h.Scopes, Family: claims.SID, JTI: claims.JTI,
		Grant: t.Grant, IssuedAt: h.Now().UTC(), ExpiresAt: t.ExpiresAt.UTC(), Seq: prev.Seq + 1, State: "active"}
	st.FirstJTI = prev.FirstJTI
	if st.FirstJTI == "" {
		st.FirstJTI = st.JTI
	}
	// Token first, then status: a reader that sees a status always finds its token (or a newer one).
	if err := writeAtomic(h.TokenFile, []byte(t.AccessToken+"\n")); err != nil {
		return prev, fmt.Errorf("write token file: %w", err)
	}
	if h.StatusFile != "" {
		b, _ := json.Marshal(st)
		if err := writeAtomic(h.StatusFile, append(b, '\n')); err != nil {
			return st, fmt.Errorf("write status file: %w", err)
		}
	}
	return st, nil
}

// Run issues, then renews at two thirds of each token's life, until ctx ends. It then removes the token
// file (and revokes the session's family if RevokeOnStop).
// A failed issuance is retried with backoff; the model sees a stale token expire, never a prompt.
func (h *ActorHolder) Run(ctx context.Context) error {
	h.defaults()
	if err := h.Ensure(ctx); err != nil {
		return err
	}
	var st ActorStatus
	backoff := 5 * time.Second
	for {
		next, err := h.Issue(ctx, st)
		wait := time.Duration(0)
		if err != nil {
			if ctx.Err() == nil {
				h.Log.Warn("actor token issuance failed; retrying", "sub", h.Sub, "err", err.Error(), "in", backoff)
			}
			wait, backoff = backoff, min(backoff*2, time.Minute)
			if DeadParent(err) {
				return err
			}
		} else {
			st, backoff = next, 5*time.Second
			life := st.ExpiresAt.Sub(st.IssuedAt)
			wait = max(life*2/3, 5*time.Second)
		}
		if err := h.Sleep(ctx, wait); err != nil {
			break
		}
	}
	_ = os.Remove(h.TokenFile)
	if !h.RevokeOnStop {
		return nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	return h.Revoke(rctx, st)
}

// RevokeFromStatus revokes the family recorded in StatusFile: the closure of a session whose holder has
// already stopped. It needs only the session's own parent in StateDir. A session that was never issued
// a token has nothing to revoke.
func (h *ActorHolder) RevokeFromStatus(ctx context.Context) error {
	h.defaults()
	b, err := os.ReadFile(h.StatusFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var st ActorStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("status file: %w", err)
	}
	if st.State == "revoked" {
		return nil
	}
	return h.Revoke(ctx, st)
}

// Revoke revokes the session's credential family, denying every outstanding token by sid.
func (h *ActorHolder) Revoke(ctx context.Context, st ActorStatus) error {
	h.defaults()
	if st.Family == "" {
		return nil // never issued
	}
	m := h.sessionMinter("warden", nil, 0)
	cl := &Client{BaseURL: h.Client.BaseURL, HTTP: h.Client.HTTP, Bearer: func(ctx context.Context) (string, error) {
		t, err := m.MintToken(ctx)
		return t.AccessToken, err
	}}
	if err := cl.postJSON(ctx, "/api/v1/families/"+st.Family+"/revoke", map[string]string{"reason": "session closed: " + h.Sub}, true, nil); err != nil {
		return fmt.Errorf("revoke family %s: %w", st.Family, err)
	}
	st.State = "revoked"
	if h.StatusFile != "" {
		b, _ := json.Marshal(st)
		_ = writeAtomic(h.StatusFile, append(b, '\n'))
	}
	return nil
}

type tokenClaims struct {
	JTI string `json:"jti"`
	SID string `json:"sid"`
	Par string `json:"par"`
}

// unverifiedClaims reads the identifiers out of a token Warden just handed us. It verifies nothing.
func unverifiedClaims(tok string) (tokenClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return tokenClaims{}, errors.New("warden returned a token that is not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return tokenClaims{}, errors.New("warden returned a token with an unreadable payload")
	}
	var c tokenClaims
	if json.Unmarshal(b, &c) != nil || c.JTI == "" || c.SID == "" {
		return tokenClaims{}, errors.New("warden returned a token without jti or sid")
	}
	return c, nil
}

// writeAtomic writes data to path through a 0600 temp file in the same directory and a rename.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(data)
		if err == nil {
			err = tmp.Close()
		} else {
			_ = tmp.Close()
		}
		if err == nil {
			return os.Rename(name, path)
		}
		_ = os.Remove(name)
		return err
	}
	_ = tmp.Close()
	_ = os.Remove(name)
	return errors.New("chmod token temp file")
}
