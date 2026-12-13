package service_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/hollis-labs/libs/core/store"
	"github.com/hollis-labs/libs/core/store/migrate"

	"github.com/hollis-labs/warden/internal/service"
	"github.com/hollis-labs/warden/internal/storage"
)

// mintID is a fresh mint id in the Go client's format.
func mintID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "wdn_m_" + base64.RawURLEncoding.EncodeToString(b)
}

func (h *harness) refreshWith(parent, id string) (service.Token, error) {
	return h.svc.Refresh(h.ctx, parent, service.MintRequest{Audience: "warden", MintID: id})
}

// family is the principal's only family; it fails unless there is exactly one.
func (h *harness) family(sub string) service.Family {
	h.t.Helper()
	fams, err := h.svc.ListFamilies(h.ctx, h.owner, sub)
	if err != nil || len(fams) != 1 {
		h.t.Fatalf("families of %s: %+v %v", sub, fams, err)
	}
	return fams[0]
}

func (h *harness) wantLive(sub string) {
	h.t.Helper()
	if f := h.family(sub); !f.RevokedAt.IsZero() {
		h.t.Fatalf("family of %s revoked (%s), want live", sub, f.Reason)
	}
}

func (h *harness) wantRevoked(sub, reason string) {
	h.t.Helper()
	if f := h.family(sub); f.RevokedAt.IsZero() || f.Reason != reason {
		h.t.Fatalf("family of %s: revoked_at %v reason %q, want revoked for %q", sub, f.RevokedAt, f.Reason, reason)
	}
}

// Done-check b (service side): the rotation committed and its answer was lost. A retry with the same parent
// and mint id gets a working successor and a new token; the lost token is denied; the family stays live;
// and the lost successor is refused afterwards.
func TestMintRetryAfterLostAnswer(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:lost", service.KindApp)
	id := mintID(t)
	lost, err := h.refreshWith(p0, id) // Warden commits; the client never sees this answer
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Add(10 * time.Minute)
	got, err := h.refreshWith(p0, id) // the retry
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got.RefreshToken == "" || got.RefreshToken == lost.RefreshToken || got.AccessToken == lost.AccessToken {
		t.Fatal("the retry must answer a fresh successor and a fresh token")
	}
	h.wantLive("app:lost")
	if _, err = h.svc.VerifyOwn(got.AccessToken, "warden"); err != nil {
		t.Fatalf("the retry's token: %v", err)
	}
	if _, err = h.svc.VerifyOwn(lost.AccessToken, ""); err == nil {
		t.Fatal("the lost answer's token still verifies")
	}
	// The reissued successor rotates normally, twice, and the family stays live.
	next := h.refresh(got.RefreshToken, "warden")
	h.refresh(next.RefreshToken, "warden")
	h.wantLive("app:lost")
	// The lost successor is refused. Nobody legitimately holds it after the retry, so presenting it is a
	// replay and revokes the family (see docs/runbook.md: a superseded successor).
	_, err = h.svc.Refresh(h.ctx, lost.RefreshToken, service.MintRequest{Audience: "warden"})
	wantErr(t, err, service.ErrInvalidGrant, "the lost successor")
	h.wantRevoked("app:lost", "reuse detected: a superseded successor was presented")
}

// A retry can be lost too: each retry supersedes the previous reissue, and only the newest successor works.
func TestMintRetryRepeated(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:again", service.KindApp)
	id := mintID(t)
	var last service.Token
	for i := range 4 {
		tok, err := h.refreshWith(p0, id)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		last = tok
		h.clock.Add(time.Hour)
	}
	h.wantLive("app:again")
	h.refresh(last.RefreshToken, "warden")
	h.wantLive("app:again")
}

// A retry whose mint is refused (no live grant for the audience) changes nothing, as on a first attempt:
// a later retry for a covered audience still recovers.
func TestMintRetryRefusedMintChangesNothing(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:scope", service.KindApp)
	id := mintID(t)
	if _, err := h.refreshWith(p0, id); err != nil {
		t.Fatal(err)
	}
	_, err := h.svc.Refresh(h.ctx, p0, service.MintRequest{Audience: "tesseract", MintID: id})
	wantErr(t, err, service.ErrInvalidScope, "retry for an audience without a grant")
	h.wantLive("app:scope")
	if _, err := h.refreshWith(p0, id); err != nil {
		t.Fatalf("retry after a refused retry: %v", err)
	}
}

// Done-check c: a spent parent replayed without a mint id, or with another one, is reuse: the family is
// revoked, as before mint ids. A thief holding the spent parent but not the mint id gains nothing.
func TestMintRetryNeedsTheSameMintID(t *testing.T) {
	for name, replay := range map[string]func(t *testing.T) string{
		"without a mint id": func(*testing.T) string { return "" },
		"another mint id":   mintID,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			p0 := h.enroll("app:thief", service.KindApp)
			first, err := h.refreshWith(p0, mintID(t))
			if err != nil {
				t.Fatal(err)
			}
			_, err = h.refreshWith(p0, replay(t))
			wantErr(t, err, service.ErrInvalidGrant, "replay")
			if !strings.Contains(err.Error(), "reuse") {
				t.Fatalf("error should name reuse: %v", err)
			}
			h.wantRevoked("app:thief", "reuse detected")
			_, err = h.svc.Refresh(h.ctx, first.RefreshToken, service.MintRequest{Audience: "warden"})
			wantErr(t, err, service.ErrInvalidGrant, "the successor after the family was revoked")
		})
	}
}

// Done-check d: once the successor was used, the old parent with its old mint id is reuse: refused, and
// the family is revoked.
func TestMintRetryAfterSuccessorUsed(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:used", service.KindApp)
	id := mintID(t)
	t1, err := h.refreshWith(p0, id)
	if err != nil {
		t.Fatal(err)
	}
	t2 := h.refresh(t1.RefreshToken, "warden") // the successor is used
	_, err = h.refreshWith(p0, id)
	wantErr(t, err, service.ErrInvalidGrant, "retry after the successor was used")
	h.wantRevoked("app:used", "reuse detected: mint retry after the successor was used")
	if _, err := h.svc.VerifyOwn(t2.AccessToken, ""); err == nil {
		t.Fatal("a token of the revoked family still verifies")
	}
}

// Done-check e (service side): a retry after the window is reuse: refused, and the family is revoked. The
// client then records the parent as dead (see client.TestRecoveryAfterTheWindowIsDead).
func TestMintRetryAfterTheWindow(t *testing.T) {
	h := newHarness(t)
	if w := h.svc.Config().MintRetryWindow; w != 72*time.Hour {
		t.Fatalf("default window %v", w)
	}
	p0 := h.enroll("app:late", service.KindApp)
	id := mintID(t)
	if _, err := h.refreshWith(p0, id); err != nil {
		t.Fatal(err)
	}
	h.clock.Add(service.DefaultMintRetryWindow - time.Second)
	if _, err := h.refreshWith(p0, id); err != nil { // still inside: recovers
		t.Fatalf("retry inside the window: %v", err)
	}
	h.clock.Add(2 * time.Second)
	_, err := h.refreshWith(p0, id)
	wantErr(t, err, service.ErrInvalidGrant, "retry after the window")
	h.wantRevoked("app:late", "reuse detected: mint retry after the retry window")
}

// The window is configurable, and a negative one turns retries off (every replay is reuse).
func TestMintRetryWindowConfig(t *testing.T) {
	h := newHarnessWith(t, harnessOptions{config: func(c *service.Config) { c.MintRetryWindow = time.Hour }})
	p0 := h.enroll("app:short", service.KindApp)
	id := mintID(t)
	if _, err := h.refreshWith(p0, id); err != nil {
		t.Fatal(err)
	}
	h.clock.Add(time.Hour + time.Second)
	_, err := h.refreshWith(p0, id)
	wantErr(t, err, service.ErrInvalidGrant, "retry after a 1h window")

	off := newHarnessWith(t, harnessOptions{config: func(c *service.Config) { c.MintRetryWindow = -1 }})
	p0 = off.enroll("app:off", service.KindApp)
	if _, err = off.refreshWith(p0, id); err != nil {
		t.Fatal(err)
	}
	_, err = off.refreshWith(p0, id)
	wantErr(t, err, service.ErrInvalidGrant, "retry with retries off")
	off.wantRevoked("app:off", "reuse detected")
}

// Done-check f (service side): an old client sends no mint id. Rotation and reuse detection are unchanged.
// A malformed mint id is refused before anything changes (the parent is not spent).
func TestRefreshWithoutMintIDUnchanged(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:old", service.KindApp)
	t1 := h.refresh(p0, "warden")
	t2 := h.refresh(t1.RefreshToken, "warden")
	_, err := h.svc.Refresh(h.ctx, t2.RefreshToken, service.MintRequest{Audience: "warden", MintID: "short"})
	wantErr(t, err, service.ErrInvalid, "malformed mint id")
	if strings.Contains(err.Error(), "short") {
		t.Fatalf("the error echoes the mint id: %v", err)
	}
	t3 := h.refresh(t2.RefreshToken, "warden") // not spent by the refusal
	h.wantLive("app:old")
	_, err = h.svc.Refresh(h.ctx, t1.RefreshToken, service.MintRequest{Audience: "warden"})
	wantErr(t, err, service.ErrInvalidGrant, "replay")
	h.wantRevoked("app:old", "reuse detected")
	_, err = h.svc.Refresh(h.ctx, t3.RefreshToken, service.MintRequest{Audience: "warden"})
	wantErr(t, err, service.ErrInvalidGrant, "newest parent after reuse")
}

// No mint id, parent or token reaches the audit trail.
func TestMintRetryAuditHasNoSecret(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:audit", service.KindApp)
	id := mintID(t)
	lost, _ := h.refreshWith(p0, id)
	got, err := h.refreshWith(p0, id)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	rows, err := h.st.Reader().QueryContext(h.ctx, `SELECT action, detail FROM audit`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var action, detail string
		if err := rows.Scan(&action, &detail); err != nil {
			t.Fatal(err)
		}
		if action == "family.mint_retry" {
			n++
		}
		for _, secret := range []string{id, p0, lost.RefreshToken, got.RefreshToken, lost.AccessToken, "wdn_"} {
			if strings.Contains(detail, secret) {
				t.Fatalf("audit %s carries a secret", action)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d family.mint_retry audit rows, want 1", n)
	}
	// The stored mint hash is not the mint id.
	var stored string
	if err := h.st.Reader().QueryRowContext(h.ctx, `SELECT mint_hash FROM parents WHERE mint_hash <> ''`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "" || strings.Contains(stored, id) || len(stored) != 64 {
		t.Fatalf("stored mint hash %q", stored)
	}
}

// Migration rehearsal: a database at schema 3 holding rows the pre-change code wrote (a rotated parent and
// an active one) migrates to 4, and the old rows stay valid with their old meaning: the active parent
// rotates (and can take a mint id), and the rotated one is reuse even with a mint id, because no mint id
// was recorded for it.
func TestMigrationKeepsOldRowsValid(t *testing.T) {
	now := time.Now().UTC()
	tsf := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }
	hash := func(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
	const rotated, active = "wdn_p_legacy-rotated-parent-for-rehearsal", "wdn_p_legacy-active-parent-for-rehearsal"
	h := newHarnessWith(t, harnessOptions{beforeMigrate: func(ctx context.Context, st *store.Store) {
		if err := migrate.UpStore(ctx, st, migrate.Source{FS: migrationsUpTo(t, 3), Root: "migrations"}); err != nil {
			t.Fatalf("migrate to 3: %v", err)
		}
		var probe string
		if err := st.Reader().QueryRowContext(ctx, `SELECT mint_hash FROM parents`).Scan(&probe); err == nil ||
			!strings.Contains(err.Error(), "mint_hash") {
			t.Fatalf("schema 3 already has parents.mint_hash (the rehearsal would prove nothing): %v", err)
		}
		err := st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO principals (sub, kind, display, created_at) VALUES (?, 'app', '', ?)`, []any{"app:legacy", tsf(now.Add(-48 * time.Hour))}},
				{`INSERT INTO grants (id, principal, audience, scopes, tier, created_at, expires_at) VALUES ('grt_legacy', 'app:legacy', 'warden', 'warden.read warden.request', 'ground', ?, ?)`,
					[]any{tsf(now.Add(-48 * time.Hour)), tsf(now.Add(30 * 24 * time.Hour))}},
				{`INSERT INTO families (id, principal, origin, created_at, expires_at) VALUES ('fam_legacy', 'app:legacy', 'enroll:legacy', ?, ?)`,
					[]any{tsf(now.Add(-48 * time.Hour)), tsf(now.Add(60 * 24 * time.Hour))}},
				{`INSERT INTO parents (id, family, hash, status, created_at, idle_expires_at, used_at) VALUES ('par_legacy1', 'fam_legacy', ?, 'rotated', ?, ?, ?)`,
					[]any{hash(rotated), tsf(now.Add(-48 * time.Hour)), tsf(now.Add(28 * 24 * time.Hour)), tsf(now.Add(-time.Hour))}},
				{`INSERT INTO parents (id, family, hash, status, created_at, idle_expires_at) VALUES ('par_legacy2', 'fam_legacy', ?, 'active', ?, ?)`,
					[]any{hash(active), tsf(now.Add(-time.Hour)), tsf(now.Add(29 * 24 * time.Hour))}},
			} {
				if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("seed schema-3 rows: %v", err)
		}
	}})
	var mh, succ, jti string
	if err := h.st.Reader().QueryRowContext(h.ctx, `SELECT mint_hash, successor, minted_jti FROM parents WHERE id = 'par_legacy1'`).Scan(&mh, &succ, &jti); err != nil {
		t.Fatalf("new columns on an old row: %v", err)
	}
	if mh != "" || succ != "" || jti != "" {
		t.Fatalf("old row defaults %q %q %q", mh, succ, jti)
	}
	id := mintID(t)
	tok, err := h.refreshWith(active, id)
	if err != nil {
		t.Fatalf("the old active parent: %v", err)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no successor")
	}
	h.wantLive("app:legacy")
	_, err = h.refreshWith(rotated, id)
	wantErr(t, err, service.ErrInvalidGrant, "the old rotated parent with a mint id")
	h.wantRevoked("app:legacy", "reuse detected")
}

// migrationsUpTo is the embedded migrations of both dialects up to version n.
func migrationsUpTo(t *testing.T, n int) fs.FS {
	t.Helper()
	src, root := storage.Migrations()
	out := fstest.MapFS{}
	err := fs.WalkDir(src, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		var v int
		for _, c := range d.Name() {
			if c < '0' || c > '9' {
				break
			}
			v = v*10 + int(c-'0')
		}
		if v == 0 || v > n {
			return nil
		}
		b, err := fs.ReadFile(src, path)
		if err != nil {
			return err
		}
		out[path] = &fstest.MapFile{Data: b}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The rollback in docs/runbook.md (Deploy and rollback) works on a live schema 4 with rows using the new
// columns: the columns go, the rows stay, and the old columns still read.
func TestMigrationRollbackSQL(t *testing.T) {
	h := newHarness(t)
	p0 := h.enroll("app:rollback", service.KindApp)
	if _, err := h.refreshWith(p0, mintID(t)); err != nil {
		t.Fatal(err)
	}
	err := h.st.WriteTx(h.ctx, func(ctx context.Context, tx store.Tx) error {
		for _, q := range []string{`ALTER TABLE parents DROP COLUMN minted_jti`, `ALTER TABLE parents DROP COLUMN successor`,
			`ALTER TABLE parents DROP COLUMN mint_hash`} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("rollback SQL: %v", err)
	}
	var n int
	if err := h.st.Reader().QueryRowContext(h.ctx, `SELECT COUNT(*) FROM parents WHERE status IN ('active', 'rotated')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("parents after the rollback: %d %v", n, err)
	}
	var probe string
	if err := h.st.Reader().QueryRowContext(h.ctx, `SELECT mint_hash FROM parents`).Scan(&probe); err == nil {
		t.Fatal("mint_hash survived the rollback")
	}
}
