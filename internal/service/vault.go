package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hollis-labs/libs/core/store"

	"github.com/hollis-labs/warden/internal/vault"
)

// The vault (milestone 2). The owner puts and rotates secrets; a principal reads the secrets it was allowed
// to read, with its own Warden token, typically once at process start (`warden secret exec`). Values are
// sealed with envelope encryption (internal/vault) before they reach the store, and opened only to answer
// an allowed read. Every put, rotation, delete, allow, read and refused read is audited by reference and
// version, never by value.

// VaultScope is the vault operator's scope on Warden: put, rotate and delete secrets, allow and disallow
// readers, list metadata. Nothing else: it reads no value it was not allowed, and it is no warden.admin.
// A grant of it is critical tier (authority over Warden), so the owner approves it.
const VaultScope = "warden.vault.write"

// vaultAdmin reports whether c manages the vault: the owner, or a holder of VaultScope.
func vaultAdmin(c Caller) bool { return c.Admin || slices.Contains(c.Scopes, VaultScope) }

// MaxSecretSize bounds one value.
const MaxSecretSize = 32 << 10

// SecretMeta describes a stored secret. It holds no value and is safe to list.
type SecretMeta struct {
	Ref       string    `json:"ref"`
	Scope     string    `json:"scope"`
	Env       string    `json:"env"` // the environment variable a fetch delivers it as
	Kind      string    `json:"kind"`
	Version   int       `json:"version"`
	KEKID     string    `json:"kek_id"`
	CreatedAt time.Time `json:"created_at"`           // first version
	RotatedAt time.Time `json:"rotated_at,omitzero"`  // newest version, when there is more than one
	UpdatedBy string    `json:"updated_by,omitempty"` // who put the newest version
}

// SecretValue is one opened secret, delivered to an allowed reader.
type SecretValue struct {
	Ref     string `json:"ref"`
	Env     string `json:"env"`
	Version int    `json:"version"`
	Value   string `json:"value"`
}

// SecretPut stores a new version of a secret. Value is never logged or audited.
type SecretPut struct {
	Ref   string `json:"ref"`
	Kind  string `json:"kind,omitempty"` // default api_key
	Value string `json:"value"`
}

// SecretFetch names what a reader wants: every secret it may read in one scope, or a list of references.
type SecretFetch struct {
	Scope string   `json:"scope,omitempty"`
	Refs  []string `json:"refs,omitempty"`
}

// SecretReader is one allow entry: Principal may read Target (a reference, or warden://<scope>/* for a
// whole scope).
type SecretReader struct {
	Target    string    `json:"target"`
	Principal string    `json:"principal"`
	GrantedBy string    `json:"granted_by"`
	CreatedAt time.Time `json:"created_at"`
}

var envRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)

// EnvName is the environment variable a reference is delivered as: its name segments joined by "_",
// upper-cased, with "-" and "." as "_" (warden://design-suite/openai_api_key → OPENAI_API_KEY).
func EnvName(r vault.Ref) string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(strings.Join(r.Path, "_")))
}

// RefForEnv is the reference an environment variable name is stored under in scope.
func RefForEnv(scope, env string) (vault.Ref, error) {
	if !envRe.MatchString(env) {
		return vault.Ref{}, wrap(ErrInvalid, "%q is not an environment variable name", env)
	}
	r, err := vault.ParseRef(vault.Scheme + "://" + scope + "/" + strings.ToLower(env))
	if err != nil {
		return vault.Ref{}, wrap(ErrInvalid, "%v", err)
	}
	return r, nil
}

func validKind(k vault.Kind) bool {
	switch k {
	case vault.KindAPIKey, vault.KindOAuthClient, vault.KindRefreshToken, vault.KindPassword, vault.KindPrivateKey, vault.KindWebhook:
		return true
	}
	return false
}

func (s *Service) sealerReady() error {
	if s.sealer == nil {
		return wrap(ErrUnavailable, "the vault is not configured on this Warden (warden.vault.kek_file)")
	}
	return nil
}

// VaultEnabled reports whether the vault has a key-encryption key.
func (s *Service) VaultEnabled() bool { return s.sealer != nil }

func parseRef(s string) (vault.Ref, error) {
	r, err := vault.ParseRef(strings.TrimSpace(s))
	if err != nil {
		return vault.Ref{}, wrap(ErrInvalid, "%v", err)
	}
	return r, nil
}

// scopeTarget is the allow target covering every secret in scope.
func scopeTarget(scope string) string { return vault.Scheme + "://" + scope + "/*" }

// parseTarget validates an allow target: a reference or warden://<scope>/*.
func parseTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	if scope, ok := strings.CutSuffix(s, "/*"); ok {
		r, err := parseRef(scope + "/x")
		if err != nil {
			return "", err
		}
		return scopeTarget(r.Scope), nil
	}
	r, err := parseRef(s)
	if err != nil {
		return "", err
	}
	return r.String(), nil
}

type sealedRow struct {
	meta   SecretMeta
	sealed vault.Sealed
}

//nolint:gosec // G101: column names, not a credential
const secretCols = `ref, version, scope, kind, alg, kek_id, wrapped_dek, nonce, ciphertext, created_by, created_at`

func scanSecret(sc interface{ Scan(...any) error }) (sealedRow, error) {
	var r sealedRow
	var dek, nonce, ct, created string
	if err := sc.Scan(&r.meta.Ref, &r.meta.Version, &r.meta.Scope, &r.meta.Kind, &r.sealed.Alg, &r.sealed.KEKID, &dek, &nonce, &ct,
		&r.meta.UpdatedBy, &created); err != nil {
		return r, err
	}
	var err error
	if r.sealed.WrappedDEK, err = base64.StdEncoding.DecodeString(dek); err != nil {
		return r, errors.New("vault: corrupt sealed record")
	}
	if r.sealed.Nonce, err = base64.StdEncoding.DecodeString(nonce); err != nil {
		return r, errors.New("vault: corrupt sealed record")
	}
	if r.sealed.Ciphertext, err = base64.StdEncoding.DecodeString(ct); err != nil {
		return r, errors.New("vault: corrupt sealed record")
	}
	r.meta.KEKID = r.sealed.KEKID
	r.meta.RotatedAt = parseTS(created)
	if ref, perr := vault.ParseRef(r.meta.Ref); perr == nil {
		r.meta.Env = EnvName(ref)
	}
	return r, nil
}

// latest loads the newest version of each reference matching where (a SQL condition on vault_secrets s),
// with the first version's time as CreatedAt.
func (s *Service) latest(ctx context.Context, q store.Querier, where string, args ...any) ([]sealedRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+prefixCols("s.", secretCols)+`,
		(SELECT MIN(f.created_at) FROM vault_secrets f WHERE f.ref = s.ref)
		FROM vault_secrets s WHERE `+where+` AND s.version = (SELECT MAX(m.version) FROM vault_secrets m WHERE m.ref = s.ref)
		ORDER BY s.ref`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []sealedRow
	for rows.Next() {
		var first string
		r, err := scanSecret(scanPlus{rows, &first})
		if err != nil {
			return nil, err
		}
		r.meta.CreatedAt = parseTS(first)
		if r.meta.Version == 1 {
			r.meta.RotatedAt = time.Time{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// scanPlus scans the secret columns followed by extra destinations.
type scanPlus struct {
	rows  *sql.Rows
	extra *string
}

func (p scanPlus) Scan(dest ...any) error { return p.rows.Scan(append(dest, p.extra)...) }

func prefixCols(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = prefix + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// PutSecret stores a new version of a secret (the first, or a rotation). Owner only.
func (s *Service) PutSecret(ctx context.Context, c Caller, in SecretPut) (SecretMeta, error) {
	if !vaultAdmin(c) {
		return SecretMeta{}, wrap(ErrForbidden, "only the owner or the vault operator puts secrets")
	}
	if err := s.sealerReady(); err != nil {
		return SecretMeta{}, err
	}
	ref, err := parseRef(in.Ref)
	if err != nil {
		return SecretMeta{}, err
	}
	if !envRe.MatchString(EnvName(ref)) {
		return SecretMeta{}, wrap(ErrInvalid, "%s has no valid environment variable name (start the name with a letter)", ref)
	}
	kind := vault.Kind(in.Kind)
	if kind == "" {
		kind = vault.KindAPIKey
	}
	if !validKind(kind) {
		return SecretMeta{}, wrap(ErrInvalid, "unknown kind %q", in.Kind)
	}
	value := []byte(in.Value)
	defer clear(value)
	if len(value) == 0 || len(value) > MaxSecretSize {
		return SecretMeta{}, wrap(ErrInvalid, "a value is between 1 and %d bytes", MaxSecretSize)
	}
	var meta SecretMeta
	err = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var cur sql.NullInt64
		if qerr := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM vault_secrets WHERE ref = ?`, ref.String()).Scan(&cur); qerr != nil {
			return qerr
		}
		version := int(cur.Int64) + 1
		sv, serr := s.sealer.Seal(ref, version, value)
		if serr != nil {
			return serr
		}
		now := ts(s.now())
		if _, xerr := tx.ExecContext(ctx, `INSERT INTO vault_secrets (`+secretCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ref.String(), version, ref.Scope, string(kind), sv.Alg, sv.KEKID, base64.StdEncoding.EncodeToString(sv.WrappedDEK),
			base64.StdEncoding.EncodeToString(sv.Nonce), base64.StdEncoding.EncodeToString(sv.Ciphertext), c.Sub, now); xerr != nil {
			return xerr
		}
		action := "vault.put"
		if version > 1 {
			action = "vault.rotate"
		}
		if aerr := s.audit(ctx, tx, c.Sub, action, ref.String(), map[string]any{"version": version, "kind": kind, "kek": sv.KEKID}); aerr != nil {
			return aerr
		}
		rows, lerr := s.latest(ctx, tx, `s.ref = ?`, ref.String())
		if lerr != nil || len(rows) != 1 {
			return errors.Join(lerr, errors.New("vault: the stored secret did not read back"))
		}
		meta = rows[0].meta
		return nil
	})
	return meta, err
}

// readableTargets lists the allow targets of sub.
func (s *Service) readableTargets(ctx context.Context, q store.Querier, sub string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT target FROM vault_readers WHERE principal = ?`, sub)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func mayRead(targets []string, ref, scope string) bool {
	return slices.Contains(targets, ref) || slices.Contains(targets, scopeTarget(scope))
}

// FetchSecrets opens the secrets the caller may read: every one in a scope, or each named reference. A
// named reference the caller may not read (or that does not exist) refuses the whole fetch, and so does a
// scope with nothing readable: a service never starts with a silently missing key.
func (s *Service) FetchSecrets(ctx context.Context, c Caller, in SecretFetch) ([]SecretValue, error) {
	if err := s.sealerReady(); err != nil {
		return nil, err
	}
	if (in.Scope == "") == (len(in.Refs) == 0) {
		return nil, wrap(ErrInvalid, "give a scope or a list of references")
	}
	if len(in.Refs) > 64 {
		return nil, wrap(ErrInvalid, "at most 64 references per fetch")
	}
	p, ok, err := s.principal(ctx, s.st.Reader(), c.Sub)
	if err != nil {
		return nil, err
	}
	if ok && p.Disabled {
		return nil, wrap(ErrForbidden, "principal is disabled")
	}
	targets, err := s.readableTargets(ctx, s.st.Reader(), c.Sub)
	if err != nil {
		return nil, err
	}
	deny := func(what string) error {
		_ = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
			return s.audit(ctx, tx, c.Sub, "vault.read.denied", what, map[string]any{})
		})
		return wrap(ErrForbidden, "%s is not readable by %s", what, c.Sub)
	}
	var found []sealedRow
	if in.Scope != "" {
		r, perr := parseRef(vault.Scheme + "://" + strings.TrimSpace(in.Scope) + "/x")
		if perr != nil {
			return nil, wrap(ErrInvalid, "invalid scope")
		}
		all, xerr := s.latest(ctx, s.st.Reader(), `s.scope = ?`, r.Scope)
		if xerr != nil {
			return nil, xerr
		}
		for _, row := range all {
			if mayRead(targets, row.meta.Ref, row.meta.Scope) {
				found = append(found, row)
			}
		}
		if len(found) == 0 {
			return nil, deny(scopeTarget(r.Scope))
		}
	} else {
		for _, raw := range in.Refs {
			r, perr := parseRef(raw)
			if perr != nil {
				return nil, perr
			}
			rows, xerr := s.latest(ctx, s.st.Reader(), `s.ref = ?`, r.String())
			if xerr != nil {
				return nil, xerr
			}
			if len(rows) != 1 || !mayRead(targets, rows[0].meta.Ref, rows[0].meta.Scope) {
				return nil, deny(r.String())
			}
			if !slices.ContainsFunc(found, func(f sealedRow) bool { return f.meta.Ref == rows[0].meta.Ref }) {
				found = append(found, rows[0])
			}
		}
	}
	out := make([]SecretValue, 0, len(found))
	for _, row := range found {
		ref, _ := vault.ParseRef(row.meta.Ref)
		v, oerr := s.sealer.Open(ref, row.meta.Version, row.sealed)
		if oerr != nil {
			_ = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
				return s.audit(ctx, tx, c.Sub, "vault.read.failed", row.meta.Ref, map[string]any{"version": row.meta.Version, "kek": row.meta.KEKID})
			})
			return nil, wrap(ErrUnavailable, "%s does not open with the keys this Warden holds", row.meta.Ref)
		}
		out = append(out, SecretValue{Ref: row.meta.Ref, Env: row.meta.Env, Version: row.meta.Version, Value: string(v)})
		clear(v)
	}
	err = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		for _, v := range out {
			if aerr := s.audit(ctx, tx, c.Sub, "vault.read", v.Ref, map[string]any{"version": v.Version}); aerr != nil {
				return aerr
			}
		}
		return nil
	})
	if err != nil {
		// A read that cannot be audited is not delivered.
		return nil, err
	}
	return out, nil
}

// ListSecrets lists secret metadata: the owner sees every secret (in scope, when given); anyone else sees
// the ones it may read.
func (s *Service) ListSecrets(ctx context.Context, c Caller, scope string) ([]SecretMeta, error) {
	where, args := `1 = 1`, []any{}
	if scope = strings.TrimSpace(scope); scope != "" {
		where, args = `s.scope = ?`, []any{scope}
	}
	rows, err := s.latest(ctx, s.st.Reader(), where, args...)
	if err != nil {
		return nil, err
	}
	var targets []string
	admin := vaultAdmin(c)
	if !admin {
		if targets, err = s.readableTargets(ctx, s.st.Reader(), c.Sub); err != nil {
			return nil, err
		}
	}
	out := []SecretMeta{}
	for _, r := range rows {
		if admin || mayRead(targets, r.meta.Ref, r.meta.Scope) {
			out = append(out, r.meta)
		}
	}
	return out, nil
}

// DeleteSecret removes every version of a secret. Owner only.
func (s *Service) DeleteSecret(ctx context.Context, c Caller, raw string) error {
	if !vaultAdmin(c) {
		return wrap(ErrForbidden, "only the owner or the vault operator deletes secrets")
	}
	ref, err := parseRef(raw)
	if err != nil {
		return err
	}
	return s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM vault_secrets WHERE ref = ?`, ref.String())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return wrap(ErrNotFound, "no secret %s", ref)
		}
		return s.audit(ctx, tx, c.Sub, "vault.delete", ref.String(), map[string]any{})
	})
}

// AllowSecret lets principal read target (a reference or warden://<scope>/*). Owner only; the principal
// must be enrolled.
func (s *Service) AllowSecret(ctx context.Context, c Caller, rawTarget, principal string) (SecretReader, error) {
	if !vaultAdmin(c) {
		return SecretReader{}, wrap(ErrForbidden, "only the owner or the vault operator allows reads")
	}
	if principal == c.Sub {
		return SecretReader{}, wrap(ErrForbidden, "a vault manager cannot allow itself to read values")
	}
	target, err := parseTarget(rawTarget)
	if err != nil {
		return SecretReader{}, err
	}
	p, ok, err := s.principal(ctx, s.st.Reader(), principal)
	if err != nil {
		return SecretReader{}, err
	}
	if !ok {
		return SecretReader{}, wrap(ErrNotFound, "principal %s is not enrolled", principal)
	}
	if p.Kind == KindHuman {
		return SecretReader{}, wrap(ErrInvalid, "the vault delivers to workloads, not to human principals")
	}
	r := SecretReader{Target: target, Principal: principal, GrantedBy: c.Sub, CreatedAt: s.now().UTC()}
	err = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var n int
		if qerr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM vault_readers WHERE target = ? AND principal = ?`, target, principal).Scan(&n); qerr != nil {
			return qerr
		}
		if n > 0 {
			return nil
		}
		if _, xerr := tx.ExecContext(ctx, `INSERT INTO vault_readers (target, principal, granted_by, created_at) VALUES (?, ?, ?, ?)`,
			target, principal, c.Sub, ts(r.CreatedAt)); xerr != nil {
			return xerr
		}
		return s.audit(ctx, tx, c.Sub, "vault.allow", target, map[string]any{"principal": principal})
	})
	return r, err
}

// DisallowSecret removes an allow entry. Owner only.
func (s *Service) DisallowSecret(ctx context.Context, c Caller, rawTarget, principal string) error {
	if !vaultAdmin(c) {
		return wrap(ErrForbidden, "only the owner or the vault operator changes who may read")
	}
	target, err := parseTarget(rawTarget)
	if err != nil {
		return err
	}
	return s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM vault_readers WHERE target = ? AND principal = ?`, target, principal)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return wrap(ErrNotFound, "%s may not read %s", principal, target)
		}
		return s.audit(ctx, tx, c.Sub, "vault.disallow", target, map[string]any{"principal": principal})
	})
}

// ListReaders lists allow entries, optionally for one principal. The owner or the vault operator.
func (s *Service) ListReaders(ctx context.Context, c Caller, principal string) ([]SecretReader, error) {
	if !vaultAdmin(c) {
		return nil, ErrForbidden
	}
	q, args := `SELECT target, principal, granted_by, created_at FROM vault_readers`, []any{}
	if principal != "" {
		q, args = q+` WHERE principal = ?`, append(args, principal)
	}
	rows, err := s.st.Reader().QueryContext(ctx, q+` ORDER BY target, principal`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []SecretReader{}
	for rows.Next() {
		var r SecretReader
		var at string
		if err := rows.Scan(&r.Target, &r.Principal, &r.GrantedBy, &at); err != nil {
			return nil, err
		}
		r.CreatedAt = parseTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}
