package client

import (
	"context"
	"net/url"
	"strconv"
	"time"
)

// SecretMeta describes a stored secret (no value).
type SecretMeta struct {
	Ref       string    `json:"ref"`
	Scope     string    `json:"scope"`
	Env       string    `json:"env"`
	Kind      string    `json:"kind"`
	Version   int       `json:"version"`
	KEKID     string    `json:"kek_id"`
	CreatedAt time.Time `json:"created_at"`
	RotatedAt time.Time `json:"rotated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Secret is one opened secret. Never log or print Value.
type Secret struct {
	Ref     string `json:"ref"`
	Env     string `json:"env"`
	Version int    `json:"version"`
	Value   string `json:"value"`
}

// String hides the value, so a Secret printed by mistake leaks nothing.
func (s Secret) String() string { return s.Ref + " v" + strconv.Itoa(s.Version) + " (value hidden)" }

// GoString hides the value from %#v too.
func (s Secret) GoString() string { return s.String() }

// SecretReader is one allow entry.
type SecretReader struct {
	Target    string    `json:"target"`
	Principal string    `json:"principal"`
	GrantedBy string    `json:"granted_by"`
	CreatedAt time.Time `json:"created_at"`
}

// FetchSecrets opens the secrets the caller may read: every one in scope, or the named references.
func (c *Client) FetchSecrets(ctx context.Context, scope string, refs []string) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	in := map[string]any{}
	if scope != "" {
		in["scope"] = scope
	}
	if len(refs) > 0 {
		in["refs"] = refs
	}
	return out.Secrets, c.postJSON(ctx, "/api/v1/vault/fetch", in, true, &out)
}

// ListSecrets lists secret metadata (owner: every secret; others: what they may read).
func (c *Client) ListSecrets(ctx context.Context, scope string) ([]SecretMeta, error) {
	var out struct {
		Secrets []SecretMeta `json:"secrets"`
	}
	return out.Secrets, c.get(ctx, "/api/v1/vault/secrets?"+url.Values{"scope": {scope}}.Encode(), &out)
}

// PutSecret stores a new version of ref (owner).
func (c *Client) PutSecret(ctx context.Context, ref, kind string, value []byte) (SecretMeta, error) {
	var m SecretMeta
	return m, c.postJSON(ctx, "/api/v1/vault/secrets", map[string]string{"ref": ref, "kind": kind, "value": string(value)}, true, &m)
}

// DeleteSecret removes every version of ref (owner).
func (c *Client) DeleteSecret(ctx context.Context, ref string) error {
	return c.postJSON(ctx, "/api/v1/vault/secrets/delete", map[string]string{"ref": ref}, true, nil)
}

// AllowSecret lets principal read target, a reference or warden://<scope>/* (owner).
func (c *Client) AllowSecret(ctx context.Context, target, principal string) (SecretReader, error) {
	var r SecretReader
	return r, c.postJSON(ctx, "/api/v1/vault/readers", map[string]string{"target": target, "principal": principal}, true, &r)
}

// DisallowSecret removes an allow entry (owner).
func (c *Client) DisallowSecret(ctx context.Context, target, principal string) error {
	return c.postJSON(ctx, "/api/v1/vault/readers/delete", map[string]string{"target": target, "principal": principal}, true, nil)
}

// ListReaders lists allow entries, optionally for one principal (owner).
func (c *Client) ListReaders(ctx context.Context, principal string) ([]SecretReader, error) {
	var out struct {
		Readers []SecretReader `json:"readers"`
	}
	return out.Readers, c.get(ctx, "/api/v1/vault/readers?"+url.Values{"principal": {principal}}.Encode(), &out)
}
