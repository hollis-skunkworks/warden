package settings_test

import (
	"strings"
	"testing"

	"github.com/hollis-labs/warden/internal/settings"
)

func TestParse(t *testing.T) {
	if _, err := settings.Parse(nil); err != nil {
		t.Fatalf("nil block: %v", err)
	}
	s, err := settings.Parse(map[string]any{"allowed_hosts": []any{"app.example.test"}})
	if err != nil || len(s.AllowedHosts) != 1 {
		t.Fatalf("good block: %v %+v", err, s)
	}
	for name, raw := range map[string]any{
		"unknown key": map[string]any{"allowed_host": []any{}},
		"not a list":  map[string]any{"allowed_hosts": "a"},
		"empty entry": map[string]any{"allowed_hosts": []any{" "}},
		"vault key":   map[string]any{"vault": map[string]any{"kek": "x"}},
		"vault old":   map[string]any{"vault": map[string]any{"old_kek_files": []any{"/k"}}},
	} {
		if _, err := settings.Parse(raw); err == nil || !strings.Contains(err.Error(), "warden") {
			t.Errorf("%s: want an error naming the block, got %v", name, err)
		}
	}
}

func TestParseVault(t *testing.T) {
	s, err := settings.Parse(map[string]any{"vault": map[string]any{"kek_file": "/k/new.key", "old_kek_files": []any{"/k/old.key"}}})
	if err != nil || s.Vault.KEKFile != "/k/new.key" || len(s.Vault.OldKEKFiles) != 1 {
		t.Fatalf("%v %+v", err, s.Vault)
	}
}
