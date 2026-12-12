package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hollis-labs/warden/client"
	"github.com/hollis-labs/warden/internal/vault"
)

// The vault's commands. A value is read only from a 0600 file or stdin, written only to a 0600 file or a
// child process's environment, and never printed, logged or taken from an argument.

func secretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "The vault: put, rotate and allow secrets (vault operator); fetch them at process start (exec, env)",
		Long: "Secrets are stored sealed (a fresh data key per value, wrapped by Warden's key-encryption key) under warden:// " +
			"references, e.g. warden://design-suite/openai_api_key, delivered as the environment variable OPENAI_API_KEY. " +
			"The vault operator (scope warden.vault.write, an owner-approved grant) puts, rotates and allows; a principal reads what it was allowed with its own parent credential. " +
			"Every put, rotation, read and refused read is audited by reference and version, never by value.",
	}
	cmd.AddCommand(secretPutCmd(), secretImportEnvCmd(), secretListCmd(), secretDeleteCmd(), secretAllowCmd(false), secretAllowCmd(true),
		secretReadersCmd(), secretExecCmd(), secretEnvCmd(), secretKEKCmd())
	return cmd
}

// manageScopes are what a vault-managing command mints with from --credential (the vault operator).
var manageScopes = []string{"warden.read", "warden.vault.write"}

// manageFlags are connFlags for a command that manages the vault.
func manageFlags(cmd *cobra.Command) *conn {
	c := connFlags(cmd)
	c.scopes = manageScopes
	return c
}

// readPrivateFile reads a file that must be a regular file readable only by its owner (0600 or 0400).
func readPrivateFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file readable only by its owner (chmod 600)", path)
	}
	return os.ReadFile(path) //nolint:gosec // G304: an operator-named file
}

// readValue reads one secret value from a private file, or from stdin when no file is named. One trailing
// newline is dropped (echo and editors add it).
func readValue(path string, stdin io.Reader) ([]byte, error) {
	var b []byte
	var err error
	if path != "" {
		b, err = readPrivateFile(path)
	} else {
		if f, ok := stdin.(*os.File); ok {
			if fi, serr := f.Stat(); serr == nil && fi.Mode()&os.ModeCharDevice != 0 {
				return nil, errors.New("give --from-file FILE (0600) or pipe the value on stdin; values are never arguments")
			}
		}
		b, err = io.ReadAll(io.LimitReader(stdin, 64<<10))
	}
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return nil, errors.New("the value is empty")
	}
	return b, nil
}

var envLineRe = regexp.MustCompile(`^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)

// envEntry is one KEY=value line of an env file.
type envEntry struct {
	Key   string
	Value []byte
}

// parseEnvFile reads KEY=value lines (blank lines and # comments skipped, an optional "export ", one pair
// of matching quotes stripped). An error names the line number only, never its text.
func parseEnvFile(b []byte) ([]envEntry, error) {
	var out []envEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := envLineRe.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %d is not KEY=value", n)
		}
		v := m[2]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out = append(out, envEntry{Key: m[1], Value: []byte(v)})
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("the env file could not be read (a line over 64 KiB?)")
	}
	return out, nil
}

func secretPutCmd() *cobra.Command {
	var from, kind string
	cmd := &cobra.Command{
		Use:   "put <warden://scope/name>",
		Short: "Put or rotate a secret from a 0600 file (--from-file) or stdin (vault operator)",
		Args:  cobra.ExactArgs(1),
	}
	c := manageFlags(cmd)
	cmd.Flags().StringVar(&from, "from-file", "", "file holding the value (0600 or 0400); default stdin")
	cmd.Flags().StringVar(&kind, "kind", "api_key", "api_key, oauth_client, refresh_token, password, private_key or webhook_secret")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		value, err := readValue(from, cmd.InOrStdin())
		if err != nil {
			return err
		}
		defer clear(value)
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		m, err := cl.PutSecret(cmd.Context(), args[0], kind, value)
		if err != nil {
			return err
		}
		return printJSON(cmd, m)
	}
	return cmd
}

func secretImportEnvCmd() *cobra.Command {
	var from, scope, only string
	cmd := &cobra.Command{
		Use:   "import-env --scope <scope> --from-file <secrets.env>",
		Short: "Put every KEY=value of a 0600 env file as warden://<scope>/<key> (vault operator); prints names and versions only",
		Args:  cobra.NoArgs,
	}
	c := manageFlags(cmd)
	cmd.Flags().StringVar(&from, "from-file", "", "the env file (0600 or 0400; required)")
	cmd.Flags().StringVar(&scope, "scope", "", "the scope, usually the service's id (required)")
	cmd.Flags().StringVar(&only, "only", "", "comma-separated keys to import (default all)")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if from == "" || scope == "" {
			return errors.New("--from-file and --scope are required")
		}
		raw, err := readPrivateFile(from)
		if err != nil {
			return err
		}
		defer clear(raw)
		entries, err := parseEnvFile(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", from, err)
		}
		var keep []string
		if only != "" {
			keep = strings.Split(only, ",")
		}
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		var out []client.SecretMeta
		for _, e := range entries {
			if keep != nil && !slices.Contains(keep, e.Key) {
				continue
			}
			if len(e.Value) == 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "skipped %s: empty\n", e.Key)
				continue
			}
			ref := "warden://" + scope + "/" + strings.ToLower(e.Key)
			m, err := cl.PutSecret(cmd.Context(), ref, "api_key", e.Value)
			clear(e.Value)
			if err != nil {
				return fmt.Errorf("%s: %w", ref, err)
			}
			out = append(out, m)
		}
		return printJSON(cmd, out)
	}
	return cmd
}

func secretListCmd() *cobra.Command {
	var scope string
	cmd := &cobra.Command{Use: "list", Short: "List secrets (names, versions, times; never values)", Args: cobra.NoArgs}
	c := manageFlags(cmd)
	cmd.Flags().StringVar(&scope, "scope", "", "only this scope")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		ms, err := cl.ListSecrets(cmd.Context(), scope)
		if err != nil {
			return err
		}
		return printJSON(cmd, ms)
	}
	return cmd
}

func secretDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "delete <warden://scope/name>", Short: "Delete every version of a secret (vault operator)", Args: cobra.ExactArgs(1)}
	c := manageFlags(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		if err := cl.DeleteSecret(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "deleted %s\n", args[0])
		return nil
	}
	return cmd
}

func secretAllowCmd(remove bool) *cobra.Command {
	var principal string
	use, short := "allow <warden://scope/name | warden://scope/*>", "Let a principal read a secret or a whole scope (vault operator)"
	if remove {
		use, short = "disallow <warden://scope/name | warden://scope/*>", "Remove a principal's read of a secret or scope (vault operator)"
	}
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1)}
	c := manageFlags(cmd)
	cmd.Flags().StringVar(&principal, "principal", "", "the reader's sub, e.g. service:design-suite (required)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if principal == "" {
			return errors.New("--principal is required")
		}
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		if remove {
			if err = cl.DisallowSecret(cmd.Context(), args[0], principal); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "%s may no longer read %s\n", principal, args[0])
			return nil
		}
		r, err := cl.AllowSecret(cmd.Context(), args[0], principal)
		if err != nil {
			return err
		}
		return printJSON(cmd, r)
	}
	return cmd
}

func secretReadersCmd() *cobra.Command {
	var principal string
	cmd := &cobra.Command{Use: "readers", Short: "List who may read what (vault operator)", Args: cobra.NoArgs}
	c := manageFlags(cmd)
	cmd.Flags().StringVar(&principal, "principal", "", "only this principal")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		rs, err := cl.ListReaders(cmd.Context(), principal)
		if err != nil {
			return err
		}
		return printJSON(cmd, rs)
	}
	return cmd
}

// fetchOpts is what exec and env fetch.
type fetchOpts struct {
	scope    string
	refs     []string
	require  []string
	retryFor time.Duration
}

func fetchFlags(cmd *cobra.Command) *fetchOpts {
	o := &fetchOpts{}
	cmd.Flags().StringVar(&o.scope, "scope", "", "fetch every secret this principal may read in the scope")
	cmd.Flags().StringSliceVar(&o.refs, "ref", nil, "fetch these references instead (repeatable)")
	cmd.Flags().StringSliceVar(&o.require, "require", nil, "environment names that must be delivered (repeatable or comma-separated)")
	cmd.Flags().DurationVar(&o.retryFor, "retry-for", 2*time.Minute, "keep retrying an unreachable Warden this long, then fail (0: one try)")
	return o
}

// definite reports whether err is a refusal that retrying cannot change: a 4xx from Warden, or a parent
// credential that must not be presented again (dead, or its last rotation's outcome unknown and not one the
// Minter retries by itself). A rotation the Minter is retrying (its marker carries a mint id) can settle on
// a later call, so it is retried here too: a paced call sends nothing.
func definite(err error) bool {
	var ue *client.RotationUncertainError
	if errors.As(err, &ue) && ue.Retrying {
		return false
	}
	if errors.Is(err, client.ErrRotationUncertain) || errors.Is(err, client.ErrParentDead) {
		return true
	}
	var e *client.Error
	return errors.As(err, &e) && e.Status >= 400 && e.Status < 500
}

var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// fetch gets the secrets, retrying an unreachable or unavailable Warden with backoff until retryFor ends.
// It never returns an empty or partial set as success: no secret, or a missing --require, is an error.
func fetch(ctx context.Context, cl *client.Client, o *fetchOpts, log io.Writer) ([]client.Secret, error) {
	if (o.scope == "") == (len(o.refs) == 0) {
		return nil, errors.New("give --scope or --ref")
	}
	deadline := time.Now().Add(o.retryFor)
	wait := time.Second
	for attempt := 1; ; attempt++ {
		ss, err := cl.FetchSecrets(ctx, o.scope, o.refs)
		if err == nil {
			if len(ss) == 0 {
				return nil, errors.New("no secrets were delivered")
			}
			for _, want := range o.require {
				if !slices.ContainsFunc(ss, func(s client.Secret) bool { return s.Env == want }) {
					return nil, fmt.Errorf("%s was not delivered (is it in the vault, and may this principal read it?)", want)
				}
			}
			return ss, nil
		}
		if definite(err) || time.Now().Add(wait).After(deadline) {
			return nil, fmt.Errorf("fetching secrets failed after %d attempt(s): %w", attempt, err)
		}
		fmt.Fprintf(log, "warden secret: Warden unavailable (%v); retrying in %s\n", err, wait)
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
		wait = min(wait*2, 15*time.Second)
	}
}

// mergeEnv returns base with the secrets set (a secret replaces an inherited variable of the same name).
func mergeEnv(base []string, ss []client.Secret) []string {
	set := map[string]bool{}
	for _, s := range ss {
		set[s.Env] = true
	}
	out := make([]string, 0, len(base)+len(ss))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if !set[k] {
			out = append(out, kv)
		}
	}
	for _, s := range ss {
		out = append(out, s.Env+"="+s.Value)
	}
	return out
}

// execve replaces this process (a variable so tests can stand in for it).
var execve = execProcess

func secretExecCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exec --credential FILE --scope <scope> -- <command> [args...]",
		Short: "Fetch this principal's secrets and exec a command with them in its environment",
		Long: "For a supervised service (a Cerberus resource): fetch the secrets with the service's own parent credential, " +
			"then replace this process with the command, its environment holding them. Nothing is written to disk. If Warden " +
			"cannot be reached it retries for --retry-for and then exits non-zero, so the supervisor restarts it: the command " +
			"never starts with a missing key. Use the loopback --url on Warden's own host: a refused connection is a " +
			"definite failure for the parent credential, while a proxy's 502 leaves its rotation uncertain.",
		Args: cobra.MinimumNArgs(1),
	}
	c := connFlags(cmd)
	c.scopes = []string{"warden.read"}
	o := fetchFlags(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if c.credential == "" && c.tokenFile == "" {
			return errors.New("--credential is required (the service's parent credential file)")
		}
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		ss, err := fetch(cmd.Context(), cl, o, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		path, err := exec.LookPath(args[0])
		if err != nil {
			return err
		}
		env := mergeEnv(os.Environ(), ss)
		names := make([]string, 0, len(ss))
		for _, s := range ss {
			names = append(names, s.Env)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "warden secret: starting %s with %d secret(s): %s\n", filepath.Base(path), len(ss), strings.Join(names, " "))
		return execve(path, args, env)
	}
	return cmd
}

// writeEnvFile writes KEY=value lines to path (0600, atomically). A value with a line break is refused.
func writeEnvFile(path string, ss []client.Secret) error {
	var b bytes.Buffer
	for _, s := range ss {
		if strings.ContainsAny(s.Value, "\r\n") {
			return fmt.Errorf("%s holds a line break and cannot go in an env file; use exec", s.Env)
		}
		b.WriteString(s.Env + "=" + s.Value + "\n")
	}
	defer func() {
		raw := b.Bytes()
		clear(raw)
	}()
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func secretEnvCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "env --credential FILE --scope <scope> --out FILE",
		Short: "Fetch this principal's secrets into a 0600 env file (for a service that only reads files; prefer exec)",
		Args:  cobra.NoArgs,
	}
	c := connFlags(cmd)
	c.scopes = []string{"warden.read"}
	o := fetchFlags(cmd)
	cmd.Flags().StringVar(&out, "out", "", "the env file to write (0600; required); never stdout")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if out == "" {
			return errors.New("--out is required; secrets are never printed")
		}
		cl, err := c.client(false)
		if err != nil {
			return err
		}
		ss, err := fetch(cmd.Context(), cl, o, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if err := writeEnvFile(out, ss); err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d secret(s) to %s\n", len(ss), out)
		return nil
	}
	return cmd
}

func secretKEKCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "kek-generate --out FILE",
		Short: "Make a new vault key-encryption key file (0600); set warden.vault.kek_file to it and keep an escrow copy",
		Args:  cobra.NoArgs,
	}
	cmd.Flags().StringVar(&out, "out", "", "the key file to create (required; never overwritten)")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if out == "" {
			return errors.New("--out is required")
		}
		k, enc, err := vault.GenerateKEK()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: an operator-named file
		if err != nil {
			return err
		}
		if _, err := f.WriteString(enc); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote KEK %s to %s\n", k.ID(), out)
		return nil
	}
	return cmd
}
