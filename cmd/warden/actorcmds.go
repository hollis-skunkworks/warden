package main

import (
	"context"
	"errors"
	"log/slog"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hollis-labs/warden/client"
	"github.com/hollis-labs/warden/internal/scopes"
)

func actorCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "actor", Short: "Credentials for a launched actor (a launcher's trusted holder)"}
	cmd.AddCommand(actorHoldCmd())
	return cmd
}

func actorHoldCmd() *cobra.Command {
	var h client.ActorHolder
	var scope string
	var grantTTL, tokenTTL time.Duration
	var once bool
	cmd := &cobra.Command{
		Use:   "hold",
		Short: "Hold a launched session's credentials: warden actor hold --credential AGENT.parent --sub session:ID --parent agent:launcher --state-dir DIR --token-out FILE",
		Long: "Run beside one launched session, outside the model. Enrolls the session principal under the launcher agent " +
			"(--credential is the launcher's parent credential), keeps the session's rotating parent in --state-dir, " +
			"and keeps --token-out holding a live access token for --audience (default ops, scopes ops.read ops.write), " +
			"renewed before it expires. --status-file gets the token id and family (never a credential). On SIGTERM it " +
			"revokes the session's credential family and removes the token file. --once issues one token and exits.",
		Args: cobra.NoArgs,
	}
	c := connFlags(cmd)
	cmd.Flags().StringVar(&h.Sub, "sub", "", "the session principal, session:<id> (required)")
	cmd.Flags().StringVar(&h.ParentSub, "parent", "", "the launcher agent's sub (required)")
	cmd.Flags().StringVar(&h.Display, "display", "", "display name")
	cmd.Flags().StringVar(&h.Audience, "audience", "ops", "audience of the session's token")
	cmd.Flags().StringVar(&scope, "scope", "ops.read,ops.write", "scopes of the session's token")
	cmd.Flags().DurationVar(&grantTTL, "grant-ttl", 24*time.Hour, "lifetime of the session's grant (the launch lease)")
	cmd.Flags().DurationVar(&tokenTTL, "token-ttl", 0, "access token lifetime (default: Warden's, 15m)")
	cmd.Flags().StringVar(&h.StateDir, "state-dir", "", "private directory for the session's parent credential (required)")
	cmd.Flags().StringVar(&h.TokenFile, "token-out", "", "file kept holding a live access token (required)")
	cmd.Flags().StringVar(&h.StatusFile, "status-file", "", "file for the token id, family and expiry (JSON)")
	cmd.Flags().StringVar(&h.Purpose, "purpose", "", "why (audit)")
	cmd.Flags().BoolVar(&once, "once", false, "enroll, issue one token and exit (no revoke)")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if c.credential == "" {
			return errors.New("--credential (the launcher agent's parent credential file) is required")
		}
		h.Scopes, h.GrantTTL, h.TokenTTL = scopes.Split(scope), grantTTL, tokenTTL
		h.Client = &client.Client{BaseURL: c.url}
		h.Agent = &client.Minter{Client: &client.Client{BaseURL: c.url}, ParentFile: c.credential, Audience: "warden"}
		h.Log = slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		if once {
			if err := h.Ensure(ctx); err != nil {
				return err
			}
			_, err := h.Issue(ctx, client.ActorStatus{})
			return err
		}
		return ignoreCanceled(h.Run(ctx))
	}
	return cmd
}

func ignoreCanceled(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
