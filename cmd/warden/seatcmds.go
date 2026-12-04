package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/hollis-labs/libs/security/secrets/tokenfile"
)

// seatCmd designates, lists and revokes authority seats (owner only).
func seatCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "seat", Short: "Authority seats: apps that connect apps to services for the owner (owner only)"}

	var display, out string
	add := &cobra.Command{
		Use:   "add <app-principal>",
		Short: "Designate an app as an authority seat and save its warden.connect key: warden seat add app:basalisk-v3 --out FILE",
		Long: "Designate an app principal (kind app) as an authority seat. Warden creates the principal if it is new, grants it " +
			"warden.connect on Warden, and returns its key (a rotating parent credential) once. The key is written to --out (0600) " +
			"and never printed. The app mints its Warden token with: audience warden, scope warden.connect warden.mcp warden.read warden.request.",
		Args: cobra.ExactArgs(1),
	}
	ac := connFlags(add)
	add.Flags().StringVar(&display, "display", "", "display name")
	add.Flags().StringVar(&out, "out", "", "file for the seat key (required)")
	add.RunE = func(cmd *cobra.Command, args []string) error {
		if out == "" {
			return errors.New("--out is required")
		}
		if _, err := os.Stat(out); err == nil {
			return fmt.Errorf("%s exists; refusing to overwrite a credential", out)
		}
		cl, err := ac.client(false)
		if err != nil {
			return err
		}
		k, err := cl.DesignateSeat(cmd.Context(), args[0], display)
		if err != nil {
			return err
		}
		if err := tokenfile.Write(out, k.RefreshToken); err != nil {
			return fmt.Errorf("seat %s was designated but its key could not be saved (revoke it and try again): %w", k.Seat.ID, err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "seat %s for %s; key saved to %s\n", k.Seat.ID, k.Seat.Principal, out)
		return printJSON(cmd, k.Seat)
	}

	list := &cobra.Command{Use: "list", Short: "List authority seats with designation time, last use and grants created", Args: cobra.NoArgs}
	lc := connFlags(list)
	list.RunE = func(cmd *cobra.Command, _ []string) error {
		cl, err := lc.client(false)
		if err != nil {
			return err
		}
		ss, err := cl.ListSeats(cmd.Context())
		if err != nil {
			return err
		}
		return printJSON(cmd, ss)
	}

	var reason string
	var revokeGrants bool
	revoke := &cobra.Command{Use: "revoke <seat-id>", Short: "Revoke a seat at once (--revoke-grants: also every grant it approved)", Args: cobra.ExactArgs(1)}
	rc := connFlags(revoke)
	revoke.Flags().StringVar(&reason, "reason", "", "why")
	revoke.Flags().BoolVar(&revokeGrants, "revoke-grants", false, "also revoke every grant this seat approved")
	revoke.RunE = func(cmd *cobra.Command, args []string) error {
		cl, err := rc.client(false)
		if err != nil {
			return err
		}
		res, err := cl.RevokeSeat(cmd.Context(), args[0], reason, revokeGrants)
		if err != nil {
			return err
		}
		return printJSON(cmd, res)
	}
	cmd.AddCommand(add, list, revoke)
	return cmd
}

// connectCmd lists and decides pending connections (owner, or a seat key with --on-behalf-of).
func connectCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "connect", Short: "Pending connection requests: list, approve, deny"}
	var code string
	list := &cobra.Command{Use: "pending", Short: "List pending connections (--code: one user code)", Args: cobra.NoArgs}
	lc := connFlags(list)
	list.Flags().StringVar(&code, "code", "", "user code")
	list.RunE = func(cmd *cobra.Command, _ []string) error {
		cl, err := lc.client(false)
		if err != nil {
			return err
		}
		ps, err := cl.PendingConnections(cmd.Context(), code)
		if err != nil {
			return err
		}
		return printJSON(cmd, ps)
	}
	decide := func(use string, allow bool) *cobra.Command {
		var obo string
		c := &cobra.Command{Use: use + " <request-id>", Short: use + " a pending connection", Args: cobra.ExactArgs(1)}
		cc := connFlags(c)
		c.Flags().StringVar(&obo, "on-behalf-of", "", "the person a seat acts for (required with a seat key)")
		c.RunE = func(cmd *cobra.Command, args []string) error {
			cl, err := cc.client(false)
			if err != nil {
				return err
			}
			if obo != "" {
				v := obo
				cl.OnBehalfOf = func(_ context.Context) string { return v }
			}
			r, err := cl.DecideConnection(cmd.Context(), args[0], allow)
			if err != nil {
				return err
			}
			return printJSON(cmd, r)
		}
		return c
	}
	cmd.AddCommand(list, decide("approve", true), decide("deny", false))
	return cmd
}
