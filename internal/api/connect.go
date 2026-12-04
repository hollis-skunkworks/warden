package api

import (
	_ "embed"
	"net/http"
)

// The connect page is where the owner approves a connection (or a device sign-in) by its user code. It is
// a static page served open; everything it shows and does goes through the guarded API with the owner's
// identity session cookie: GET /api/v1/connections/pending?code=..., POST /api/v1/connections/{id}/approve
// or /deny. Signing in posts to the identity module's /api/login. The identity middleware turns the cookie
// into the bearer and requires X-Requested-With on writes, so a cross-site form cannot decide anything.

//go:embed connect.html
var connectHTML []byte

//go:embed connect.js
var connectJS []byte

const connectCSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; " +
	"form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

func (h *Handler) connectPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", connectCSP)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write(connectHTML)
}

func (h *Handler) connectScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(connectJS)
}
