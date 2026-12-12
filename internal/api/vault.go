package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/hollis-labs/substrate/apierr"

	"github.com/hollis-labs/warden/internal/service"
)

// Vault routes. A value travels only in a put's request body and a fetch's response body (no-store); it
// is never logged, never echoed in an error and never part of a URL.

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	ms, err := h.svc.ListSecrets(r.Context(), c, r.URL.Query().Get("scope"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": ms})
}

func (h *Handler) fetchSecrets(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	var in service.SecretFetch
	if !decode(w, r, &in) {
		return
	}
	vs, err := h.svc.FetchSecrets(r.Context(), c, in)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": vs})
}

func (h *Handler) putSecret(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	var in service.SecretPut
	if !decodeQuiet(w, r, &in) {
		return
	}
	m, err := h.svc.PutSecret(r.Context(), c, in)
	in.Value = ""
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

func (h *Handler) deleteSecret(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	var in struct {
		Ref string `json:"ref"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := h.svc.DeleteSecret(r.Context(), c, in.Ref); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": in.Ref})
}

type readerBody struct {
	Target    string `json:"target"`
	Principal string `json:"principal"`
}

func (h *Handler) listReaders(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	rs, err := h.svc.ListReaders(r.Context(), c, r.URL.Query().Get("principal"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"readers": rs})
}

func (h *Handler) allowReader(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	var in readerBody
	if !decode(w, r, &in) {
		return
	}
	rd, err := h.svc.AllowSecret(r.Context(), c, in.Target, in.Principal)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rd)
}

func (h *Handler) disallowReader(w http.ResponseWriter, r *http.Request) {
	c, ok := caller(w, r)
	if !ok {
		return
	}
	var in readerBody
	if !decode(w, r, &in) {
		return
	}
	if err := h.svc.DisallowSecret(r.Context(), c, in.Target, in.Principal); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": in})
}

// decodeQuiet is decode for a body that carries a secret: a decoding error is reported without the
// decoder's message, which can quote the input.
func decodeQuiet(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apierr.Write(w, http.StatusBadRequest, "invalid_request", "invalid JSON body (expected ref, kind and value strings)", nil)
		return false
	}
	return true
}
