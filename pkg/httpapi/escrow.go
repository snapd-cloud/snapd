package httpapi

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// escrowStatus is the body of GET /v1/escrow.
type escrowStatus struct {
	Enabled          bool                         `json:"enabled"`
	Recipient        *store.EscrowRecipientRecord `json:"recipient,omitzero"`
	BundleSigningKey string                       `json:"bundleSigningKey,omitempty"`
	Coverage         []engine.EscrowCoverage      `json:"coverage"`
}

// handleEscrowStatus handles `GET /v1/escrow`.
//
// Purpose: Reports whether escrow is enabled, the Recovery Key recipient, the bundle signing public key and the
// sealed-secret coverage per credential environment.
// Inputs: w, r (admin-authenticated).
// Outputs: HTTP 200 escrowStatus JSON, or an error.
func (s *Server) handleEscrowStatus(w http.ResponseWriter, r *http.Request) {
	out := escrowStatus{Coverage: []engine.EscrowCoverage{}}
	if !s.engine.EscrowEnabled() {
		writeJSON(w, http.StatusOK, out)
		return
	}
	verifier, err := s.engine.BundleVerifier(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	out.Enabled, out.BundleSigningKey = true, base64.StdEncoding.EncodeToString(verifier)
	rec, err := s.engine.RecoveryRecipient(r.Context())
	switch {
	case err == nil:
		out.Recipient = &rec
	case !errors.Is(err, engine.ErrNotAvailable):
		writeError(w, err)
		return
	}
	cov, err := s.engine.EscrowCoverage(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if cov != nil {
		out.Coverage = cov
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSetRecoveryRecipient handles `PUT /v1/escrow/recipient`.
//
// Purpose: Sets the Recovery Key public recipient (age1...). The identity never reaches snapd.
// Inputs: w, r (JSON {"recipient": "age1...", "actor": "..."}).
// Outputs: HTTP 200 EscrowRecipientRecord, or an error.
func (s *Server) handleSetRecoveryRecipient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Recipient string `json:"recipient"`
		Actor     string `json:"actor,omitempty"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rec, err := s.engine.SetRecoveryRecipient(r.Context(), req.Recipient, req.Actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// handleExportBundle handles `POST /v1/credentials/{name}/env/{environment}/export-bundle`.
//
// Purpose: Returns the locked bundle (`snapd.cloud/bundle/v1` tar). It is useless without the Recovery Key.
// Inputs: w, r (JSON engine.ExportBundleRequest; empty body exports the ACTIVE version).
// Outputs: HTTP 200 application/x-tar with X-Bundle-Id, or an error.
func (s *Server) handleExportBundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req engine.ExportBundleRequest
	if r.ContentLength != 0 {
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, err)
			return
		}
	}
	raw, m, err := s.engine.ExportBundle(r.Context(), r.PathValue("name"), r.PathValue("environment"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("X-Bundle-Id", m.BundleID)
	w.Header().Set("Content-Disposition", `attachment; filename="`+m.Credential+"-"+m.Environment+`.snapd.tar"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
