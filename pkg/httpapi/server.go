package httpapi

import (
	"cmp"
	"crypto/subtle"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
)

const maxHTTPJSONBytes = 512 * 1024

// HTTPStatusCoder can be implemented by errors returned from host RuntimeHooks to supply custom HTTP status and error codes.
type HTTPStatusCoder interface {
	error
	HTTPStatus() int
	ErrorCode() string
}

// Server exposes the headless snapd-core runtime, bank preset contribution, and connection management REST API.
type Server struct {
	engine     *engine.Engine
	adminToken string
	mux        *http.ServeMux
}

// ErrorBody represents the uniform structured error JSON envelope returned by snapd-core HTTP endpoints.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// EditPresetHTTPRequest represents a JSON payload for editing an existing bank preset contribution over REST.
type EditPresetHTTPRequest struct {
	BankName      *string            `json:"bankName,omitempty"`
	Description   *string            `json:"description,omitempty"`
	Status        *string            `json:"status,omitempty"`
	Source        *preset.SourceInfo `json:"source,omitempty"`
	Replacement   *preset.BankPreset `json:"replacement,omitempty"`
	LatestChanges string             `json:"latestChanges"`
	Author        string             `json:"author,omitempty"`
}

// NewServer constructs an HTTP Server using Go 1.22+ method-and-wildcard ServeMux patterns.
//
// Purpose: Wires runtime Sign/Verify routes, community bank preset contribution routes, and headless admin endpoints.
// Inputs: eng (*engine.Engine), adminToken (optional static Bearer token guarding headless admin write endpoints).
// Outputs: *Server implementing http.Handler.
func NewServer(eng *engine.Engine, adminToken string) *Server {
	s := &Server{
		engine:     eng,
		adminToken: strings.TrimSpace(adminToken),
		mux:        http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// ServeHTTP dispatches incoming HTTP requests to the configured ServeMux.
//
// Purpose: Satisfies the standard net/http.Handler interface.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: Writes HTTP status, headers, and response payload.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// registerRoutes binds all REST endpoints onto s.mux using method-aware ServeMux routing patterns.
//
// Purpose: Enforces strict HTTP method + path routing without external router dependencies.
// Inputs: None.
// Outputs: Populates s.mux handlers.
func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /v1/health", s.requireAdmin(s.handleHealthDetail))

	// Runtime SNAP BI 4-Leg Crypto API (authenticated by Scoped App API Key: snap_test_... / snap_live_...)
	s.mux.HandleFunc("POST /v1/sign/outbound", s.handleSignOutbound)
	s.mux.HandleFunc("POST /v1/verify/inbound", s.handleVerifyInbound)

	// Bank Preset Catalog & Contribution API
	s.mux.HandleFunc("GET /v1/presets", s.handleListPresets)
	s.mux.HandleFunc("GET /v1/presets/{slug}/{paymentMethod}/{version}", s.handleGetPreset)
	s.mux.HandleFunc("GET /v1/presets/{slug}/{paymentMethod}/{version}/export", s.handleExportPresetYAML)
	s.mux.HandleFunc("POST /v1/presets", s.requireAdmin(s.handleContributePreset))
	s.mux.HandleFunc("PUT /v1/presets/{slug}/{paymentMethod}/{version}", s.requireAdmin(s.handleEditPreset))

	// Headless Admin Connection API (one connection = bank + payment method + preset version)
	s.mux.HandleFunc("GET /v1/connections", s.requireAdmin(s.handleListConnections))
	s.mux.HandleFunc("POST /v1/connections", s.requireAdmin(s.handleCreateConnection))
	s.mux.HandleFunc("POST /v1/connections/{alias}/pause", s.requireAdmin(s.handlePauseConnection))
	s.mux.HandleFunc("POST /v1/connections/{alias}/resume", s.requireAdmin(s.handleResumeConnection))
	s.mux.HandleFunc("POST /v1/connections/{alias}/env/{environment}/activate", s.requireAdmin(s.handleConnectionEnvActive(true)))
	s.mux.HandleFunc("POST /v1/connections/{alias}/env/{environment}/deactivate", s.requireAdmin(s.handleConnectionEnvActive(false)))
	s.mux.HandleFunc("PUT /v1/connections/{alias}/env/{environment}/base-url", s.requireAdmin(s.handleConnectionBaseURL))

	// Headless Admin Bank Credential API (shared 4-leg keys, versioned rotation and grace windows)
	s.mux.HandleFunc("GET /v1/credentials", s.requireAdmin(s.handleListCredentials))
	s.mux.HandleFunc("POST /v1/credentials", s.requireAdmin(s.handleCreateCredential))
	s.mux.HandleFunc("GET /v1/credentials/{name}", s.requireAdmin(s.handleGetCredential))
	s.mux.HandleFunc("PUT /v1/credentials/{name}/env/{environment}", s.requireAdmin(s.handleConfigureEnvironment))
	s.mux.HandleFunc("PUT /v1/credentials/{name}/env/{environment}/grace-policy", s.requireAdmin(s.handleGracePolicy))
	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/generate", s.requireAdmin(s.handleCredentials))
	s.mux.HandleFunc("GET /v1/credentials/{name}/env/{environment}/handoff", s.requireAdmin(s.handleCredentials))
	s.mux.HandleFunc("GET /v1/credentials/{name}/env/{environment}/public-key", s.requireAdmin(s.handleExportPublicKey))
	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/rotate", s.requireAdmin(s.handleRotateCredential))
	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/next-rsa-key", s.requireAdmin(s.handlePrepareRSA))
	s.mux.HandleFunc("DELETE /v1/credentials/{name}/env/{environment}/next-rsa-key", s.requireAdmin(s.handleDiscardRSA))
	s.mux.HandleFunc("GET /v1/credentials/{name}/env/{environment}/versions", s.requireAdmin(s.handleListVersions))
	s.mux.HandleFunc("GET /v1/credentials/{name}/env/{environment}/usage", s.requireAdmin(s.handleCredentialUsage))
	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/versions/{version}/retire", s.requireAdmin(s.handleRetireVersion))
	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/versions/{version}/extend", s.requireAdmin(s.handleExtendVersion))

	s.mux.HandleFunc("POST /v1/credentials/{name}/env/{environment}/export-bundle", s.requireAdmin(s.handleExportBundle))
	s.mux.HandleFunc("GET /v1/escrow", s.requireAdmin(s.handleEscrowStatus))
	s.mux.HandleFunc("PUT /v1/escrow/recipient", s.requireAdmin(s.handleSetRecoveryRecipient))
	s.mux.HandleFunc("GET /v1/app-keys", s.requireAdmin(s.handleListAppKeys))
	s.mux.HandleFunc("POST /v1/app-keys", s.requireAdmin(s.handleIssueAppKey))
	s.mux.HandleFunc("DELETE /v1/app-keys/{id}", s.requireAdmin(s.handleRevokeAppKey))
	s.mux.HandleFunc("GET /v1/activity-logs", s.requireAdmin(s.handleListActivityLogs))
}

// requireAdmin wraps an admin http.HandlerFunc with constant-time SNAP_ADMIN_TOKEN verification when configured.
//
// Purpose: Protects headless administrative mutations when SNAP_ADMIN_TOKEN is set in deployment environments.
// Inputs: next (http.HandlerFunc to guard).
// Outputs: Wrapped http.HandlerFunc enforcing Bearer admin token authentication.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken != "" {
			tok, _ := strings.CutPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok)), []byte(s.adminToken)) != 1 {
				writeError(w, engine.ErrUnauthenticated)
				return
			}
		}
		next(w, r)
	}
}

// handleHealth executes fail-closed PostgreSQL + KMS Vault health checks and reports only the outcome.
//
// Purpose: Serves the public `GET /healthz` probe without naming the KMS provider, the master key or a failure cause.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 {"status":"ok"}, or HTTP 503 PROVIDER_UNAVAILABLE with the cause written to the server log.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status, err := s.engine.Health(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "health check failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, ErrorBody{
			Code:    "PROVIDER_UNAVAILABLE",
			Message: "service is not ready",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status.Status})
}

// handleHealthDetail runs the same checks as handleHealth and reports the database, KMS provider and master key ID.
//
// Purpose: Serves the admin-only `GET /v1/health` so operators can confirm which vault is in use or why a check fails.
// Inputs: w (http.ResponseWriter), r (*http.Request) already authorized by requireAdmin.
// Outputs: HTTP 200 engine.HealthStatus JSON, or HTTP 503 PROVIDER_UNAVAILABLE naming the failed check.
func (s *Server) handleHealthDetail(w http.ResponseWriter, r *http.Request) {
	status, err := s.engine.Health(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorBody{
			Code:    "PROVIDER_UNAVAILABLE",
			Message: err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// handleSignOutbound handles `POST /v1/sign/outbound` (Leg 1 B2B and Leg 2 service signing).
//
// Purpose: Signs B2B token and service requests and returns full Bank URL + ready-to-send SNAP headers.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 SignedOutboundResponse JSON, or mapped domain error status.
func (s *Server) handleSignOutbound(w http.ResponseWriter, r *http.Request) {
	var req engine.SignOutboundRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	ctx := engine.WithCallerIP(r.Context(), extractClientIP(r))
	resp, err := s.engine.SignOutbound(ctx, r.Header.Get("Authorization"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleVerifyInbound handles `POST /v1/verify/inbound` (Leg 3 Inbound B2B RSA & Leg 4 Callback HMAC verification).
//
// Purpose: Verifies incoming Bank signatures across ACTIVE and 24h VERIFY_ONLY keys and records safe diagnosis hints.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 VerifyInboundResponse JSON, or mapped domain error status.
func (s *Server) handleVerifyInbound(w http.ResponseWriter, r *http.Request) {
	var req engine.VerifyInboundRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	ctx := engine.WithCallerIP(r.Context(), extractClientIP(r))
	resp, err := s.engine.VerifyInbound(ctx, r.Header.Get("Authorization"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleListPresets handles `GET /v1/presets` with optional `slug`, `paymentMethod`, and `status` query filters.
//
// Purpose: Enumerates multi-version and multi-payment-method bank presets.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 JSON array of PresetRecord items.
func (s *Server) handleListPresets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	list, err := s.engine.ListPresets(r.Context(), preset.ListFilter{
		Slug:          q.Get("slug"),
		PaymentMethod: q.Get("paymentMethod"),
		Status:        q.Get("status"),
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": list})
}

// handleGetPreset handles `GET /v1/presets/{slug}/{paymentMethod}/{version}`.
//
// Purpose: Returns full metadata, source provenance, status, and schema YAML for a single preset version.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 PresetRecord JSON, or HTTP 404 NOT_AVAILABLE.
func (s *Server) handleGetPreset(w http.ResponseWriter, r *http.Request) {
	rec, err := s.engine.GetPreset(
		r.Context(),
		r.PathValue("slug"),
		r.PathValue("paymentMethod"),
		r.PathValue("version"),
	)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// handleExportPresetYAML handles `GET /v1/presets/{slug}/{paymentMethod}/{version}/export`.
//
// Purpose: Exports a sanitized open-source YAML preset ready for community GitHub Pull Requests (`0` tenant data).
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 `application/x-yaml` body, or HTTP 404.
func (s *Server) handleExportPresetYAML(w http.ResponseWriter, r *http.Request) {
	rec, err := s.engine.GetPreset(
		r.Context(),
		r.PathValue("slug"),
		r.PathValue("paymentMethod"),
		r.PathValue("version"),
	)
	if err != nil {
		writeError(w, err)
		return
	}
	parsed, err := preset.ParseYAML([]byte(rec.SchemaYAML))
	if err != nil {
		writeError(w, err)
		return
	}
	outBytes, err := preset.MarshalYAML(preset.SanitizeForOSSExport(parsed))
	writePresetExport(w, outBytes, err)
}

// Purpose: Publish YAML only when serialization completed.
// Inputs: HTTP writer, serialized bytes and encoder error.
// Outputs: Export document or mapped error.
func writePresetExport(w http.ResponseWriter, outBytes []byte, err error) {
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
}

// handleContributePreset handles `POST /v1/presets` accepting either raw YAML (`application/x-yaml`) or JSON.
//
// Purpose: Lets contributors register a new bank preset version after automatic schema + golden vector verification.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 201 PresetRecord JSON, or HTTP 400 / 409.
func (s *Server) handleContributePreset(w http.ResponseWriter, r *http.Request) {
	raw, err := readBoundedBody(r)
	if err != nil {
		writeError(w, err)
		return
	}

	var p preset.BankPreset
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "yaml") {
		p, err = preset.ParseYAML(raw)
		if err != nil {
			writeError(w, errors.Join(engine.ErrInvalidRequest, err))
			return
		}
	} else {
		if err := json.Unmarshal(raw, &p); err != nil {
			writeError(w, errors.Join(engine.ErrInvalidRequest, err))
			return
		}
	}

	rec, err := s.engine.ContributePreset(r.Context(), p, r.Header.Get("X-Actor"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

// handleEditPreset handles `PUT /v1/presets/{slug}/{paymentMethod}/{version}` to update an existing preset contribution.
//
// Purpose: Allows editing preset metadata, provenance, wire rules, or snapd_verified status with vector re-verification.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 updated PresetRecord JSON, or HTTP 400 / 404.
func (s *Server) handleEditPreset(w http.ResponseWriter, r *http.Request) {
	var req EditPresetHTTPRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rec, err := s.engine.EditPresetContribution(
		r.Context(),
		r.PathValue("slug"),
		r.PathValue("paymentMethod"),
		r.PathValue("version"),
		preset.EditPatch{
			BankName:      req.BankName,
			Description:   req.Description,
			Status:        req.Status,
			Source:        req.Source,
			Replacement:   req.Replacement,
			LatestChanges: req.LatestChanges,
			Author:        req.Author,
		},
		r.Header.Get("X-Actor"),
	)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// handleListConnections handles `GET /v1/connections`.
//
// Purpose: Lists registered bank connections and their independent Sandbox and Production statuses.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 JSON object containing connections list.
func (s *Server) handleListConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.engine.ListConnections(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": list})
}

// handleCreateConnection handles `POST /v1/connections`.
//
// Purpose: Creates a new bank connection locking an immutable SHA-256 preset version snapshot.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 201 ConnectionRecord JSON, or HTTP 400 / 404 / 409.
func (s *Server) handleCreateConnection(w http.ResponseWriter, r *http.Request) {
	var req engine.CreateConnectionRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rec, err := s.engine.CreateConnection(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

// handleConfigureEnvironment handles `PUT /v1/credentials/{name}/env/{environment}`.
//
// Purpose: Provisions or edits write-only Sandbox or Production credentials sealed inside KMS envelopes.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 ConfigureEnvironmentResult JSON, or error.
func (s *Server) handleConfigureEnvironment(w http.ResponseWriter, r *http.Request) {
	var req engine.ConfigureEnvironmentRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, req.Actor)
	res, err := s.engine.ConfigureCredentialEnvironment(r.Context(), r.PathValue("name"), r.PathValue("environment"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleExportPublicKey handles `GET /v1/credentials/{name}/env/{environment}/public-key`.
//
// Purpose: Downloads our active outbound RSA public key as `.pem` or custodian `.zip` (`?format=zip`).
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 PEM/JSON or `application/zip`, or HTTP 404 / 409.
func (s *Server) handleExportPublicKey(w http.ResponseWriter, r *http.Request) {
	pemStr, fp, zipBytes, err := s.engine.ExportCredentialPublicKey(r.Context(), r.PathValue("name"), r.PathValue("environment"))
	if err != nil {
		writeError(w, err)
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "zip") {
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("X-Key-Fingerprint-SHA256", fp)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(zipBytes)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"publicKeyPem":      pemStr,
		"fingerprintSha256": fp,
	})
}

// handleRotateCredential handles `POST /v1/credentials/{name}/env/{environment}/rotate`.
//
// Purpose: Rotates any set of components into one new version; the previous version stays VERIFY_ONLY for the grace window.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 RotateBankCredentialResult JSON (generated secrets shown once), or error.
func (s *Server) handleRotateCredential(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req engine.RotateBankCredentialRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, req.Actor)
	res, err := s.engine.RotateBankCredential(r.Context(), r.PathValue("name"), r.PathValue("environment"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handlePrepareRSA handles `POST /v1/credentials/{name}/env/{environment}/next-rsa-key`.
//
// Purpose: Generates our next RSA key and returns its public part; the current key keeps signing until a rotation with
// activatePreparedRsa.
// Inputs: w, r (JSON PrepareRSARequest).
// Outputs: HTTP 201 key JSON (public part only), or error.
func (s *Server) handlePrepareRSA(w http.ResponseWriter, r *http.Request) {
	var req engine.PrepareRSARequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, req.Actor)
	key, err := s.engine.PrepareOutboundRSA(r.Context(), r.PathValue("name"), r.PathValue("environment"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, key)
}

// handleDiscardRSA handles `DELETE /v1/credentials/{name}/env/{environment}/next-rsa-key`.
//
// Purpose: Deletes the prepared RSA key.
// Inputs: w, r.
// Outputs: HTTP 200 JSON confirmation, or error.
func (s *Server) handleDiscardRSA(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.DiscardPreparedRSA(r.Context(), r.PathValue("name"), r.PathValue("environment"), actorOf(r, "")); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "DISCARDED"})
}

// handleListCredentials handles `GET /v1/credentials`.
//
// Purpose: Lists bank credentials with the connections that share them and their environment state.
// Inputs: w, r.
// Outputs: HTTP 200 JSON object with credentials.
func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	list, err := s.engine.ListBankCredentials(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": list})
}

// handleCreateCredential handles `POST /v1/credentials`.
//
// Purpose: Registers a bank credential that several connections can share.
// Inputs: w, r (CreateBankCredentialRequest JSON).
// Outputs: HTTP 201 credential JSON, or HTTP 400 / 404 / 409.
func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request) {
	var req engine.CreateBankCredentialRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rec, err := s.engine.CreateBankCredential(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

// handleGetCredential handles `GET /v1/credentials/{name}`.
//
// Purpose: Returns one credential, its connections, ACTIVE versions, open transitions and effective grace windows.
// Inputs: w, r.
// Outputs: HTTP 200 BankCredentialDetail JSON, or HTTP 404.
func (s *Server) handleGetCredential(w http.ResponseWriter, r *http.Request) {
	d, err := s.engine.GetBankCredential(r.Context(), r.PathValue("name"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// GracePolicyHTTPRequest sets one environment's grace override; null or absent graceHours follows the default.
type GracePolicyHTTPRequest struct {
	GraceHours *int   `json:"graceHours"`
	Actor      string `json:"actor,omitempty"`
}

// handleGracePolicy handles `PUT /v1/credentials/{name}/env/{environment}/grace-policy`.
//
// Purpose: Per-integration override of the default rotation grace window.
// Inputs: w, r (GracePolicyHTTPRequest JSON).
// Outputs: HTTP 200 updated credential JSON, or error.
func (s *Server) handleGracePolicy(w http.ResponseWriter, r *http.Request) {
	var req GracePolicyHTTPRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rec, err := s.engine.SetCredentialGracePolicy(r.Context(), r.PathValue("name"), r.PathValue("environment"), req.GraceHours, actorOf(r, req.Actor))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// handleListVersions handles `GET /v1/credentials/{name}/env/{environment}/versions`.
//
// Purpose: Returns the version history of a credential environment, newest first.
// Inputs: w, r.
// Outputs: HTTP 200 JSON object with versions.
func (s *Server) handleListVersions(w http.ResponseWriter, r *http.Request) {
	list, err := s.engine.ListCredentialVersions(r.Context(), r.PathValue("name"), r.PathValue("environment"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": list})
}

// handleCredentialUsage handles `GET /v1/credentials/{name}/env/{environment}/usage?windowHours=6`.
//
// Purpose: Counts runtime calls per live version so an operator can see whether the old one is still used.
// Inputs: w, r (optional windowHours query, 1..720).
// Outputs: HTTP 200 CredentialUsageReport JSON, or error.
func (s *Server) handleCredentialUsage(w http.ResponseWriter, r *http.Request) {
	hours := 6
	if raw := r.URL.Query().Get("windowHours"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 720 {
			writeError(w, engine.ErrInvalidRequest)
			return
		}
		hours = n
	}
	rep, err := s.engine.CredentialUsage(r.Context(), r.PathValue("name"), r.PathValue("environment"), time.Duration(hours)*time.Hour)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleRetireVersion handles `POST /v1/credentials/{name}/env/{environment}/versions/{version}/retire`.
//
// Purpose: Ends a VERIFY_ONLY grace window now; old material is rejected immediately.
// Inputs: w, r (RetireVersionRequest JSON with a reason).
// Outputs: HTTP 200 retired version JSON, or HTTP 400 / 404 / 409.
func (s *Server) handleRetireVersion(w http.ResponseWriter, r *http.Request) {
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil {
		writeError(w, engine.ErrInvalidRequest)
		return
	}
	var req engine.RetireVersionRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, req.Actor)
	v, err := s.engine.RetireCredentialVersion(r.Context(), r.PathValue("name"), r.PathValue("environment"), version, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleExtendVersion handles `POST /v1/credentials/{name}/env/{environment}/versions/{version}/extend`.
//
// Purpose: Moves a VERIFY_ONLY grace deadline later, at most 30 days after the rotation.
// Inputs: w, r (ExtendVersionRequest JSON).
// Outputs: HTTP 200 updated version JSON, or HTTP 400 / 404 / 409.
func (s *Server) handleExtendVersion(w http.ResponseWriter, r *http.Request) {
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil {
		writeError(w, engine.ErrInvalidRequest)
		return
	}
	var req engine.ExtendVersionRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, req.Actor)
	v, err := s.engine.ExtendCredentialVersion(r.Context(), r.PathValue("name"), r.PathValue("environment"), version, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleConnectionEnvActive builds the handler for `POST /v1/connections/{alias}/env/{environment}/activate|deactivate`.
//
// Purpose: Production is turned on per service once the bank approves it; Sandbox can also be switched off.
// Inputs: active (true for activate).
// Outputs: http.HandlerFunc returning the updated connection.
func (s *Server) handleConnectionEnvActive(active bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := s.engine.SetConnectionEnvironmentActive(r.Context(), r.PathValue("alias"), r.PathValue("environment"), active, r.Header.Get("X-Actor"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, conn)
	}
}

// handleConnectionBaseURL handles `PUT /v1/connections/{alias}/env/{environment}/base-url`.
//
// Purpose: Overrides (or clears, with "") the partner base URL one connection uses.
// Inputs: w, r (JSON {"baseUrl": "..."}).
// Outputs: HTTP 200 updated connection, or error.
func (s *Server) handleConnectionBaseURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BaseURL string `json:"baseUrl"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	conn, err := s.engine.SetConnectionBaseURL(r.Context(), r.PathValue("alias"), r.PathValue("environment"), req.BaseURL)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, conn)
}

// actorOf picks the audit actor from the request body or the X-Actor header.
//
// Purpose: Attributes admin changes in the audit log.
// Inputs: r, bodyActor.
// Outputs: Trimmed actor, possibly empty.
func actorOf(r *http.Request, bodyActor string) string {
	return strings.TrimSpace(cmp.Or(bodyActor, r.Header.Get("X-Actor")))
}

// handlePauseConnection handles `POST /v1/connections/{alias}/pause`.
//
// Purpose: Freezes a bank connection immediately in fail-closed emergency mode.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 status JSON, or HTTP 404.
func (s *Server) handlePauseConnection(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.SetConnectionPaused(r.Context(), r.PathValue("alias"), true, r.Header.Get("X-Actor")); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "PAUSED"})
}

// handleResumeConnection handles `POST /v1/connections/{alias}/resume`.
//
// Purpose: Unfreezes a previously paused bank connection.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 status JSON, or HTTP 404.
func (s *Server) handleResumeConnection(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.SetConnectionPaused(r.Context(), r.PathValue("alias"), false, r.Header.Get("X-Actor")); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ACTIVE"})
}

// handleListAppKeys handles `GET /v1/app-keys`.
//
// Purpose: Lists Scoped App API Key prefixes and scopes (`0` plaintext secrets).
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 JSON list.
func (s *Server) handleListAppKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.engine.ListAppAPIKeys(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"appKeys": keys})
}

// handleIssueAppKey handles `POST /v1/app-keys`.
//
// Purpose: Issues a one-time `snap_test_...` or `snap_live_...` Scoped App API Key before SHA-256 hashing.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 201 IssuedAppAPIKeyResult JSON.
func (s *Server) handleIssueAppKey(w http.ResponseWriter, r *http.Request) {
	var req engine.IssueAppAPIKeyRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Actor = actorOf(r, "")
	res, err := s.engine.IssueAppAPIKey(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// handleRevokeAppKey handles `DELETE /v1/app-keys/{id}`.
//
// Purpose: Immediately revokes a Scoped App API Key in fail-closed mode.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 JSON confirmation, or HTTP 404.
func (s *Server) handleRevokeAppKey(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.RevokeAppAPIKey(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "REVOKED"})
}

// handleListActivityLogs handles `GET /v1/activity-logs`.
//
// Purpose: Returns recent redacted (`0 SECRET LOGGED`) activity logs and mismatch diagnosis hints.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: HTTP 200 JSON list.
func (s *Server) handleListActivityLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.engine.ListActivityLogs(r.Context(), r.URL.Query().Get("connection"), limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": logs})
}

// readBoundedBody reads an HTTP request body up to maxHTTPJSONBytes.
//
// Purpose: Guards HTTP handlers against unbounded memory exhaustion attacks (`NFR-11`).
// Inputs: r (*http.Request).
// Outputs: Raw body []byte, or wrapped engine.ErrInvalidRequest if oversized or unreadable.
func readBoundedBody(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	limited := io.LimitReader(r.Body, maxHTTPJSONBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.Join(engine.ErrInvalidRequest, err)
	}
	if len(raw) > maxHTTPJSONBytes {
		return nil, errors.Join(engine.ErrInvalidRequest, errors.New("http payload exceeds size limit"))
	}
	return raw, nil
}

// decodeJSONBody decodes a bounded JSON request payload into dst using Go 1.27 encoding/json/v2.
//
// Purpose: Parses incoming REST JSON bodies strictly and maps malformed JSON to HTTP 400 INVALID_REQUEST.
// Inputs: r (*http.Request), dst (pointer to target struct).
// Outputs: nil on success, or wrapped engine.ErrInvalidRequest.
func decodeJSONBody(r *http.Request, dst any) error {
	raw, err := readBoundedBody(r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.Join(engine.ErrInvalidRequest, err)
	}
	return nil
}

// writeJSON serializes payload as UTF-8 JSON with the given HTTP status code.
//
// Purpose: Standardizes JSON response headers and encoding across all REST endpoints.
// Inputs: w (http.ResponseWriter), status (HTTP status code), payload (serializable value).
// Outputs: Writes HTTP headers and JSON bytes to w.
func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// extractClientIP extracts the normalized caller IP from X-Forwarded-For or RemoteAddr.
//
// Purpose: Supplies network origin metadata to Engine runtime hooks without trusting malformed addresses.
// Inputs: r (*http.Request).
// Outputs: Normalized client IP string, or empty string.
func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		return strings.TrimSpace(first)
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// writeError maps Engine domain errors and HTTPStatusCoder errors to PRD §9.3 HTTP status codes and ErrorBody responses.
//
// Purpose: Ensures consistent, non-enumerating error semantics across all REST endpoints.
// Inputs: w (http.ResponseWriter), err (domain error).
// Outputs: Writes structured JSON ErrorBody response.
func writeError(w http.ResponseWriter, err error) {
	if coded, ok := errors.AsType[HTTPStatusCoder](err); ok {
		writeJSON(w, coded.HTTPStatus(), ErrorBody{Code: coded.ErrorCode(), Message: coded.Error()})
		return
	}
	switch {
	case errors.Is(err, engine.ErrInvalidRequest):
		writeJSON(w, http.StatusBadRequest, ErrorBody{Code: "INVALID_REQUEST", Message: err.Error()})
	case errors.Is(err, engine.ErrUnauthenticated):
		writeJSON(w, http.StatusUnauthorized, ErrorBody{Code: "UNAUTHENTICATED", Message: "missing, invalid, or revoked credentials"})
	case errors.Is(err, engine.ErrScopeDenied):
		writeJSON(w, http.StatusForbidden, ErrorBody{Code: "SCOPE_DENIED", Message: err.Error()})
	case errors.Is(err, engine.ErrNotAvailable):
		writeJSON(w, http.StatusNotFound, ErrorBody{Code: "NOT_AVAILABLE", Message: err.Error()})
	case errors.Is(err, engine.ErrKeyNotActive):
		writeJSON(w, http.StatusConflict, ErrorBody{Code: "KEY_NOT_ACTIVE", Message: err.Error()})
	case errors.Is(err, engine.ErrConflict):
		writeJSON(w, http.StatusConflict, ErrorBody{Code: "ROTATION_CONFLICT", Message: err.Error()})
	case errors.Is(err, engine.ErrEscrowDisabled):
		writeJSON(w, http.StatusConflict, ErrorBody{Code: "ESCROW_DISABLED", Message: "escrow needs SNAP_ESCROW_KEK and SNAP_BUNDLE_SIGNING_KEY"})
	default:
		writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Code: "PROVIDER_UNAVAILABLE", Message: "internal provider or storage error"})
	}
}

// handleCredentials serves first issuance and public metadata.
//
// Purpose: Require configured admin authentication and prevent response caching.
// Inputs: Authenticated request with credential name and environment, plus POST generation options.
// Outputs: HTTP 201 once, public HTTP 200 metadata or a sanitized error.
func (s *Server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.adminToken == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeError(w, engine.ErrUnauthenticated)
		return
	}
	name, env := r.PathValue("name"), r.PathValue("environment")
	if r.Method != http.MethodPost {
		meta, err := s.engine.CredentialMetadata(r.Context(), name, env)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, meta)
		return
	}
	raw, err := readBoundedBody(r)
	var req engine.GenerateCredentialsRequest
	if err != nil || json.Unmarshal(raw, &req, json.RejectUnknownMembers(true)) != nil {
		writeError(w, engine.ErrInvalidRequest)
		return
	}
	result, err := s.engine.GenerateCredentials(r.Context(), name, env, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}
