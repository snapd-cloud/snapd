package httpapi_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/internal/cli"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/httpapi"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/sdk"
	"github.com/snapd-cloud/snapd/pkg/store"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var httpPGConnString string

// TestMain starts a PostgreSQL 17 Testcontainer for all HTTP transport and SDK integration tests.
//
// Purpose: Verifies every REST endpoint against real PostgreSQL and LocalVault KMS envelopes.
// Inputs: m (*testing.M) Go test runner.
// Outputs: Terminates container and exits with test suite status.
func TestMain(m *testing.M) {
	ctx := context.Background()
	pgContainer, err := tcpostgres.Run(
		ctx,
		"postgres:17-alpine",
		tcpostgres.WithDatabase("snapd_http_test"),
		tcpostgres.WithUsername("snapd"),
		tcpostgres.WithPassword("snapd_secret"),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		panic("failed to start postgres testcontainer: " + err.Error())
	}
	connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = pgContainer.Terminate(ctx)
		panic("failed to get postgres connection string: " + err.Error())
	}
	httpPGConnString = connStr

	code := m.Run()
	_ = pgContainer.Terminate(ctx)
	os.Exit(code)
}

// newTestHTTPServer boots an httptest.Server wired to a freshly migrated Testcontainers PostgreSQL Engine.
//
// Purpose: Reusable end-to-end HTTP test fixture supporting admin token and bundled preset sync.
// Inputs: t (*testing.T), adminToken (optional Bearer admin token).
// Outputs: *httptest.Server automatically closed on test completion.
func newTestHTTPServer(t *testing.T, adminToken string) *httptest.Server {
	t.Helper()
	return newTestHTTPServerWith(t, adminToken, nil)
}

// newTestHTTPServerWith is newTestHTTPServer with a hook to adjust the engine configuration.
//
// Purpose: Lets escrow tests enable SNAP_ESCROW_KEK and a bundle signer on the same clean database setup.
// Inputs: t, adminToken, configure (optional, may be nil).
// Outputs: Running httptest.Server.
func newTestHTTPServerWith(t *testing.T, adminToken string, configure func(*engine.Config)) *httptest.Server {
	t.Helper()
	ctx := t.Context()

	st, err := store.NewPostgresStore(ctx, httpPGConnString)
	if err != nil {
		t.Fatalf("NewPostgresStore failed: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}
	if err := st.ResetForTests(ctx); err != nil {
		t.Fatalf("ResetForTests failed: %v", err)
	}

	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-http", hex.EncodeToString(bytes.Repeat([]byte{0x91}, 32)))
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv failed: %v", err)
	}

	tmpBanksDir := t.TempDir()
	cat := preset.NewCatalog(tmpBanksDir)
	if _, err := preset.SeedDefaultPresets(cat); err != nil {
		t.Fatalf("SeedDefaultPresets failed: %v", err)
	}
	nobu24Raw, err := os.ReadFile(filepath.Join("..", "..", "presets", "banks", "nobu", "emoney-inquiry", "2.4.0.yaml"))
	if err != nil {
		t.Fatalf("ReadFile nobu 2.4.0 failed: %v", err)
	}
	nobu24, err := preset.ParseYAML(nobu24Raw)
	if err != nil {
		t.Fatalf("ParseYAML nobu 2.4.0 failed: %v", err)
	}
	if _, err := cat.Add(nobu24); err != nil {
		t.Fatalf("cat.Add nobu 2.4.0 failed: %v", err)
	}
	cfg := engine.Config{Store: st, Vault: vault, Catalog: cat}
	if configure != nil {
		configure(&cfg)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatalf("SyncCatalogToStore failed: %v", err)
	}

	srv := httptest.NewServer(httpapi.NewServer(eng, adminToken))
	t.Cleanup(srv.Close)
	return srv
}

// doHTTP executes an HTTP request against the test server with optional Bearer auth and content-type headers.
//
// Purpose: Simplifies REST endpoint assertions across YAML and JSON request payloads.
// Inputs: t (*testing.T), method, url, bearerToken, contentType, body ([]byte).
// Outputs: (statusCode int, respBytes []byte, respHeader http.Header).
func doHTTP(t *testing.T, method, url, bearerToken, contentType string, body []byte) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequestWithContext failed: %v", err)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	return resp.StatusCode, raw, resp.Header
}

// TestHTTPAPIAdminPresetsConnectionsAndSDK exercises every REST route including YAML preset contributions and SDK calls.
//
// Purpose: Proves full HTTP API compliance across preset CRUD, admin auth, onboarding, rotation, pause, and Go SDK.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestHTTPAPIAdminPresetsConnectionsAndSDK(t *testing.T) {
	const adminTok = "adm_secret_token_123"
	srv := newTestHTTPServer(t, adminTok)

	// 1. Healthz is public, so it says nothing about the database, the key vault or the master key.
	code, body, _ := doHTTP(t, http.MethodGet, srv.URL+"/healthz", "", "", nil)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("GET /healthz must return only the status: code=%d body=%s", code, body)
	}
	code, body, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/health", "", "", nil)
	if code != http.StatusUnauthorized || strings.Contains(string(body), "local-vault") {
		t.Fatalf("GET /v1/health without the admin token: code=%d body=%s", code, body)
	}
	code, body, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/health", adminTok, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"database":"connected"`) || !strings.Contains(string(body), `"provider":"local-vault"`) {
		t.Fatalf("GET /v1/health with the admin token: code=%d body=%s", code, body)
	}

	// 2. Public preset catalog discovery & YAML export.
	code, body, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/presets?slug=bca", "", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"qris-mpm"`) {
		t.Fatalf("GET /v1/presets?slug=bca failed: code=%d body=%s", code, body)
	}

	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/presets/bca/qris-mpm/2.0.0", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/presets/bca/qris-mpm/2.0.0 expected 200, got %d", code)
	}
	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/presets/bca/qris-mpm/9.9.9", "", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("GET missing preset expected 404, got %d", code)
	}

	code, yamlOut, hdr := doHTTP(t, http.MethodGet, srv.URL+"/v1/presets/nobu/emoney-inquiry/2.4.0/export", "", "", nil)
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "yaml") || !strings.Contains(string(yamlOut), "apiVersion: snapd.cloud/v1") {
		t.Fatalf("GET /export failed: code=%d ct=%s", code, hdr.Get("Content-Type"))
	}

	// 3. Admin auth guard must reject unauthenticated POST /v1/presets!
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/presets", "wrong-token", "application/json", []byte(`{}`))
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong admin token, got %d", code)
	}

	// 4. Contribute a new preset via YAML (`application/x-yaml`) AND edit it via PUT!
	newPreset, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Permata Tbk",
		Slug:          "permata",
		PaymentMethod: "virtual-account",
		Version:       "1.0.0",
		Description:   "Permata SNAP Virtual Account v1.0.0",
		Status:        preset.StatusCommunityContributed,
		LatestChanges: "Contributed Permata VA v1.0.0",
		Source: preset.SourceInfo{
			Type:  preset.SourceWebDocumentation,
			Title: "Permata API Docs",
			URL:   "https://developer.permatabank.com/snap",
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset permata failed: %v", err)
	}
	newPresetYAML, _ := preset.MarshalYAML(newPreset)
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/presets", adminTok, "application/x-yaml", newPresetYAML)
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/presets YAML expected 201, got %d", code)
	}

	// Duplicate contribution returns 409.
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/presets", adminTok, "application/x-yaml", newPresetYAML)
	if code != http.StatusConflict {
		t.Fatalf("duplicate POST /v1/presets expected 409, got %d", code)
	}

	// Edit contribution via PUT -> promote to snapd_verified!
	editBody := []byte(`{"status":"snapd_verified","latestChanges":"Verified by maintainers","author":"@admin"}`)
	code, editedResp, _ := doHTTP(t, http.MethodPut, srv.URL+"/v1/presets/permata/virtual-account/1.0.0", adminTok, "application/json", editBody)
	if code != http.StatusOK || !strings.Contains(string(editedResp), `"snapd_verified"`) {
		t.Fatalf("PUT /v1/presets edit failed: code=%d body=%s", code, editedResp)
	}

	// 5. Create Connection, Configure Sandbox, Export Public Key (.pem & .zip), Rotate, Issue App Key, and test Go SDK!
	createConnJSON := []byte(`{"alias":"nobu-qris","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5"}`)
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/connections", adminTok, "application/json", createConnJSON)
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/connections expected 201, got %d", code)
	}
	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/connections", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/connections expected 200, got %d", code)
	}

	cfgEnvJSON := []byte(`{
		"outboundBaseUrl":"https://sandbox-api.nobubank.com",
		"outboundClientKey":"nobu-client-sbx",
		"outboundPartnerId":"partner-0071",
		"outboundClientSecret":"9ef0539f-b84a-4dad-98ef-bb5686006fe9",
		"inboundClientKey":"pjp-inbound-sbx",
		"inboundCallbackSecret":"11111111-2222-3333-4444-555555555555",
		"generateOutboundRsa":true
	}`)
	code, _, _ = doHTTP(t, http.MethodPut, srv.URL+"/v1/credentials/nobu-qris/env/sandbox", adminTok, "application/json", cfgEnvJSON)
	if code != http.StatusOK {
		t.Fatalf("PUT configure sandbox expected 200, got %d", code)
	}

	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/credentials/nobu-qris/env/sandbox/public-key", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET public-key json expected 200, got %d", code)
	}
	code, zipBody, zipHdr := doHTTP(t, http.MethodGet, srv.URL+"/v1/credentials/nobu-qris/env/sandbox/public-key?format=zip", adminTok, "", nil)
	if code != http.StatusOK || zipHdr.Get("Content-Type") != "application/zip" || len(zipBody) == 0 {
		t.Fatalf("GET public-key zip failed: code=%d", code)
	}

	rotJSON := []byte(`{"outboundClientSecret":"22222222-3333-4444-5555-666666666666"}`)
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/credentials/nobu-qris/env/sandbox/rotate", adminTok, "application/json", rotJSON)
	if code != http.StatusOK {
		t.Fatalf("POST rotate expected 200, got %d", code)
	}

	// Issue App API Key via POST /v1/app-keys.
	code, keyRespBytes, _ := doHTTP(t, http.MethodPost, srv.URL+"/v1/app-keys", adminTok, "application/json", []byte(`{
		"name":"checkout-svc",
		"environment":"sandbox",
		"allowedConnections":["nobu-qris"]
	}`))
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/app-keys expected 201, got %d body=%s", code, keyRespBytes)
	}
	var issued engine.IssuedAppAPIKeyResult
	if err := json.Unmarshal(keyRespBytes, &issued); err != nil {
		t.Fatalf("unmarshal IssuedAppAPIKeyResult failed: %v", err)
	}

	// Exercise public Go SDK against live HTTP server!
	sdkClient, err := sdk.NewClient(sdk.Config{
		BaseURL: srv.URL,
		APIKey:  issued.PlaintextKey,
	})
	if err != nil {
		t.Fatalf("sdk.NewClient failed: %v", err)
	}

	tokenRequest := sdk.SignOutboundInput{Path: "/v2.0/access-token/b2b/"}
	token, err := sdkClient.SignOutbound(t.Context(), "nobu-qris", tokenRequest)
	if err != nil || token.Algorithm != "RSA_SHA256_PKCS1_V15" || token.Headers["X-SIGNATURE"] == "" || token.Headers["X-CLIENT-KEY"] == "" {
		t.Fatalf("B2B signing failed, err=%v", err)
	}
	for _, invalid := range []sdk.SignOutboundInput{
		{Method: "GET", Path: tokenRequest.Path},
		{Path: "/v2.0/access-token/b2b"},
		{Path: tokenRequest.Path, AccessToken: "unexpected"},
		{Path: tokenRequest.Path, Body: "{}"},
		{Path: tokenRequest.Path, Headers: map[string]string{"X-CLIENT-KEY": "override"}},
		{},
	} {
		if _, err := sdkClient.SignOutbound(t.Context(), "nobu-qris", invalid); err == nil {
			t.Fatal("accepted invalid outbound request")
		}
	}

	svcSigned, err := sdkClient.SignOutbound(t.Context(), "nobu-qris", sdk.SignOutboundInput{
		Method:      "POST",
		Path:        "/v1.2/qr/qr-mpm-generate/",
		AccessToken: "tok-123",
		Body:        `{"amount":{"value":"50000.00","currency":"IDR"}}`,
	})
	if err != nil || svcSigned.URL != "https://sandbox-api.nobubank.com/v1.2/qr/qr-mpm-generate/" {
		t.Fatalf("sdkClient.SignOutbound failed: %+v err=%v", svcSigned, err)
	}

	verOut, err := sdkClient.VerifyInbound(t.Context(), "nobu-qris", sdk.VerifyInboundInput{
		Method:  "POST",
		Path:    "/v1.0/qr/qr-mpm-notify",
		Headers: map[string]string{"X-TIMESTAMP": "2026-12-19T12:00:00+07:00"},
	})
	if err != nil || verOut.Valid || verOut.ReasonCode == "" {
		t.Fatalf("sdkClient.VerifyInbound expected valid=false with reasonCode, got %+v err=%v", verOut, err)
	}

	// Pause, verify 409 via SDK, then Resume!
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/connections/nobu-qris/pause", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("POST pause expected 200, got %d", code)
	}
	if _, err := sdkClient.SignOutbound(t.Context(), "nobu-qris", tokenRequest); err == nil {
		t.Fatal("expected SDK error while connection is PAUSED")
	}
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/connections/nobu-qris/resume", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("POST resume expected 200, got %d", code)
	}

	// List keys, list activity logs, revoke key!
	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/app-keys", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/app-keys expected 200, got %d", code)
	}
	code, _, _ = doHTTP(t, http.MethodGet, srv.URL+"/v1/activity-logs?limit=10", adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/activity-logs expected 200, got %d", code)
	}
	code, _, _ = doHTTP(t, http.MethodDelete, srv.URL+"/v1/app-keys/"+issued.Record.ID, adminTok, "", nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE /v1/app-keys expected 200, got %d", code)
	}

	// The retired token route must not reach a signing handler.
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/b2b-token", issued.PlaintextKey, "application/json", []byte(`{bad`))
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for retired signing route, got %d", code)
	}
}

// TestHTTPAPIErrorMappingsAndEdgePayloads exercises HTTP 400/403/404/409/503 error responses across all endpoints.
//
// Purpose: Drives internal/transport/httpapi coverage above 90% by testing malformed payloads, oversized bodies, and error codes.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestHTTPAPIErrorMappingsAndEdgePayloads(t *testing.T) {
	const adminTok = "adm_edge_tok"
	srv := newTestHTTPServer(t, adminTok)

	// Malformed JSON or domain errors across every POST/PUT/DELETE/GET handler.
	badJSON := []byte(`{broken`)

	routes400 := []struct {
		method string
		path   string
		ct     string
		body   []byte
	}{
		{http.MethodPost, "/v1/sign/outbound", "application/json", badJSON},
		{http.MethodPost, "/v1/verify/inbound", "application/json", badJSON},
		{http.MethodPost, "/v1/presets", "application/json", badJSON},
		{http.MethodPost, "/v1/presets", "application/x-yaml", []byte("apiVersion: snapd.cloud/v1\nunknown: 1\n")},
		{http.MethodPut, "/v1/presets/bca/qris-mpm/1.0.0", "application/json", badJSON},
		{http.MethodPut, "/v1/presets/bca/qris-mpm/1.0.0", "application/json", []byte(`{}`)},
		{http.MethodPost, "/v1/connections", "application/json", badJSON},
		{http.MethodPost, "/v1/connections", "application/json", []byte(`{}`)},
		{http.MethodPut, "/v1/credentials/missing/env/badenv", "application/json", badJSON},
		{http.MethodPut, "/v1/credentials/missing/env/badenv", "application/json", []byte(`{}`)},
		{http.MethodPost, "/v1/credentials/missing/env/badenv/rotate", "application/json", badJSON},
		{http.MethodPost, "/v1/credentials/missing/env/badenv/rotate", "application/json", []byte(`{}`)},
		{http.MethodPost, "/v1/app-keys", "application/json", badJSON},
		{http.MethodPost, "/v1/app-keys", "application/json", []byte(`{}`)},
	}
	for _, tc := range routes400 {
		code, _, _ := doHTTP(t, tc.method, srv.URL+tc.path, adminTok, tc.ct, tc.body)
		if code != http.StatusBadRequest {
			t.Fatalf("%s %s expected 400, got %d", tc.method, tc.path, code)
		}
	}

	// Oversized HTTP body (>512 KiB) must return 400 INVALID_REQUEST.
	huge := bytes.Repeat([]byte("a"), 600*1024)
	code, _, _ := doHTTP(t, http.MethodPost, srv.URL+"/v1/presets", adminTok, "application/json", huge)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized HTTP body, got %d", code)
	}

	// JSON preset contribution success path (in addition to YAML contribution tested earlier).
	jsonPreset, _ := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Danamon",
		Slug:          "danamon",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Danamon QRIS v1.0.0",
		LatestChanges: "Initial",
		Source:        preset.SourceInfo{Type: preset.SourceOfficialSandboxUAT, Title: "Danamon Sandbox"},
	})
	rawJSONPreset, _ := json.Marshal(jsonPreset)
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/presets", adminTok, "application/json", rawJSONPreset)
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/presets JSON expected 201, got %d", code)
	}

	// 404 NOT_AVAILABLE paths across export, public-key, pause, resume, and delete app-key.
	notFoundRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/presets/missing/qris/1.0/export"},
		{http.MethodGet, "/v1/credentials/missing/env/sandbox/public-key"},
		{http.MethodGet, "/v1/credentials/missing"},
		{http.MethodPost, "/v1/connections/missing/pause"},
		{http.MethodPost, "/v1/connections/missing/resume"},
		{http.MethodDelete, "/v1/app-keys/00000000-0000-0000-0000-000000000000"},
	}
	for _, tc := range notFoundRoutes {
		code, _, _ := doHTTP(t, tc.method, srv.URL+tc.path, adminTok, "", nil)
		if code != http.StatusNotFound {
			t.Fatalf("%s %s expected 404, got %d", tc.method, tc.path, code)
		}
	}

	// 401 & 403 runtime SignOutbound / VerifyInbound error mappings.
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/outbound", "bad-key", "application/json", []byte(`{"connection":"x"}`))
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on SignOutbound bad key, got %d", code)
	}
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/verify/inbound", "bad-key", "application/json", []byte(`{"connection":"x"}`))
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on VerifyInbound bad key, got %d", code)
	}

	// Scope denied (403) check via scoped app key.
	_, keyBytes, _ := doHTTP(t, http.MethodPost, srv.URL+"/v1/app-keys", adminTok, "application/json", []byte(`{
		"name":"scoped-only",
		"environment":"sandbox",
		"allowedConnections":["only-this-conn"]
	}`))
	var scoped engine.IssuedAppAPIKeyResult
	_ = json.Unmarshal(keyBytes, &scoped)
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/outbound", scoped.PlaintextKey, "application/json", []byte(`{"connection":"forbidden-conn"}`))
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 SCOPE_DENIED, got %d", code)
	}

	// Unhealthy DB triggers 503 PROVIDER_UNAVAILABLE on /healthz and writeError default branch.
	closedStore, err := store.NewPostgresStore(t.Context(), httpPGConnString)
	if err != nil {
		t.Fatalf("NewPostgresStore failed: %v", err)
	}
	closedStore.Close()
	vault, _ := provider.NewLocalVaultFromEnv("local-vault", "k", hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)))
	unhealthyEng, _ := engine.New(engine.Config{Store: closedStore, Vault: vault})
	unhealthySrv := httptest.NewServer(httpapi.NewServer(unhealthyEng, ""))
	t.Cleanup(unhealthySrv.Close)

	code, body, _ := doHTTP(t, http.MethodGet, unhealthySrv.URL+"/healthz", "", "", nil)
	if code != http.StatusServiceUnavailable || !strings.Contains(string(body), `"PROVIDER_UNAVAILABLE"`) || strings.Contains(string(body), "database") {
		t.Fatalf("expected 503 from /healthz without the cause when DB pool is closed, got %d %s", code, body)
	}
	code, body, _ = doHTTP(t, http.MethodGet, unhealthySrv.URL+"/v1/health", "", "", nil)
	if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "database unhealthy") {
		t.Fatalf("expected 503 from /v1/health naming the cause, got %d %s", code, body)
	}
	code, _, _ = doHTTP(t, http.MethodGet, unhealthySrv.URL+"/v1/presets", "", "", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from /v1/presets when DB pool is closed, got %d", code)
	}
}

type stubCodedErr struct {
	status int
	code   string
	msg    string
}

// Error returns the human-readable error message for stubCodedErr.
//
// Purpose: Satisfies the standard Go error interface for HTTPStatusCoder testing.
// Inputs: None.
// Outputs: Error message string.
func (e stubCodedErr) Error() string { return e.msg }

// HTTPStatus returns the HTTP status code associated with stubCodedErr.
//
// Purpose: Satisfies httpapi.HTTPStatusCoder in unit tests.
// Inputs: None.
// Outputs: HTTP status integer.
func (e stubCodedErr) HTTPStatus() int { return e.status }

// ErrorCode returns the machine-readable error code associated with stubCodedErr.
//
// Purpose: Satisfies httpapi.HTTPStatusCoder in unit tests.
// Inputs: None.
// Outputs: Error code string.
func (e stubCodedErr) ErrorCode() string { return e.code }

type stubRuntimeHook struct {
	blockedIP           string
	recorded            int
	authorizedOperation string
}

// AuthorizeRuntime rejects requests originating from blockedIP using a custom HTTPStatusCoder error.
//
// Purpose: Verifies Engine.RuntimeHook pre-execution policy gating and httpapi.HTTPStatusCoder mapping.
// Inputs: ctx (context.Context), call (engine.RuntimeCallContext).
// Outputs: nil if allowed, or stubCodedErr when call.CallerIP matches blockedIP.
func (h *stubRuntimeHook) AuthorizeRuntime(_ context.Context, call engine.RuntimeCallContext) error {
	h.authorizedOperation = call.Operation
	if h.blockedIP != "" && call.CallerIP == h.blockedIP {
		return stubCodedErr{status: http.StatusForbidden, code: "IP_NOT_ALLOWED", msg: "caller ip blocked"}
	}
	return nil
}

// RecordRuntime increments the recorded counter for completed runtime operations.
//
// Purpose: Verifies Engine.RuntimeHook post-execution telemetry notifications.
// Inputs: ctx (context.Context), call (engine.RuntimeCallContext), requestID (string), succeeded (bool).
// Outputs: None (mutates h.recorded).
func (h *stubRuntimeHook) RecordRuntime(_ context.Context, _ engine.RuntimeCallContext, _ string, _ bool) {
	h.recorded++
}

// TestMultiTenantIsolationAndRuntimeHook verifies per-tenant SQL & envelope isolation plus RuntimeHook / HTTPStatusCoder wiring.
//
// Purpose: Ensures two workspaces can share identical connection aliases ("nobu-qris") with zero cross-tenant access and full hook support.
// Inputs: t (*testing.T) test harness.
// Outputs: None (fails test on cross-tenant leak or hook regression).
func TestMultiTenantIsolationAndRuntimeHook(t *testing.T) {
	if store.TenantFromContext(nil) != store.DefaultTenantID || store.TenantFromContext(store.WithTenant(nil, "")) != store.DefaultTenantID {
		t.Fatal("expected nil/empty WithTenant to fallback to DefaultTenantID")
	}
	if engine.CallerIPFromContext(nil) != "" || engine.CallerIPFromContext(engine.WithCallerIP(nil, "1.2.3.4")) != "1.2.3.4" {
		t.Fatal("expected WithCallerIP/CallerIPFromContext roundtrip")
	}
	var nilStore *store.PostgresStore
	if nilStore.Pool() != nil {
		t.Fatal("expected nil (*PostgresStore).Pool() to return nil")
	}

	st, err := store.NewPostgresStore(t.Context(), httpPGConnString)
	if err != nil {
		t.Fatalf("NewPostgresStore failed: %v", err)
	}
	t.Cleanup(st.Close)
	if st.Pool() == nil {
		t.Fatal("expected non-nil store.Pool()")
	}
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}
	if err := st.ResetForTests(t.Context()); err != nil {
		t.Fatalf("ResetForTests failed: %v", err)
	}

	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-1", hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv failed: %v", err)
	}
	hook := &stubRuntimeHook{blockedIP: "203.0.113.99"}
	cat := preset.NewCatalog("../../presets/banks")
	eng, err := engine.New(engine.Config{Store: st, Vault: vault, Catalog: cat, Hook: hook})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}
	if eng.Store() != st || eng.Vault() != vault {
		t.Fatal("expected Engine.Store() and Engine.Vault() getters to match")
	}
	if _, err := eng.SyncCatalogToStore(t.Context()); err != nil {
		t.Fatalf("SyncCatalogToStore failed: %v", err)
	}

	ctxA := store.WithTenant(t.Context(), "tenant-alpha")
	ctxB := store.WithTenant(t.Context(), "tenant-bravo")

	// Both tenants create alias "nobu-qris" independently without collision!
	for _, item := range []struct {
		ctx     context.Context
		baseURL string
		secret  string
	}{
		{ctxA, "https://alpha-sbx.nobubank.com", "9ef0539f-b84a-4dad-98ef-bb5686006fe9"},
		{ctxB, "https://bravo-sbx.nobubank.com", "11111111-2222-3333-4444-555555555555"},
	} {
		if _, err := eng.CreateConnection(item.ctx, engine.CreateConnectionRequest{
			Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5",
		}); err != nil {
			t.Fatalf("CreateConnection failed: %v", err)
		}
		if _, err := eng.ConfigureCredentialEnvironment(item.ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
			OutboundBaseURL:      item.baseURL,
			OutboundClientKey:    "ck-1",
			OutboundPartnerID:    "pid-1",
			OutboundClientSecret: item.secret,
			GenerateOutboundRSA:  true,
		}); err != nil {
			t.Fatalf("ConfigureEnvironment failed: %v", err)
		}
	}

	// Also create a connection ONLY in tenant-bravo ("bca-only-bravo") and confirm tenant-alpha key gets 404 NOT_AVAILABLE.
	if _, err := eng.CreateConnection(ctxB, engine.CreateConnectionRequest{
		Alias: "bca-only-bravo", BankSlug: "bca", PaymentMethod: "qris-mpm", PresetVersion: "2.0.0",
	}); err != nil {
		t.Fatalf("CreateConnection bca-only-bravo failed: %v", err)
	}

	keyA, err := eng.IssueAppAPIKey(ctxA, engine.IssueAppAPIKeyRequest{Name: "alpha-key", Environment: store.EnvSandbox})
	if err != nil {
		t.Fatalf("IssueAppAPIKey alpha failed: %v", err)
	}

	srv := httptest.NewServer(httpapi.NewServer(eng, ""))
	t.Cleanup(srv.Close)

	// 1. Key A resolves tenant-alpha's "nobu-qris" base URL (never tenant-bravo's!) for both outbound legs.
	code, respBytes, _ := doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/outbound", keyA.PlaintextKey, "application/json", []byte(`{"connection":"nobu-qris","path":"/v2.0/access-token/b2b/"}`))
	if hook.authorizedOperation != "OUTBOUND_SIGN_B2B" {
		t.Fatalf("unexpected token operation %q", hook.authorizedOperation)
	}
	if code != http.StatusOK || !strings.Contains(string(respBytes), "alpha-sbx.nobubank.com") {
		t.Fatalf("expected tenant-alpha URL, got code=%d body=%s", code, respBytes)
	}
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/outbound", keyA.PlaintextKey, "application/json", []byte(`{
		"connection":"nobu-qris","method":"POST","path":"/v1.2/qr/qr-mpm-generate/","accessToken":"tok","body":"{}"
	}`))
	if code != http.StatusOK {
		t.Fatalf("expected 200 SignOutbound on tenant-alpha, got %d", code)
	}
	if hook.authorizedOperation != "OUTBOUND_SIGN_SERVICE" {
		t.Fatalf("unexpected service operation %q", hook.authorizedOperation)
	}
	if hook.recorded != 2 {
		t.Fatalf("expected hook.recorded=2, got %d", hook.recorded)
	}

	// 2. Key A attempting to sign tenant-bravo's "bca-only-bravo" fails with 404 NOT_AVAILABLE.
	code, _, _ = doHTTP(t, http.MethodPost, srv.URL+"/v1/sign/outbound", keyA.PlaintextKey, "application/json", []byte(`{"connection":"bca-only-bravo","path":"/v2.0/access-token/b2b/"}`))
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant isolation, got %d", code)
	}

	// 3. Blocked X-Forwarded-For IP triggers 403 IP_NOT_ALLOWED via HTTPStatusCoder!
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/sign/outbound", strings.NewReader(`{"connection":"missing","path":"/v2.0/access-token/b2b/"}`))
	req.Header.Set("Authorization", "Bearer "+keyA.PlaintextKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.99, 10.0.0.1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http Do failed: %v", err)
	}
	rawBlocked, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(rawBlocked), "IP_NOT_ALLOWED") {
		t.Fatalf("expected 403 IP_NOT_ALLOWED, got %d body=%s", res.StatusCode, rawBlocked)
	}
}

// TestCredentialExchange exercises first issuance before bank configuration.
//
// Purpose: Verify admin isolation, atomic issuance, safe retries and no secret readback.
// Inputs: A fresh PostgreSQL-backed server and the bundled Nobu snapshot.
// Outputs: Fails on a contract or confidentiality regression.
func TestCredentialExchange(t *testing.T) {
	const admin = "admin-test"
	const path = "/v1/credentials/nobu-qris/env/sandbox"
	const generate = "/generate"
	const all = `{"generateClientKey":true,"generateClientSecret":true,"generateOutboundRsa":true}`
	unprotected := newTestHTTPServer(t, "")
	if code, _, _ := doHTTP(t, "POST", unprotected.URL+path+generate, "", "application/json", []byte(all)); code != 401 {
		t.Fatalf("missing admin config: %d", code)
	}
	srv := newTestHTTPServer(t, admin)
	url := srv.URL + path
	if code, _, _ := doHTTP(t, "POST", srv.URL+"/v1/connections", admin, "application/json", []byte(`{"alias":"nobu-qris","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5"}`)); code != 201 {
		t.Fatal(code)
	}
	for _, tt := range []struct {
		token, body string
		want        int
	}{
		{"wrong", all, 401}, {admin, "{}", 400}, {admin, `{"generateClientSecret":true,"secretByteLength":36}`, 400}, {admin, `{"generateOutboundRsa":true,"rsaBits":512}`, 400},
	} {
		if code, _, _ := doHTTP(t, "POST", url+generate, tt.token, "application/json", []byte(tt.body)); code != tt.want {
			t.Fatalf("got %d want %d", code, tt.want)
		}
	}
	code, data, h := doHTTP(t, "POST", url+generate, admin, "application/json", []byte(all))
	var result struct {
		Client string `json:"inboundClientKey"`
		Secret string `json:"inboundClientSecret"`
		PEM    string `json:"publicKeyPem"`
		Once   bool   `json:"secretShownOnce"`
	}
	if code != 201 || h.Get("Cache-Control") != "no-store" || json.Unmarshal(data, &result) != nil || !result.Once || len(result.Secret) != 36 || result.Client == "" || result.Client == result.Secret || !strings.Contains(result.PEM, "BEGIN PUBLIC KEY") {
		t.Fatalf("invalid issuance, HTTP %d", code)
	}
	if code, data, _ := doHTTP(t, "POST", url+generate, admin, "application/json", []byte(all)); code != 409 || bytes.Contains(data, []byte(result.Secret)) {
		t.Fatal("unsafe retry")
	}
	if code, _, _ := doHTTP(t, "PUT", url, admin, "application/json", []byte(`{"outboundBaseUrl":"https://bank.example","outboundClientKey":"bank-id"}`)); code != 200 {
		t.Fatal(code)
	}
	for _, target := range []string{url + "/handoff", url + "/public-key", srv.URL + "/v1/connections", srv.URL + "/v1/activity-logs"} {
		code, data, _ := doHTTP(t, "GET", target, admin, "", nil)
		if code != 200 || bytes.Contains(data, []byte(result.Secret)) || bytes.Contains(data, []byte("inboundClientSecret")) {
			t.Fatalf("unsafe metadata: %s %d", target, code)
		}
		if target == url+"/handoff" && !bytes.Contains(data, []byte(result.Client)) {
			t.Fatal("client key lost")
		}
	}
	prod := strings.Replace(url, "sandbox", "production", 1)
	for _, tt := range []struct {
		body string
		want int
	}{
		{`{"generateClientSecret":true}`, 201}, {all, 409}, {`{"generateClientKey":true,"generateOutboundRsa":true}`, 201},
	} {
		code, data, _ := doHTTP(t, "POST", prod+generate, admin, "application/json", []byte(tt.body))
		if code != tt.want || bytes.Contains(data, []byte(result.Secret)) {
			t.Fatalf("production atomicity: %d", code)
		}
	}
}

// TestCredentialCLIIntegration verifies snapd against the actual transport.
//
// Purpose: Exercise the CLI and HTTP contracts together with one-time secret output.
// Inputs: Sandbox alias, test admin and a real PostgreSQL-backed server.
// Outputs: Fails on unexpected disclosure, status or metadata mismatch.
func TestCredentialCLIIntegration(t *testing.T) {
	const token = "cli-admin"
	srv := newTestHTTPServer(t, token)
	t.Setenv("SNAP_BASE_URL", srv.URL)
	t.Setenv("SNAP_ADMIN_TOKEN", token)
	if code, _, _ := doHTTP(t, "POST", srv.URL+"/v1/connections", token, "application/json", []byte(`{"alias":"demo","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5"}`)); code != 201 {
		t.Fatal(code)
	}
	url := srv.URL + "/v1/credentials/demo/env/sandbox/handoff"
	if code, _, _ := doHTTP(t, "GET", url, token, "", nil); code != 404 {
		t.Fatal(code)
	}
	req, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatal("expected Bearer authentication")
	}
	var out, diag bytes.Buffer
	args := []string{"credentials", "generate", "--credential", "demo", "--env", "sandbox"}
	var result engine.IssuedCredentials
	if cli.Run(args, &out, &diag) != 0 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.InboundClientSecret == "" || result.PublicKeyPEM == "" || result.InboundClientKey == "" {
		t.Fatal("CLI issuance failed")
	}
	out.Reset()
	args[1] = "get"
	if cli.Run(args, &out, &diag) != 0 || diag.Len() != 0 || !strings.Contains(out.String(), result.InboundClientKey) || strings.Contains(out.String(), result.InboundClientSecret) {
		t.Fatal("unsafe CLI metadata")
	}
}

// Purpose: Fail closed when administrative reads are unavailable or the preset is corrupt.
// Inputs: Isolated PostgreSQL fixture with a malformed snapshot and interrupted list requests.
// Outputs: Fails if internal database or parser details are returned.
func TestAdministrativeReadFailures(t *testing.T) {
	srv := newTestHTTPServer(t, "")
	st, err := store.NewPostgresStore(t.Context(), httpPGConnString)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err = st.Pool().Exec(t.Context(), "UPDATE bank_presets SET schema_yaml='[' WHERE slug='nobu' AND payment_method='emoney-inquiry'"); err != nil {
		t.Fatal(err)
	}
	code, body, _ := doHTTP(t, http.MethodGet, srv.URL+"/v1/presets/nobu/emoney-inquiry/2.4.0/export", "", "", nil)
	if code != 503 || !bytes.Contains(body, []byte("PROVIDER_UNAVAILABLE")) || bytes.Contains(body, []byte("yaml:")) {
		t.Errorf("corrupt preset response status %d", code)
	}
	vault, err := provider.NewLocalVaultFromEnv("local-vault", "test", strings.Repeat("33", 32))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{Store: st, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	handler := httpapi.NewServer(eng, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, path := range []string{"/v1/connections", "/v1/app-keys", "/v1/activity-logs", "/v1/presets"} {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 503 || !strings.Contains(rec.Body.String(), "PROVIDER_UNAVAILABLE") {
			t.Errorf("%s returned %d", path, rec.Code)
		}
	}
}
