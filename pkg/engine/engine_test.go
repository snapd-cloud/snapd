package engine_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/diagnosis"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var enginePGConnString string

// TestMain starts an ephemeral PostgreSQL 17 container via Testcontainers for all tests in internal/engine.
//
// Purpose: Runs end-to-end 4-leg SNAP BI handshake and preset contribution tests against real PostgreSQL.
// Inputs: m (*testing.M) Go test runner.
// Outputs: Exits with suite exit status after terminating container.
func TestMain(m *testing.M) {
	ctx := context.Background()
	pgContainer, err := tcpostgres.Run(
		ctx,
		"postgres:17-alpine",
		tcpostgres.WithDatabase("snapd_engine_test"),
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
	enginePGConnString = connStr

	code := m.Run()
	_ = pgContainer.Terminate(ctx)
	os.Exit(code)
}

// setupTestEngine builds a fresh Engine backed by Testcontainers PostgreSQL, LocalVault KMS, and a controllable clock.
//
// Purpose: Provides deterministic time control for 24h rotation grace window and anti-replay timestamp tests.
// Inputs: t (*testing.T), catalogDir (optional preset directory).
// Outputs: (*engine.Engine, pointer to mutable current time.Time).
func setupTestEngine(t *testing.T, catalogDir string) (*engine.Engine, *time.Time) {
	t.Helper()
	ctx := t.Context()

	st, err := store.NewPostgresStore(ctx, enginePGConnString)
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

	kekHex := hex.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-engine-test", kekHex)
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv failed: %v", err)
	}

	var cat *preset.Catalog
	if catalogDir != "" {
		cat = preset.NewCatalog(catalogDir)
	}

	cur := time.Date(2026, 12, 19, 5, 0, 0, 0, time.UTC)
	eng, err := engine.New(engine.Config{
		Store:   st,
		Vault:   vault,
		Catalog: cat,
		Now:     func() time.Time { return cur },
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}
	return eng, &cur
}

// TestFull4LegMutualHandshakeZeroCodeSwitchAndGraceRotation tests all 4 SNAP legs, Sandbox->Prod switch, and 24h rotation.
//
// Purpose: End-to-end TDD proof of Nobu QRIS v1.4.5 4-leg signing/verification, zero-code SNAP_API_KEY switch, and 24h grace overlap.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestFull4LegMutualHandshakeZeroCodeSwitchAndGraceRotation(t *testing.T) {
	bundledDir := filepath.Join("..", "..", "presets", "banks")
	eng, curTime := setupTestEngine(t, bundledDir)
	ctx := t.Context()

	if _, err := engine.New(engine.Config{}); err == nil {
		t.Fatal("expected engine.New to reject missing dependencies")
	}

	health, err := eng.Health(ctx)
	if err != nil || health.Status != "ok" || !health.KMS.Sealed {
		t.Fatalf("Health failed: %+v err=%v", health, err)
	}

	synced, err := eng.SyncCatalogToStore(ctx)
	if err != nil || synced < 8 {
		t.Fatalf("SyncCatalogToStore failed: synced=%d err=%v", synced, err)
	}

	// Create "nobu-qris" connection locked to nobu/qris-mpm@1.4.5.
	conn, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{
		Alias:         "nobu-qris",
		BankSlug:      "nobu",
		PaymentMethod: "qris-mpm",
		PresetVersion: "1.4.5",
	})
	if err != nil || conn.Alias != "nobu-qris" {
		t.Fatalf("CreateConnection failed: %+v err=%v", conn, err)
	}

	// Generate simulated Bank RSA keypair so Bank can call our Leg 3 Inbound B2B Token endpoint!
	bankRSAPriv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair failed: %v", err)
	}
	bankRSAPubPEM, err := snapcrypto.EncodePublicKeyPEM(&bankRSAPriv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}

	sbxOutSecret := "9ef0539f-b84a-4dad-98ef-bb5686006fe9"
	sbxInSecretV1 := "11111111-2222-3333-4444-555555555555"

	// Phase 1 Onboarding: Configure Sandbox ONLY first!
	sbxCfg, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:       "https://sandbox-api.nobubank.com",
		OutboundClientKey:     "nobu-sbx-client-key",
		OutboundPartnerID:     "13b9142986a641dbb924a9e4755ddb30",
		PartnerCode:           "0071",
		OutboundClientSecret:  sbxOutSecret,
		BankPublicKeyPEM:      string(bankRSAPubPEM),
		InboundClientKey:      "pjp-sbx-inbound-client",
		InboundCallbackSecret: sbxInSecretV1,
		GenerateOutboundRSA:   true,
	})
	if err != nil || sbxCfg.OutboundRSAVersion != 1 {
		t.Fatalf("ConfigureEnvironment sandbox failed: %+v err=%v", sbxCfg, err)
	}

	pemStr, fp, zipBytes, err := eng.ExportCredentialPublicKey(ctx, "nobu-qris", store.EnvSandbox)
	if err != nil || pemStr == "" || len(fp) != 64 || len(zipBytes) == 0 {
		t.Fatalf("ExportCredentialPublicKey failed: err=%v", err)
	}

	// Issue snap_test_... and snap_live_... scoped API keys.
	sbxKey, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{
		Name:               "qris-worker-sbx",
		Environment:        store.EnvSandbox,
		AllowedConnections: []string{"nobu-qris"},
	})
	if err != nil || !strings.HasPrefix(sbxKey.PlaintextKey, "snap_test_") {
		t.Fatalf("IssueAppAPIKey sandbox failed: %+v err=%v", sbxKey, err)
	}

	liveKey, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{
		Name:               "qris-worker-live",
		Environment:        store.EnvProduction,
		AllowedConnections: []string{"nobu-qris"},
	})
	if err != nil || !strings.HasPrefix(liveKey.PlaintextKey, "snap_live_") {
		t.Fatalf("IssueAppAPIKey live failed: %+v err=%v", liveKey, err)
	}

	// LEG 1: Outbound B2B Access Token (RSA-SHA256) using snap_test_...
	tokenReq := engine.SignOutboundRequest{Connection: "nobu-qris", Path: "/v2.0/access-token/b2b/"}
	if _, err := eng.SignOutbound(ctx, liveKey.PlaintextKey, tokenReq); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected production B2B to fail closed, got %v", err)
	}
	withBody := tokenReq
	withBody.Body = "{}"
	if _, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, withBody); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected rejection of unsigned B2B body, got %v", err)
	}
	leg1Resp, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, tokenReq)
	if err != nil || leg1Resp.URL != "https://sandbox-api.nobubank.com/v2.0/access-token/b2b/" {
		t.Fatalf("Leg 1 SignOutbound failed, err=%v", err)
	}
	ourPub, err := snapcrypto.ParsePublicKeyPEM([]byte(pemStr))
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM failed: %v", err)
	}
	okRSA, err := snapcrypto.VerifyRSASHA256Base64(
		ourPub,
		[]byte("nobu-sbx-client-key|"+leg1Resp.Headers["X-TIMESTAMP"]),
		leg1Resp.Headers["X-SIGNATURE"],
	)
	if err != nil || !okRSA {
		t.Fatalf("Bank failed to verify our Leg 1 RSA B2B signature: ok=%v err=%v", okRSA, err)
	}

	// LEG 2: Outbound Service QRIS Generate (HMAC-SHA512 with 36B UUID secret & trailing '/')
	qrisBody := `{"partnerReferenceNo":"20261219110501","amount":{"value":"175000.00","currency":"IDR"}}`
	leg2Resp, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, engine.SignOutboundRequest{
		Connection:  "nobu-qris",
		Method:      "POST",
		Path:        "/v1.2/qr/qr-mpm-generate/",
		AccessToken: "bank-b2b-token-xyz",
		Body:        qrisBody,
	})
	if err != nil || leg2Resp.URL != "https://sandbox-api.nobubank.com/v1.2/qr/qr-mpm-generate/" {
		t.Fatalf("Leg 2 SignOutbound failed: %+v err=%v", leg2Resp, err)
	}

	// Phase 2 Onboarding: Configure Production & verify Zero-Code Switch (same SignOutbound payload, only liveKey)!
	_, err = eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvProduction, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:       "https://api.nobubank.com",
		OutboundClientKey:     "nobu-live-client-key",
		OutboundPartnerID:     "live-partner-0071",
		OutboundClientSecret:  "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		BankPublicKeyPEM:      string(bankRSAPubPEM),
		InboundClientKey:      "pjp-live-inbound-client",
		InboundCallbackSecret: "99999999-8888-7777-6666-555555555555",
		GenerateOutboundRSA:   true,
	})
	if err != nil {
		t.Fatalf("ConfigureEnvironment production failed: %v", err)
	}
	// Production goes live per connection: configuring the credential alone keeps snap_live_ closed.
	liveReq := engine.SignOutboundRequest{Connection: "nobu-qris", Method: "POST", Path: "/v1.2/qr/qr-mpm-generate/", AccessToken: "live-b2b-token", Body: qrisBody}
	if _, err := eng.SignOutbound(ctx, liveKey.PlaintextKey, liveReq); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected production to stay closed before activation, got %v", err)
	}
	if activated, err := eng.SetConnectionEnvironmentActive(ctx, "nobu-qris", store.EnvProduction, true, "ops"); err != nil || activated.ProdStatus != store.StatusActive {
		t.Fatalf("activate production: %+v err=%v", activated, err)
	}
	liveLeg2, err := eng.SignOutbound(ctx, liveKey.PlaintextKey, engine.SignOutboundRequest{
		Connection:  "nobu-qris",
		Method:      "POST",
		Path:        "/v1.2/qr/qr-mpm-generate/",
		AccessToken: "live-b2b-token",
		Body:        qrisBody,
	})
	if err != nil || liveLeg2.URL != "https://api.nobubank.com/v1.2/qr/qr-mpm-generate/" || liveLeg2.Environment != store.EnvProduction {
		t.Fatalf("Zero-code switch to production failed: %+v err=%v", liveLeg2, err)
	}

	// LEG 3: Inbound B2B Access Token (Bank calls our /v2.0/access-token/b2b/ signed with Bank's RSA key)
	tsNow := curTime.In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
	bankB2BSig, err := snapcrypto.SignRSASHA256Base64(bankRSAPriv, []byte("pjp-sbx-inbound-client|"+tsNow))
	if err != nil {
		t.Fatalf("SignRSASHA256Base64 bank failed: %v", err)
	}
	leg3Verify, err := eng.VerifyInbound(ctx, sbxKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "nobu-qris",
		Method:     "POST",
		Path:       "/v2.0/access-token/b2b/",
		Headers: map[string]string{
			"X-CLIENT-KEY": "pjp-sbx-inbound-client",
			"X-TIMESTAMP":  tsNow,
			"X-SIGNATURE":  bankB2BSig,
		},
	})
	if err != nil || !leg3Verify.Valid || leg3Verify.MatchedKeyVersion != 1 {
		t.Fatalf("Leg 3 VerifyInbound B2B RSA failed: %+v err=%v", leg3Verify, err)
	}

	// LEG 4: Inbound Callback Notify + 1-Click 24h Grace Period Rotation!
	cbBody := `{"originalReferenceNo":"BANK-001","transactionStatusDesc":"00"}`
	cbDigestSum := snapcrypto.SignHMACSHA512Base64 // helper unused; compute exact callback STS via Nobu spec:
	_ = cbDigestSum
	// Rotate inbound_callback_hmac from v1 -> v2 with 24h Grace Period!
	sbxInSecretV2 := "77777777-6666-5555-4444-333333333333"
	rot, err := eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{
		InboundCallbackSecret: sbxInSecretV2,
		Actor:                 "secops",
	})
	if err != nil || rot.Version.Version != 2 || rot.Previous == nil || rot.Previous.State != store.KeyStateVerifyOnly || rot.GraceHours != 24 ||
		len(rot.ImpactedConnections) != 1 || rot.Version.InboundClientKey != "pjp-sbx-inbound-client" {
		t.Fatalf("RotateBankCredential failed: %+v err=%v", rot, err)
	}

	// Bank still sends callback signed with OLD v1 secret 2 hours after rotation -> MUST SUCCEED during 24h Grace Period!
	*curTime = curTime.Add(2 * time.Hour)
	tsGrace := curTime.In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
	// SHA256(`{"originalReferenceNo":"BANK-001","transactionStatusDesc":"00"}`)
	presetRec, _ := eng.GetPreset(ctx, "nobu", "qris-mpm", "1.4.5")
	parsedNobu, _ := preset.ParseYAML([]byte(presetRec.SchemaYAML))
	cbSTS, err := buildTestCallbackSTS(parsedNobu, "/v1.0/qr/qr-mpm-notify/", "pjp-issued-token", tsGrace, cbBody)
	if err != nil {
		t.Fatalf("buildTestCallbackSTS failed: %v", err)
	}
	oldV1Sig, _ := snapcrypto.SignHMACSHA512Base64([]byte(sbxInSecretV1), cbSTS)
	newV2Sig, _ := snapcrypto.SignHMACSHA512Base64([]byte(sbxInSecretV2), cbSTS)

	graceVerify, err := eng.VerifyInbound(ctx, sbxKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "nobu-qris",
		Method:     "POST",
		Path:       "/v1.0/qr/qr-mpm-notify/",
		Headers: map[string]string{
			"Authorization": "Bearer pjp-issued-token",
			"X-TIMESTAMP":   tsGrace,
			"X-SIGNATURE":   oldV1Sig,
		},
		Body: cbBody,
	})
	if err != nil || !graceVerify.Valid || graceVerify.MatchedKeyVersion != 1 {
		t.Fatalf("expected old v1 key to pass during 24h VERIFY_ONLY grace window, got %+v err=%v", graceVerify, err)
	}

	// Missing trailing slash on callback must return Valid=false + human-readable TRAILING_SLASH_MISSING diagnosis!
	slashFail, err := eng.VerifyInbound(ctx, sbxKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "nobu-qris",
		Method:     "POST",
		Path:       "/v1.0/qr/qr-mpm-notify",
		Headers: map[string]string{
			"Authorization": "Bearer pjp-issued-token",
			"X-TIMESTAMP":   tsGrace,
			"X-SIGNATURE":   newV2Sig,
		},
		Body: cbBody,
	})
	if err != nil || slashFail.Valid || slashFail.ReasonCode != diagnosis.ReasonTrailingSlashMissing {
		t.Fatalf("expected TRAILING_SLASH_MISSING diagnosis, got %+v err=%v", slashFail, err)
	}

	// Advance clock past 24h grace window (+23h => 25h total): v1 MUST now be RETIRED, while v2 succeeds!
	*curTime = curTime.Add(23 * time.Hour)
	tsAfter := curTime.In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
	cbSTSAfter, _ := buildTestCallbackSTS(parsedNobu, "/v1.0/qr/qr-mpm-notify/", "pjp-issued-token", tsAfter, cbBody)
	oldV1SigAfter, _ := snapcrypto.SignHMACSHA512Base64([]byte(sbxInSecretV1), cbSTSAfter)
	newV2SigAfter, _ := snapcrypto.SignHMACSHA512Base64([]byte(sbxInSecretV2), cbSTSAfter)

	expiredVerify, err := eng.VerifyInbound(ctx, sbxKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "nobu-qris",
		Method:     "POST",
		Path:       "/v1.0/qr/qr-mpm-notify/",
		Headers: map[string]string{
			"Authorization": "Bearer pjp-issued-token",
			"X-TIMESTAMP":   tsAfter,
			"X-SIGNATURE":   oldV1SigAfter,
		},
		Body: cbBody,
	})
	if err != nil || expiredVerify.Valid {
		t.Fatalf("expected retired v1 key to be rejected after 24h grace period, got %+v err=%v", expiredVerify, err)
	}

	activeV2Verify, err := eng.VerifyInbound(ctx, sbxKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "nobu-qris",
		Method:     "POST",
		Path:       "/v1.0/qr/qr-mpm-notify/",
		Headers: map[string]string{
			"Authorization": "Bearer pjp-issued-token",
			"X-TIMESTAMP":   tsAfter,
			"X-SIGNATURE":   newV2SigAfter,
		},
		Body: cbBody,
	})
	if err != nil || !activeV2Verify.Valid || activeV2Verify.MatchedKeyVersion != 2 {
		t.Fatalf("expected active v2 key to verify cleanly, got %+v err=%v", activeV2Verify, err)
	}

	// Emergency Pause Connection & Revoke Key must fail closed immediately!
	if err := eng.SetConnectionPaused(ctx, "nobu-qris", true, "secops"); err != nil {
		t.Fatalf("SetConnectionPaused failed: %v", err)
	}
	if _, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, engine.SignOutboundRequest{Path: "/v2.0/access-token/b2b/", Connection: "nobu-qris"}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive while connection paused, got %v", err)
	}
	if err := eng.SetConnectionPaused(ctx, "nobu-qris", false, "secops"); err != nil {
		t.Fatalf("resume connection failed: %v", err)
	}

	if err := eng.RevokeAppAPIKey(ctx, sbxKey.Record.ID); err != nil {
		t.Fatalf("RevokeAppAPIKey failed: %v", err)
	}
	if _, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, engine.SignOutboundRequest{Path: "/v2.0/access-token/b2b/", Connection: "nobu-qris"}); !errors.Is(err, engine.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated on revoked App API Key, got %v", err)
	}

	// Verify 0 SECRET LOGGED in activity logs!
	logs, err := eng.ListActivityLogs(ctx, "nobu-qris", 50)
	if err != nil || len(logs) < 5 {
		t.Fatalf("expected >=5 activity logs, got %d err=%v", len(logs), err)
	}
	for _, ev := range logs {
		if strings.Contains(ev.DiagnosisHint, sbxOutSecret) || strings.Contains(ev.DiagnosisHint, "pjp-issued-token") {
			t.Fatalf("SECURITY VIOLATION: secret or token leaked in audit event: %+v", ev)
		}
	}
}

// TestEnginePresetContributionAndEditWorkflow tests contributing and editing multi-version presets through Engine.
//
// Purpose: Confirms Engine.ContributePreset and EditPresetContribution sync both PostgreSQL and filesystem Catalog cleanly.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestEnginePresetContributionAndEditWorkflow(t *testing.T) {
	tmpCat := t.TempDir()
	eng, _ := setupTestEngine(t, tmpCat)
	ctx := t.Context()

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Negara Indonesia (Persero) Tbk",
		Slug:          "bni",
		PaymentMethod: "direct-debit",
		Version:       "1.2.0",
		Description:   "BNI SNAP Direct Debit v1.2.0",
		Status:        preset.StatusCommunityContributed,
		LatestChanges: "Contributed BNI Direct Debit v1.2.0 from GitHub reference.",
		Source: preset.SourceInfo{
			Type:         preset.SourceGitHubRepository,
			Title:        "BNI SNAP Reference",
			URL:          "https://github.com/example/bni-snap",
			Contributors: []string{"@dev-bni"},
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}

	created, err := eng.ContributePreset(ctx, p, "@dev-bni")
	if err != nil || created.Slug != "bni" {
		t.Fatalf("ContributePreset failed: %+v err=%v", created, err)
	}
	if _, err := eng.ContributePreset(ctx, p, "@dev-bni"); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate contribution, got %v", err)
	}

	edited, err := eng.EditPresetContribution(ctx, "bni", "direct-debit", "1.2.0", preset.EditPatch{
		Status:        new(preset.StatusSnapdVerified),
		Description:   new("BNI SNAP Direct Debit v1.2.0 (snapd verified)"),
		LatestChanges: "Verified by snapd core team.",
		Author:        "@snapd-core",
	}, "@snapd-core")
	if err != nil || edited.Status != preset.StatusSnapdVerified {
		t.Fatalf("EditPresetContribution failed: %+v err=%v", edited, err)
	}

	listed, err := eng.ListPresets(ctx, preset.ListFilter{Slug: "bni"})
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListPresets failed: len=%d err=%v", len(listed), err)
	}
	conns, err := eng.ListConnections(ctx)
	if err != nil || len(conns) != 0 {
		t.Fatalf("ListConnections failed: len=%d err=%v", len(conns), err)
	}
	keys, err := eng.ListAppAPIKeys(ctx)
	if err != nil || len(keys) != 0 {
		t.Fatalf("ListAppAPIKeys failed: len=%d err=%v", len(keys), err)
	}
}

// buildTestCallbackSTS constructs the canonical callback StringToSign for test webhook simulation.
//
// Purpose: Test helper producing authentic bank webhook canonical payloads for VerifyInbound tests.
// Inputs: p (BankPreset), path, token, timestamp, body.
// Outputs: Canonical StringToSign []byte, or error.
func buildTestCallbackSTS(p preset.BankPreset, path, token, timestamp, body string) ([]byte, error) {
	spec := p.CanonicalSpecForLeg(p.Legs.InboundCallback)
	out, _, err := canonical.BuildStringToSign(spec, canonical.Input{
		Method:      "POST",
		RelativeURL: path,
		AccessToken: token,
		Timestamp:   timestamp,
		Body:        []byte(body),
	})
	return out, err
}

// TestEngineExhaustiveNegativesScopeIsolationAndRotations covers all 4 rotation roles, scope denials, and inbound diagnosis paths.
//
// Purpose: Ensures internal/engine exceeds 90% coverage across negative security checks, asymmetric service signing, and diagnosis probes.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestEngineExhaustiveNegativesScopeIsolationAndRotations(t *testing.T) {
	bundledDir := filepath.Join("..", "..", "presets", "banks")
	eng, curTime := setupTestEngine(t, bundledDir)
	ctx := t.Context()

	// Also verify nil Catalog SyncCatalogToStore and nil Now clock default constructor.
	engNoCat, _ := setupTestEngine(t, "")
	if n, err := engNoCat.SyncCatalogToStore(ctx); err != nil || n != 0 {
		t.Fatalf("expected 0 synced when Catalog is nil, got %d err=%v", n, err)
	}

	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatalf("SyncCatalogToStore failed: %v", err)
	}

	// Preset negative paths.
	if _, err := eng.ContributePreset(ctx, preset.BankPreset{}, "actor"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on invalid preset contribution, got %v", err)
	}
	if _, err := eng.GetPreset(ctx, "missing", "qris", "1.0"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable on missing preset, got %v", err)
	}
	if _, err := eng.EditPresetContribution(ctx, "missing", "qris", "1.0", preset.EditPatch{LatestChanges: "x"}, "a"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable editing missing preset, got %v", err)
	}
	if _, err := eng.EditPresetContribution(ctx, "bca", "qris-mpm", "2.0.0", preset.EditPatch{}, "a"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest editing without latestChanges, got %v", err)
	}

	// EditPresetContribution with BankName, Source, and Replacement on engNoCat.
	bcaRec, err := eng.GetPreset(ctx, "bca", "qris-mpm", "1.0.0")
	if err != nil {
		t.Fatalf("GetPreset bca 1.0.0 failed: %v", err)
	}
	bcaParsed, _ := preset.ParseYAML([]byte(bcaRec.SchemaYAML))
	srcCopy := bcaParsed.Metadata.Source
	if _, err := engNoCat.EditPresetContribution(ctx, "bca", "qris-mpm", "1.0.0", preset.EditPatch{
		BankName:      new("BCA Updated"),
		Source:        &srcCopy,
		Replacement:   &bcaParsed,
		LatestChanges: "Updated BankName and Source.",
	}, "actor"); err != nil {
		t.Fatalf("EditPresetContribution full patch failed: %v", err)
	}

	// Connection & ConfigureEnvironment negative paths.
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on empty connection alias, got %v", err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "x", BankSlug: "missing", PaymentMethod: "qris", PresetVersion: "1"}); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable on missing preset for connection, got %v", err)
	}

	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{
		Alias:         "bca-qris",
		BankSlug:      "bca",
		PaymentMethod: "qris-mpm",
		PresetVersion: "2.0.0",
	}); err != nil {
		t.Fatalf("CreateConnection bca-qris failed: %v", err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{
		Alias:         "bca-qris",
		BankSlug:      "bca",
		PaymentMethod: "qris-mpm",
		PresetVersion: "2.0.0",
	}); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate connection alias, got %v", err)
	}

	if _, err := eng.ConfigureCredentialEnvironment(ctx, "bca-qris", "staging", engine.ConfigureEnvironmentRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on invalid environment, got %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "bca-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on missing outboundBaseUrl, got %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "missing-conn", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:   "https://sbx.bca.co.id",
		OutboundClientKey: "ck",
	}); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable configuring missing connection, got %v", err)
	}

	// Secret byte-length policy rejection (10 bytes not in [36, 64]) & bad Bank PEM rejection.
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "bca-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:      "https://sbx.bca.co.id",
		OutboundClientKey:    "ck",
		OutboundClientSecret: "too-short!",
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on 10-byte secret, got %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "bca-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:   "https://sbx.bca.co.id",
		OutboundClientKey: "ck",
		BankPublicKeyPEM:  "not-a-valid-pem",
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on bad Bank PEM, got %v", err)
	}

	// ExportCredentialPublicKey before RSA key exists -> ErrKeyNotActive; missing connection -> ErrNotAvailable.
	if _, _, _, err := eng.ExportCredentialPublicKey(ctx, "missing", store.EnvSandbox); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable on ExportCredentialPublicKey missing conn, got %v", err)
	}
	if _, _, _, err := eng.ExportCredentialPublicKey(ctx, "bca-qris", store.EnvSandbox); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive before RSA generated, got %v", err)
	}

	// Configure valid BCA sandbox credentials and exercise all 4 RotateCredential roles + negative rotation branches!
	bankPriv, _ := snapcrypto.GenerateRSAKeyPair(2048)
	bankPubPEM, _ := snapcrypto.EncodePublicKeyPEM(&bankPriv.PublicKey)
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "bca-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:       "https://sbx.bca.co.id",
		OutboundClientKey:     "bca-ck-01",
		OutboundClientSecret:  "11111111-2222-3333-4444-555555555555",
		BankPublicKeyPEM:      string(bankPubPEM),
		InboundClientKey:      "pjp-bca-in",
		InboundCallbackSecret: "66666666-7777-8888-9999-000000000000",
		GenerateOutboundRSA:   true,
	}); err != nil {
		t.Fatalf("ConfigureEnvironment bca-qris failed: %v", err)
	}

	rotate := func(env string, req engine.RotateBankCredentialRequest) error {
		_, err := eng.RotateBankCredential(ctx, "bca-qris", env, req)
		return err
	}
	for _, tc := range []struct {
		env  string
		req  engine.RotateBankCredentialRequest
		want error
	}{
		{"bad-env", engine.RotateBankCredentialRequest{}, engine.ErrInvalidRequest},
		{store.EnvProduction, engine.RotateBankCredentialRequest{OutboundClientKey: "x"}, engine.ErrKeyNotActive},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{OutboundClientKey: "bca-ck-01"}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{GraceHours: new(721), OutboundClientKey: "y"}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{RSABits: 1024, RegenerateOutboundRSA: true}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{OutboundClientSecret: "too-short"}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{BankPublicKeyPEM: "not-a-pem"}, engine.ErrInvalidRequest},
		{store.EnvSandbox, engine.RotateBankCredentialRequest{InboundCallbackSecret: "too-short"}, engine.ErrInvalidRequest},
	} {
		if err := rotate(tc.env, tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("rotate %s %+v: want %v, got %v", tc.env, tc.req, tc.want, err)
		}
	}
	if _, err := eng.RotateBankCredential(ctx, "missing", store.EnvSandbox, engine.RotateBankCredentialRequest{OutboundClientKey: "x"}); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable on missing credential, got %v", err)
	}
	// Our RSA key with zero grace: v1 is retired at once.
	rsaRot, err := eng.RotateBankCredential(ctx, "bca-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{RegenerateOutboundRSA: true, GraceHours: new(0)})
	if err != nil || rsaRot.Previous == nil || rsaRot.Previous.State != store.KeyStateRetired || rsaRot.OutboundRSAPublicPEM == "" || rsaRot.GraceHours != 0 {
		t.Fatalf("rotate outbound RSA: %+v err=%v", rsaRot, err)
	}
	// Everything at once: X-CLIENT-KEY, Client Secret, bank .pem, generated inbound client key and callback secret.
	bank2, _ := snapcrypto.GenerateRSAKeyPair(2048)
	bank2PEM, _ := snapcrypto.EncodePublicKeyPEM(&bank2.PublicKey)
	all, err := eng.RotateBankCredential(ctx, "bca-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{
		OutboundClientKey:             "bca-ck-02",
		OutboundPartnerID:             "partner-02",
		PartnerCode:                   "0072",
		OutboundClientSecret:          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		BankPublicKeyPEM:              string(bank2PEM),
		GenerateInboundClientKey:      true,
		InboundPartnerID:              "in-partner-02",
		GenerateInboundCallbackSecret: true,
		GraceHours:                    new(48),
		ClientKeyGenerator:            func() (string, error) { return "pjp-bca-in-02", nil },
	})
	if err != nil || all.Version.Version != 3 || len(all.Changed) != 8 || all.InboundClientKey != "pjp-bca-in-02" || len(all.InboundCallbackSecret) != 36 ||
		!all.SecretShownOnce || all.Previous.VerifyUntil.Sub(*all.Previous.SupersededAt) != 48*time.Hour {
		t.Fatalf("multi-component rotation: %+v err=%v", all, err)
	}
	if _, err := eng.RotateBankCredential(ctx, "bca-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{
		GenerateInboundClientKey: true, ClientKeyGenerator: func() (string, error) { return "", nil },
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected empty generated client key to fail, got %v", err)
	}

	// Pause & Revoke negative lookups + IssueAppAPIKey validation.
	if err := eng.SetConnectionPaused(ctx, "missing", true, "a"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable pausing missing conn, got %v", err)
	}
	if err := eng.RevokeAppAPIKey(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable revoking missing app key, got %v", err)
	}
	if _, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on empty app key name, got %v", err)
	}
	if _, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "x", Environment: "invalid"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on invalid app key env, got %v", err)
	}

	// Scope-restricted App API Key (INBOUND only on bca-qris) MUST reject SignOutbound and other connections!
	inboundOnlyKey, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{
		Name:               "webhook-verifier-only",
		Environment:        store.EnvSandbox,
		AllowedConnections: []string{"bca-qris"},
		AllowedDirections:  []string{store.DirectionInbound},
	})
	if err != nil {
		t.Fatalf("IssueAppAPIKey inbound-only failed: %v", err)
	}

	if _, err := eng.SignOutbound(ctx, "invalid-token", engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "bca-qris"}); !errors.Is(err, engine.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated on non-snap prefix, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, "snap_test_0000000000000000", engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "bca-qris"}); !errors.Is(err, engine.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated on unknown snap_test_ key, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, inboundOnlyKey.PlaintextKey, engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "other-conn"}); !errors.Is(err, engine.ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied on disallowed connection, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, inboundOnlyKey.PlaintextKey, engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "bca-qris"}); !errors.Is(err, engine.ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied on INBOUND-only key calling SignOutbound, got %v", err)
	}

	fullKey, _ := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{
		Name:        "full-sbx",
		Environment: store.EnvSandbox,
	})
	if _, err := eng.SignOutbound(ctx, fullKey.PlaintextKey, engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "missing"}); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("expected ErrNotAvailable on unknown connection, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, fullKey.PlaintextKey, engine.SignOutboundRequest{Connection: "bca-qris", Path: "/not-allowed"}); !errors.Is(err, engine.ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied on non-allowlisted B2B path, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, fullKey.PlaintextKey, engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "bca-qris", Timestamp: "bad-ts"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on bad B2B timestamp, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, fullKey.PlaintextKey, engine.SignOutboundRequest{Connection: "bca-qris", Method: "POST", Path: "/not-allowed"}); !errors.Is(err, engine.ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied on non-allowlisted service path, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, fullKey.PlaintextKey, engine.SignOutboundRequest{Connection: "bca-qris", Method: "POST", Path: "/openapi/v2.0/qr/qr-mpm-generate", Timestamp: "bad-ts"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on bad service timestamp, got %v", err)
	}

	// VerifyInbound negative cases: expired timestamp, missing signature, wrong inbound client key, malformed Base64, unminified body probe!
	tsNow := curTime.In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
	tsExpired := curTime.Add(-20 * time.Minute).In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")

	rExp, err := eng.VerifyInbound(ctx, inboundOnlyKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "bca-qris",
		Method:     "POST",
		Path:       "/openapi/v2.0/qr/qr-mpm-notify",
		Headers:    map[string]string{"X-TIMESTAMP": tsExpired, "X-SIGNATURE": "AAAA"},
	})
	if err != nil || rExp.Valid || rExp.ReasonCode != diagnosis.ReasonTimestampOutOfWindow {
		t.Fatalf("expected TIMESTAMP_OUT_OF_WINDOW, got %+v err=%v", rExp, err)
	}

	rNoSig, err := eng.VerifyInbound(ctx, inboundOnlyKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "bca-qris",
		Method:     "POST",
		Path:       "/openapi/v2.0/qr/qr-mpm-notify",
		Headers:    map[string]string{"X-TIMESTAMP": tsNow},
	})
	if err != nil || rNoSig.Valid || rNoSig.ReasonCode != diagnosis.ReasonMissingRequiredField {
		t.Fatalf("expected MISSING_REQUIRED_FIELD on missing X-SIGNATURE, got %+v err=%v", rNoSig, err)
	}

	rWrongCK, err := eng.VerifyInbound(ctx, inboundOnlyKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "bca-qris",
		Method:     "POST",
		Path:       "/openapi/v1.0/access-token/b2b",
		Headers:    map[string]string{"X-TIMESTAMP": tsNow, "X-CLIENT-KEY": "wrong-ck", "X-SIGNATURE": "AAAA"},
	})
	if err != nil || rWrongCK.Valid || rWrongCK.ReasonCode != diagnosis.ReasonMissingRequiredField {
		t.Fatalf("expected MISSING_REQUIRED_FIELD on wrong X-CLIENT-KEY, got %+v err=%v", rWrongCK, err)
	}

	rBadB64, err := eng.VerifyInbound(ctx, inboundOnlyKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "bca-qris",
		Method:     "POST",
		Path:       "/openapi/v2.0/qr/qr-mpm-notify",
		Headers: map[string]string{
			"X-TIMESTAMP":   tsNow,
			"Authorization": "Bearer tok-1",
			"X-SIGNATURE":   "%%%not-base64%%%",
		},
		Body: `{"ok":true}`,
	})
	if err != nil || rBadB64.Valid || rBadB64.ReasonCode != diagnosis.ReasonMalformedSignature {
		t.Fatalf("expected MALFORMED_SIGNATURE, got %+v err=%v", rBadB64, err)
	}
}

// TestEngineAsymmetricServiceDefaultClockAndMissingKeys covers RSA OutboundService, default clock, and unprovisioned key errors.
//
// Purpose: Drives internal/engine coverage above 90% across asymmetric service signing and missing-key fail-closed branches.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestEngineAsymmetricServiceDefaultClockAndMissingKeys(t *testing.T) {
	ctx := t.Context()
	st, err := store.NewPostgresStore(ctx, enginePGConnString)
	if err != nil {
		t.Fatalf("NewPostgresStore failed: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	_ = st.Migrate(ctx)
	_ = st.ResetForTests(ctx)

	vault, _ := provider.NewLocalVaultFromEnv("local-vault", "kek-asym", hex.EncodeToString(bytes.Repeat([]byte{0x31}, 32)))
	eng, err := engine.New(engine.Config{Store: st, Vault: vault})
	if err != nil {
		t.Fatalf("engine.New default clock failed: %v", err)
	}

	// Build an asymmetric RSA OutboundService preset + InboundCallback preset.
	asymPreset, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Asymmetric",
		Slug:          "asym-bank",
		PaymentMethod: "disbursement",
		Version:       "1.0.0",
		Description:   "Asymmetric service test",
		LatestChanges: "Init",
		Source:        preset.SourceInfo{Type: preset.SourcePDFDocumentation, Title: "Asym Spec"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	rsaPriv, _ := snapcrypto.GenerateRSAKeyPair(2048)
	rsaPubPEM, _ := snapcrypto.EncodePublicKeyPEM(&rsaPriv.PublicKey)
	asymPreset.Legs.OutboundService.Algorithm = preset.AlgorithmRSASHA256PKCS1V15
	asymPreset.Legs.OutboundService.StringToSign.Segments = []string{
		canonical.SegmentHTTPMethod,
		canonical.SegmentRelativeURL,
		canonical.SegmentBodyDigest,
		canonical.SegmentTimestamp,
	}
	stsAsym, _, _ := canonical.BuildStringToSign(asymPreset.CanonicalSpecForLeg(asymPreset.Legs.OutboundService), canonical.Input{
		Method:      "POST",
		RelativeURL: "/openapi/v1.0/disbursement/execute",
		Timestamp:   "2026-12-19T10:00:00+07:00",
		Body:        []byte(`{"amount":"100.00"}`),
	})
	sigAsym, _ := snapcrypto.SignRSASHA256Base64(rsaPriv, stsAsym)
	asymPreset.BundledVectors = []preset.GoldenVector{
		{
			Name:                 "asym_valid",
			Leg:                  preset.LegOutboundService,
			ExpectValid:          true,
			Method:               "POST",
			RelativeURL:          "/openapi/v1.0/disbursement/execute",
			Timestamp:            "2026-12-19T10:00:00+07:00",
			Body:                 `{"amount":"100.00"}`,
			PublicKeyPEM:         string(rsaPubPEM),
			ExpectedStringToSign: string(stsAsym),
			Signature:            sigAsym,
		},
		{
			Name:         "asym_invalid",
			Leg:          preset.LegOutboundService,
			ExpectValid:  false,
			Method:       "POST",
			RelativeURL:  "/openapi/v1.0/disbursement/execute",
			Timestamp:    "2026-12-19T10:00:01+07:00",
			Body:         `{"amount":"100.00"}`,
			PublicKeyPEM: string(rsaPubPEM),
			Signature:    sigAsym,
		},
	}

	if _, err := eng.ContributePreset(ctx, asymPreset, "tester"); err != nil {
		t.Fatalf("ContributePreset asym failed: %v", err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{
		Alias:         "asym-conn",
		BankSlug:      "asym-bank",
		PaymentMethod: "disbursement",
		PresetVersion: "1.0.0",
	}); err != nil {
		t.Fatalf("CreateConnection asym-conn failed: %v", err)
	}

	// Configure endpoint WITHOUT generating RSA or HMAC secrets yet to test ErrKeyNotActive on all 3 runtime calls!
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "asym-conn", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:   "https://sbx.asym.id",
		OutboundClientKey: "ck-asym",
		InboundClientKey:  "in-asym",
	}); err != nil {
		t.Fatalf("ConfigureEnvironment bare failed: %v", err)
	}

	appKey, _ := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{
		Name:        "asym-key",
		Environment: store.EnvSandbox,
	})

	if _, err := eng.SignOutbound(ctx, appKey.PlaintextKey, engine.SignOutboundRequest{Path: "/openapi/v1.0/access-token/b2b", Connection: "asym-conn"}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive on SignOutbound without RSA key, got %v", err)
	}
	if _, err := eng.SignOutbound(ctx, appKey.PlaintextKey, engine.SignOutboundRequest{
		Connection: "asym-conn",
		Method:     "POST",
		Path:       "/openapi/v1.0/disbursement/execute",
		Body:       `{"amount":"100.00"}`,
	}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive on RSA SignOutbound without RSA key, got %v", err)
	}
	nowTS := time.Now().In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
	if _, err := eng.VerifyInbound(ctx, appKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "asym-conn",
		Method:     "POST",
		Path:       "/openapi/v1.0/disbursement/notify",
		Headers: map[string]string{
			"X-TIMESTAMP":   nowTS,
			"Authorization": "Bearer tok",
			"X-SIGNATURE":   "AAAA",
		},
		Body: `{"ok":true}`,
	}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive on VerifyInbound without callback secret, got %v", err)
	}

	// Provision RSA + callback secret, then test asymmetric SignOutbound success AND invalid JSON VerifyInbound!
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "asym-conn", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:       "https://sbx.asym.id",
		OutboundClientKey:     "ck-asym",
		InboundClientKey:      "in-asym",
		InboundCallbackSecret: "9ef0539f-b84a-4dad-98ef-bb5686006fe9",
		GenerateOutboundRSA:   true,
	}); err != nil {
		t.Fatalf("ConfigureEnvironment with RSA failed: %v", err)
	}

	signedAsym, err := eng.SignOutbound(ctx, appKey.PlaintextKey, engine.SignOutboundRequest{
		Connection: "asym-conn",
		Method:     "POST",
		Path:       "/openapi/v1.0/disbursement/execute",
		Body:       `{"amount":"100.00"}`,
	})
	if err != nil || signedAsym.Algorithm != preset.AlgorithmRSASHA256PKCS1V15 {
		t.Fatalf("asymmetric SignOutbound failed: %+v err=%v", signedAsym, err)
	}

	badBodyRes, err := eng.VerifyInbound(ctx, appKey.PlaintextKey, engine.VerifyInboundRequest{
		Connection: "asym-conn",
		Method:     "POST",
		Path:       "/openapi/v1.0/disbursement/notify",
		Headers: map[string]string{
			"X-TIMESTAMP":   nowTS,
			"Authorization": "Bearer tok",
			"X-SIGNATURE":   "AAAA",
		},
		Body: `{corrupt-json`,
	})
	if err != nil || badBodyRes.Valid || badBodyRes.ReasonCode != diagnosis.ReasonInvalidJSONBody {
		t.Fatalf("expected INVALID_JSON_BODY diagnosis, got %+v err=%v", badBodyRes, err)
	}

	// Concurrent burst exercises multi-lane UNNEST audit group-commit, warm metadata caches, and InvalidateRuntimeCache.
	eng.InvalidateRuntimeCache()
	errCh := make(chan error, 32)
	for range 32 {
		go func() {
			_, signErr := eng.SignOutbound(ctx, appKey.PlaintextKey, engine.SignOutboundRequest{
				Connection: "asym-conn",
				Method:     "POST",
				Path:       "/openapi/v1.0/disbursement/execute",
				Timestamp:  nowTS,
				Body:       `{"amount":"100.00"}`,
			})
			errCh <- signErr
		}()
	}
	for range 32 {
		if signErr := <-errCh; signErr != nil {
			t.Fatalf("concurrent SignOutbound failed: %v", signErr)
		}
	}
}
