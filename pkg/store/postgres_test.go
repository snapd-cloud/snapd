package store_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/store"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var sharedConnString string

// TestMain boots a real PostgreSQL 17 Testcontainer once for all tests in internal/store and tears it down cleanly.
//
// Purpose: Executes all SQL repository tests against an authentic PostgreSQL engine via Testcontainers.
// Inputs: m (*testing.M) Go test runner.
// Outputs: Terminates container and exits with test suite exit code.
func TestMain(m *testing.M) {
	ctx := context.Background()
	pgContainer, err := tcpostgres.Run(
		ctx,
		"postgres:17-alpine",
		tcpostgres.WithDatabase("snapd_test"),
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
		panic("failed to resolve postgres connection string: " + err.Error())
	}
	sharedConnString = connStr

	code := m.Run()
	_ = pgContainer.Terminate(ctx)
	os.Exit(code)
}

// newCleanStore connects to the Testcontainers PostgreSQL database, applies migrations, and resets tables.
//
// Purpose: Provides each test case an isolated, freshly migrated PostgreSQL Store instance.
// Inputs: t (*testing.T) test harness.
// Outputs: *store.PostgresStore automatically closed at test cleanup.
func newCleanStore(t *testing.T) *store.PostgresStore {
	t.Helper()
	ctx := t.Context()

	st, err := store.NewPostgresStore(ctx, sharedConnString)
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
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	return st
}

// TestPresetContributionsCRUDInPostgres tests creating, editing, listing, and filtering multi-version presets in PostgreSQL.
//
// Purpose: Verifies contributors can add and edit bank presets across payment methods, versions, and provenance types in SQL.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPresetContributionsCRUDInPostgres(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()

	p1, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "BCA QRIS v1.0",
		Status:        preset.StatusCommunityContributed,
		LatestChanges: "Initial community contribution.",
		Source: preset.SourceInfo{
			Type:         preset.SourcePDFDocumentation,
			Title:        "BCA Spec v1.0",
			Reference:    "v1.0",
			Contributors: []string{"@contributor1"},
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset p1 failed: %v", err)
	}

	created1, err := st.CreatePreset(ctx, p1)
	if err != nil {
		t.Fatalf("CreatePreset p1 failed: %v", err)
	}
	if created1.Slug != "bca" || created1.PaymentMethod != "qris-mpm" || created1.Version != "1.0.0" {
		t.Fatalf("unexpected created preset record: %+v", created1)
	}

	// Duplicate CreatePreset must return ErrConflict.
	if _, err := st.CreatePreset(ctx, p1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate preset, got %v", err)
	}

	// Add second payment method (virtual-account v2.1.0) on same bank 'bca'.
	p2, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "virtual-account",
		Version:       "2.1.0",
		Description:   "BCA Virtual Account v2.1",
		Status:        preset.StatusSnapdVerified,
		LatestChanges: "Verified VA v2.1",
		Source: preset.SourceInfo{
			Type:  preset.SourceWebDocumentation,
			Title: "BCA Developer Web Docs",
			URL:   "https://developer.bca.co.id/va",
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset p2 failed: %v", err)
	}
	if _, err := st.CreatePreset(ctx, p2); err != nil {
		t.Fatalf("CreatePreset p2 failed: %v", err)
	}

	// Edit p1: promote to snapd_verified and update description & latestChanges!
	p1Edited := p1
	p1Edited.Metadata.Description = "BCA QRIS v1.0 (Verified)"
	p1Edited.Metadata.Status = preset.StatusSnapdVerified
	p1Edited.Metadata.LatestChanges = "Maintainer verified vectors."
	p1Edited.Metadata.LastChanged = time.Now().UTC().Format(time.RFC3339)

	updated1, err := st.UpdatePreset(ctx, p1Edited)
	if err != nil {
		t.Fatalf("UpdatePreset failed: %v", err)
	}
	if updated1.Status != preset.StatusSnapdVerified || updated1.Description != "BCA QRIS v1.0 (Verified)" {
		t.Fatalf("unexpected updated preset: %+v", updated1)
	}

	// UpsertPreset idempotency check.
	if _, err := st.UpsertPreset(ctx, p2); err != nil {
		t.Fatalf("UpsertPreset existing failed: %v", err)
	}

	fetched, err := st.GetPreset(ctx, "bca", "qris-mpm", "1.0.0")
	if err != nil || fetched.Status != preset.StatusSnapdVerified {
		t.Fatalf("GetPreset failed: %+v err=%v", fetched, err)
	}

	if _, err := st.GetPreset(ctx, "bca", "unknown", "9.9.9"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	pMissing := p1
	pMissing.Metadata.Version = "9.9.9"
	if _, err := st.UpdatePreset(ctx, pMissing); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on UpdatePreset missing row, got %v", err)
	}

	all, err := st.ListPresets(ctx, preset.ListFilter{Slug: "bca", Status: preset.StatusSnapdVerified})
	if err != nil || len(all) != 2 {
		t.Fatalf("expected 2 snapd_verified bca presets, got %d err=%v", len(all), err)
	}
	vaOnly, err := st.ListPresets(ctx, preset.ListFilter{PaymentMethod: "virtual-account"})
	if err != nil || len(vaOnly) != 1 {
		t.Fatalf("expected 1 virtual-account preset, got %d err=%v", len(vaOnly), err)
	}

	// Multi-tenant workspace custom preset isolation: Tenant A's custom preset is invisible to Tenant B and default.
	tenantACtx := store.WithTenant(ctx, "ws_merchant_a")
	tenantBCtx := store.WithTenant(ctx, "ws_merchant_b")

	customA := p1
	customA.Metadata.Slug = "bjb"
	customA.Metadata.Version = "1.2.0"
	customA.Metadata.Status = preset.StatusWorkspaceCustom
	recA, err := st.CreatePreset(tenantACtx, customA)
	if err != nil || recA.TenantID != "ws_merchant_a" || recA.Status != preset.StatusWorkspaceCustom {
		t.Fatalf("expected tenant A custom preset saved with ws_merchant_a, got %+v err=%v", recA, err)
	}

	// Tenant B cannot see Tenant A's custom preset via GetPreset or ListPresets, and CAN create the same coordinates independently.
	if _, err := st.GetPreset(tenantBCtx, "bjb", "qris-mpm", "1.2.0"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound when Tenant B reads Tenant A custom preset, got %v", err)
	}
	listB, err := st.ListPresets(tenantBCtx, preset.ListFilter{Slug: "bjb"})
	if err != nil || len(listB) != 0 {
		t.Fatalf("expected 0 bjb presets visible to Tenant B, got %d err=%v", len(listB), err)
	}
	if _, err := st.CreatePreset(tenantBCtx, customA); err != nil {
		t.Fatalf("expected Tenant B to create its own bjb 1.2.0 without colliding with Tenant A, got %v", err)
	}
	listA, err := st.ListPresets(tenantACtx, preset.ListFilter{Slug: "bjb"})
	if err != nil || len(listA) != 1 {
		t.Fatalf("expected 1 bjb preset visible to Tenant A, got %d err=%v", len(listA), err)
	}
}

// TestConnectionEndpointsKeyRotationGraceAndAudit tests connections, 24h grace rotation, API keys, and audit logs.
//
// Purpose: Verifies immutable profile snapshots, atomic VERIFY_ONLY rotation, API key hashing, and 0-secret audit trails.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestConnectionEndpointsKeyRotationGraceAndAudit(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Nationalnobu Tbk",
		Slug:          "nobu",
		PaymentMethod: "qris-mpm",
		Version:       "1.4.5",
		Description:   "Nobu QRIS MPM v1.4.5",
		Status:        preset.StatusSnapdVerified,
		LatestChanges: "Verified",
		Source: preset.SourceInfo{
			Type:  preset.SourcePDFDocumentation,
			Title: "Nobu QRIS Spec v1.4.5",
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	rawYAML, _ := preset.MarshalYAML(p)
	hash, _ := preset.ComputeSHA256(p)

	conn, err := st.CreateConnection(ctx, store.ConnectionRecord{
		Alias:               "nobu-qris",
		BankSlug:            p.Metadata.Slug,
		BankName:            p.Metadata.BankName,
		PaymentMethod:       p.Metadata.PaymentMethod,
		PresetVersion:       p.Metadata.Version,
		ProfileYAMLSnapshot: string(rawYAML),
		ProfileHashSHA256:   hash,
		AntiReplayWindowSec: 300,
		RotationGraceHours:  24,
	})
	if err != nil {
		t.Fatalf("CreateConnection failed: %v", err)
	}
	if _, err := st.CreateConnection(ctx, conn); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate connection alias, got %v", err)
	}

	// Upsert sandbox endpoint credentials metadata.
	ep, err := st.UpsertPartnerEndpoint(ctx, store.PartnerEndpointRecord{
		ConnectionID:      conn.ID,
		Environment:       store.EnvSandbox,
		OutboundBaseURL:   "https://sandbox-api.nobubank.com",
		OutboundClientKey: "nobu-out-sbx",
		OutboundPartnerID: "partner-0071",
		PartnerCode:       "0071",
		InboundClientKey:  "pjp-in-sbx",
		InboundPartnerID:  "pjp-partner-sbx",
	})
	if err != nil || ep.OutboundPartnerID != "partner-0071" {
		t.Fatalf("UpsertPartnerEndpoint failed: %+v err=%v", ep, err)
	}
	if err := st.SetConnectionEnvStatus(ctx, conn.ID, store.EnvSandbox, store.StatusActive); err != nil {
		t.Fatalf("SetConnectionEnvStatus sandbox failed: %v", err)
	}
	if err := st.SetConnectionEnvStatus(ctx, conn.ID, store.EnvProduction, store.StatusActive); err != nil {
		t.Fatalf("SetConnectionEnvStatus prod failed: %v", err)
	}

	gotEP, err := st.GetPartnerEndpoint(ctx, conn.ID, store.EnvSandbox)
	if err != nil || gotEP.OutboundBaseURL != "https://sandbox-api.nobubank.com" {
		t.Fatalf("GetPartnerEndpoint failed: %+v err=%v", gotEP, err)
	}

	// Rotate key v1 -> v2 with 24h Grace Period!
	now := time.Now().UTC()
	kv1, err := st.RotateKeyVersion(ctx, store.KeyVersionRecord{
		ConnectionID:      conn.ID,
		Environment:       store.EnvSandbox,
		KeyRole:           store.KeyRoleInboundCallbackHMAC,
		Provider:          "local-vault",
		EncryptedEnvelope: []byte(`{"v":1}`),
	}, 24*time.Hour, now)
	if err != nil || kv1.Version != 1 || kv1.State != store.KeyStateActive {
		t.Fatalf("RotateKeyVersion v1 failed: %+v err=%v", kv1, err)
	}

	kv2, err := st.RotateKeyVersion(ctx, store.KeyVersionRecord{
		ConnectionID:      conn.ID,
		Environment:       store.EnvSandbox,
		KeyRole:           store.KeyRoleInboundCallbackHMAC,
		Provider:          "local-vault",
		EncryptedEnvelope: []byte(`{"v":2}`),
	}, 24*time.Hour, now)
	if err != nil || kv2.Version != 2 || kv2.State != store.KeyStateActive {
		t.Fatalf("RotateKeyVersion v2 failed: %+v err=%v", kv2, err)
	}

	active, err := st.GetActiveKeyVersion(ctx, conn.ID, store.EnvSandbox, store.KeyRoleInboundCallbackHMAC)
	if err != nil || active.Version != 2 {
		t.Fatalf("expected active version 2, got %+v err=%v", active, err)
	}

	// During 24h grace period, ListVerifiableKeyVersions returns BOTH v2 (ACTIVE) and v1 (VERIFY_ONLY)!
	verifiable, err := st.ListVerifiableKeyVersions(ctx, conn.ID, store.EnvSandbox, store.KeyRoleInboundCallbackHMAC, now.Add(2*time.Hour))
	if err != nil || len(verifiable) != 2 || verifiable[0].Version != 2 || verifiable[1].Version != 1 || verifiable[1].State != store.KeyStateVerifyOnly {
		t.Fatalf("expected [v2 ACTIVE, v1 VERIFY_ONLY], got %+v err=%v", verifiable, err)
	}

	// After 25h, ExpireVerifyOnlyKeys retires v1 and ListVerifiableKeyVersions returns ONLY v2!
	retiredCount, err := st.ExpireVerifyOnlyKeys(ctx, now.Add(25*time.Hour))
	if err != nil || retiredCount != 1 {
		t.Fatalf("expected 1 retired key version, got %d err=%v", retiredCount, err)
	}
	verifiableAfter, err := st.ListVerifiableKeyVersions(ctx, conn.ID, store.EnvSandbox, store.KeyRoleInboundCallbackHMAC, now.Add(25*time.Hour))
	if err != nil || len(verifiableAfter) != 1 || verifiableAfter[0].Version != 2 {
		t.Fatalf("expected only v2 after grace expiration, got %+v err=%v", verifiableAfter, err)
	}

	// Pause connection emergency freeze test.
	if err := st.UpdateConnectionStatus(ctx, "nobu-qris", store.StatusPaused); err != nil {
		t.Fatalf("UpdateConnectionStatus failed: %v", err)
	}
	pausedConn, err := st.GetConnectionByAlias(ctx, "nobu-qris")
	if err != nil || pausedConn.Status != store.StatusPaused {
		t.Fatalf("expected PAUSED connection, got %+v err=%v", pausedConn, err)
	}
	conns, err := st.ListConnections(ctx)
	if err != nil || len(conns) != 1 {
		t.Fatalf("expected 1 connection in ListConnections, got %d err=%v", len(conns), err)
	}

	// App API Keys CRUD & revocation.
	apiKey, err := st.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{
		Name:               "payment-service-sbx",
		KeyPrefix:          "snap_test_123456",
		KeyHashSHA256:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Environment:        store.EnvSandbox,
		AllowedConnections: []string{"nobu-qris"},
		AllowedDirections:  []string{store.DirectionOutbound, store.DirectionInbound},
	})
	if err != nil {
		t.Fatalf("CreateAppAPIKey failed: %v", err)
	}

	foundKey, err := st.GetAppAPIKeyByHash(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil || foundKey.ID != apiKey.ID {
		t.Fatalf("GetAppAPIKeyByHash failed: %+v err=%v", foundKey, err)
	}
	if err := st.TouchAppAPIKeyUsage(ctx, apiKey.ID, now); err != nil {
		t.Fatalf("TouchAppAPIKeyUsage failed: %v", err)
	}
	keys, err := st.ListAppAPIKeys(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListAppAPIKeys failed: len=%d err=%v", len(keys), err)
	}
	if err := st.RevokeAppAPIKey(ctx, apiKey.ID); err != nil {
		t.Fatalf("RevokeAppAPIKey failed: %v", err)
	}
	if err := st.RevokeAppAPIKey(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound revoking missing key, got %v", err)
	}

	// Audit Events append & query.
	if err := st.AppendAuditEvent(ctx, store.AuditEventRecord{
		AppAPIKeyID:     new(apiKey.ID),
		Actor:           "appkey:payment-service-sbx",
		Action:          "INBOUND_VERIFY_CALLBACK",
		ConnectionAlias: "nobu-qris",
		Environment:     store.EnvSandbox,
		Direction:       store.DirectionInbound,
		MethodPath:      "POST /v1.0/qr/qr-mpm-notify",
		KeyVersion:      2,
		Result:          "INVALID_SIGNATURE",
		ReasonCode:      "TRAILING_SLASH_MISSING",
		DiagnosisHint:   "Path masuk kurang trailing \"/\" di akhir URL.",
		LatencyMs:       5,
	}); err != nil {
		t.Fatalf("AppendAuditEvent failed: %v", err)
	}

	events, err := st.ListAuditEvents(ctx, "nobu-qris", 20)
	if err != nil || len(events) != 1 || events[0].ReasonCode != "TRAILING_SLASH_MISSING" {
		t.Fatalf("ListAuditEvents failed: %+v err=%v", events, err)
	}
}

// TestPostgresStoreNegativeAndZeroGraceBranches exercises error branches, zero-grace retirement, and missing lookups.
//
// Purpose: Ensures internal/store exceeds 90% coverage against real Testcontainers PostgreSQL.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPostgresStoreNegativeAndZeroGraceBranches(t *testing.T) {
	ctx := t.Context()

	if _, err := store.NewPostgresStore(ctx, ""); err == nil {
		t.Fatal("expected error for empty DSN")
	}
	if _, err := store.NewPostgresStore(ctx, "postgres://bad:bad@127.0.0.1:1/bad?connect_timeout=1"); err == nil {
		t.Fatal("expected error for unreachable PostgreSQL port")
	}

	st := newCleanStore(t)

	// Invalid preset rejected before SQL insert/update/upsert.
	if _, err := st.CreatePreset(ctx, preset.BankPreset{}); err == nil {
		t.Fatal("expected error inserting invalid preset")
	}
	if _, err := st.UpdatePreset(ctx, preset.BankPreset{}); err == nil {
		t.Fatal("expected error updating invalid preset")
	}
	if _, err := st.UpsertPreset(ctx, preset.BankPreset{}); err == nil {
		t.Fatal("expected error upserting invalid preset")
	}

	// Missing connection, endpoint, and key lookups.
	const missingUUID = "00000000-0000-0000-0000-000000000000"
	if _, err := st.GetConnectionByAlias(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetConnectionByAlias, got %v", err)
	}
	if err := st.UpdateConnectionStatus(ctx, "missing", store.StatusPaused); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on UpdateConnectionStatus, got %v", err)
	}
	if err := st.SetConnectionEnvStatus(ctx, missingUUID, "invalid-env", store.StatusActive); err == nil {
		t.Fatal("expected error on invalid environment in SetConnectionEnvStatus")
	}
	if err := st.SetConnectionEnvStatus(ctx, missingUUID, store.EnvSandbox, store.StatusActive); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on SetConnectionEnvStatus missing ID, got %v", err)
	}
	if _, err := st.GetPartnerEndpoint(ctx, missingUUID, store.EnvSandbox); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetPartnerEndpoint, got %v", err)
	}
	if _, err := st.GetActiveKeyVersion(ctx, missingUUID, store.EnvSandbox, store.KeyRoleOutboundRSA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetActiveKeyVersion, got %v", err)
	}
	if _, err := st.GetAppAPIKeyByHash(ctx, "deadbeef"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetAppAPIKeyByHash, got %v", err)
	}

	// Zero-grace RotateKeyVersion immediately retires old ACTIVE version instead of VERIFY_ONLY!
	conn, err := st.CreateConnection(ctx, store.ConnectionRecord{
		Alias:               "zero-grace-conn",
		BankSlug:            "bca",
		BankName:            "BCA",
		PaymentMethod:       "qris-mpm",
		PresetVersion:       "2.0.0",
		ProfileYAMLSnapshot: "apiVersion: snapd.cloud/v1",
		ProfileHashSHA256:   "1234",
	})
	if err != nil {
		t.Fatalf("CreateConnection failed: %v", err)
	}
	if _, err := st.RotateKeyVersion(ctx, store.KeyVersionRecord{
		ConnectionID: conn.ID,
		Environment:  store.EnvSandbox,
		KeyRole:      store.KeyRoleOutboundHMAC,
		Provider:     "local-vault",
	}, 0, time.Time{}); err != nil {
		t.Fatalf("RotateKeyVersion v1 failed: %v", err)
	}
	if _, err := st.RotateKeyVersion(ctx, store.KeyVersionRecord{
		ConnectionID: conn.ID,
		Environment:  store.EnvSandbox,
		KeyRole:      store.KeyRoleOutboundHMAC,
		Provider:     "local-vault",
	}, 0, time.Time{}); err != nil {
		t.Fatalf("RotateKeyVersion v2 with 0 grace failed: %v", err)
	}
	verifiable, err := st.ListVerifiableKeyVersions(ctx, conn.ID, store.EnvSandbox, store.KeyRoleOutboundHMAC, time.Time{})
	if err != nil || len(verifiable) != 1 || verifiable[0].Version != 2 {
		t.Fatalf("expected only v2 ACTIVE when rotated with 0 grace, got %+v err=%v", verifiable, err)
	}
	if _, err := st.ExpireVerifyOnlyKeys(ctx, time.Time{}); err != nil {
		t.Fatalf("ExpireVerifyOnlyKeys zero time failed: %v", err)
	}
}

// TestPostgresStoreNilDefaultsAndDuplicateAppKey covers nil slice defaults and unique hash conflict on app_api_keys.
//
// Purpose: Pushes internal/store statement coverage above 90% on real Testcontainers PostgreSQL.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPostgresStoreNilDefaultsAndDuplicateAppKey(t *testing.T) {
	var nilStore *store.PostgresStore
	nilStore.Close()

	st := newCleanStore(t)
	ctx := t.Context()

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Nil Defaults",
		Slug:          "nil-def",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Preset without contributors",
		LatestChanges: "Init",
		Source:        preset.SourceInfo{Type: preset.SourcePDFDocumentation, Title: "Doc"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	p.Metadata.Source.Contributors = nil
	if _, err := st.CreatePreset(ctx, p); err != nil {
		t.Fatalf("CreatePreset with nil contributors failed: %v", err)
	}

	k1, err := st.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{
		Name:          "default-slices-key",
		KeyPrefix:     "snap_test_abcd",
		KeyHashSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Environment:   store.EnvSandbox,
	})
	if err != nil || len(k1.AllowedConnections) != 0 || len(k1.AllowedDirections) != 0 {
		t.Fatalf("CreateAppAPIKey nil slices failed: %+v err=%v", k1, err)
	}
	if _, err := st.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{
		Name:          "dup-hash-key",
		KeyPrefix:     "snap_test_abcd",
		KeyHashSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Environment:   store.EnvSandbox,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate KeyHashSHA256, got %v", err)
	}

	if err := st.AppendAuditEvent(ctx, store.AuditEventRecord{
		Actor:           "system",
		Action:          "BOOT",
		ConnectionAlias: "all",
		Environment:     "all",
		Direction:       "ADMIN",
		MethodPath:      "/healthz",
		Result:          "OK",
		ReasonCode:      "OK",
	}); err != nil {
		t.Fatalf("AppendAuditEvent with zero OccurredAt failed: %v", err)
	}
}

// TestPostgresStoreClosedPoolErrorsAndAutoLastChanged exercises closed-pool error paths and empty LastChanged defaults.
//
// Purpose: Pushes internal/store statement coverage above 90% on real Testcontainers PostgreSQL.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPostgresStoreClosedPoolErrorsAndAutoLastChanged(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Auto DB TS",
		Slug:          "auto-db-ts",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Auto DB timestamp",
		LatestChanges: "Init",
		Source:        preset.SourceInfo{Type: preset.SourcePDFDocumentation, Title: "Doc"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	p.Metadata.LastChanged = ""
	if _, err := st.CreatePreset(ctx, p); err != nil {
		t.Fatalf("CreatePreset empty LastChanged failed: %v", err)
	}

	// Close pool and verify query methods fail closed with errors rather than panicking.
	st.Close()
	if err := st.Migrate(ctx); err == nil {
		t.Fatal("expected Migrate error on closed pool")
	}
	if _, err := st.ListPresets(ctx, preset.ListFilter{}); err == nil {
		t.Fatal("expected ListPresets error on closed pool")
	}
	if _, err := st.ListConnections(ctx); err == nil {
		t.Fatal("expected ListConnections error on closed pool")
	}
	if _, err := st.ListAppAPIKeys(ctx); err == nil {
		t.Fatal("expected ListAppAPIKeys error on closed pool")
	}
	if _, err := st.ListAuditEvents(ctx, "", 10); err == nil {
		t.Fatal("expected ListAuditEvents error on closed pool")
	}
	if _, err := st.ListVerifiableKeyVersions(ctx, "00000000-0000-0000-0000-000000000000", store.EnvSandbox, store.KeyRoleOutboundRSA, time.Time{}); err == nil {
		t.Fatal("expected ListVerifiableKeyVersions error on closed pool")
	}
	if _, err := st.RotateKeyVersion(ctx, store.KeyVersionRecord{}, time.Hour, time.Time{}); err == nil {
		t.Fatal("expected RotateKeyVersion error on closed pool")
	}
	if _, err := st.ExpireVerifyOnlyKeys(ctx, time.Time{}); err == nil {
		t.Fatal("expected ExpireVerifyOnlyKeys error on closed pool")
	}
}

// TestPostgresStoreTenantKeyEnvelopeRewrapAndAuditBatch tests tenant envelope listing/updating and pipelined audit batches.
//
// Purpose: Verifies ListTenantKeyEnvelopes, UpdateKeyVersionEnvelope, and AppendAuditEventsBatch on real PostgreSQL 17.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPostgresStoreTenantKeyEnvelopeRewrapAndAuditBatch(t *testing.T) {
	st := newCleanStore(t)
	tenantCtx := store.WithTenant(t.Context(), "ws-rewrap-test")

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Partner Rewrap",
		Slug:          "partner-rewrap",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Rewrap test preset",
		LatestChanges: "Initial",
		Source:        preset.SourceInfo{Type: preset.SourceWebDocumentation, Title: "Spec", URL: "https://developer.partner.id/snap"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	createdPreset, err := st.CreatePreset(tenantCtx, p)
	if err != nil {
		t.Fatalf("CreatePreset failed: %v", err)
	}
	conn, err := st.CreateConnection(tenantCtx, store.ConnectionRecord{
		Alias:               "rewrap-qris",
		BankSlug:            createdPreset.Slug,
		BankName:            createdPreset.BankName,
		PaymentMethod:       createdPreset.PaymentMethod,
		PresetVersion:       createdPreset.Version,
		ProfileYAMLSnapshot: createdPreset.SchemaYAML,
		ProfileHashSHA256:   createdPreset.SchemaHash,
	})
	if err != nil {
		t.Fatalf("CreateConnection failed: %v", err)
	}

	kv, err := st.RotateKeyVersion(tenantCtx, store.KeyVersionRecord{
		ConnectionID:      conn.ID,
		Environment:       store.EnvSandbox,
		KeyRole:           store.KeyRoleOutboundHMAC,
		Provider:          "local-vault",
		EncryptedEnvelope: []byte(`{"version":1,"kekId":"shared-kek"}`),
	}, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("RotateKeyVersion failed: %v", err)
	}

	envelopes, err := st.ListTenantKeyEnvelopes(tenantCtx, "ws-rewrap-test")
	if err != nil || len(envelopes) != 1 || envelopes[0].ConnectionAlias != "rewrap-qris" {
		t.Fatalf("ListTenantKeyEnvelopes unexpected result: %+v err=%v", envelopes, err)
	}

	if err := st.UpdateKeyVersionEnvelope(tenantCtx, kv.ID, "aws-kms", []byte(`{"version":2,"kekId":"cmk-ded-01"}`)); err != nil {
		t.Fatalf("UpdateKeyVersionEnvelope failed: %v", err)
	}
	if err := st.UpdateKeyVersionEnvelope(tenantCtx, kv.ID, "aws-kms", nil); err == nil {
		t.Fatal("expected error for empty re-wrapped envelope")
	}
	if err := st.UpdateKeyVersionEnvelope(tenantCtx, "00000000-0000-0000-0000-000000000000", "aws-kms", []byte(`{}`)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown key version ID, got %v", err)
	}

	updated, err := st.GetActiveKeyVersion(tenantCtx, conn.ID, store.EnvSandbox, store.KeyRoleOutboundHMAC)
	if err != nil || updated.Provider != "aws-kms" || string(updated.EncryptedEnvelope) != `{"version":2,"kekId":"cmk-ded-01"}` {
		t.Fatalf("GetActiveKeyVersion post-rewrap mismatch: %+v err=%v", updated, err)
	}

	// Empty batch is a safe no-op; populated batch persists all events in one round-trip.
	if err := st.AppendAuditEventsBatch(tenantCtx, nil); err != nil {
		t.Fatalf("empty AppendAuditEventsBatch failed: %v", err)
	}
	if err := st.AppendAuditEventsBatch(tenantCtx, []store.AuditEventRecord{
		{Actor: "key-1", Action: "SIGN_OUTBOUND", ConnectionAlias: "rewrap-qris", Environment: "sandbox", Direction: "OUTBOUND", MethodPath: "POST /v1", Result: "OK", ReasonCode: "OK"},
		{Actor: "key-1", Action: "VERIFY_INBOUND", ConnectionAlias: "rewrap-qris", Environment: "sandbox", Direction: "INBOUND", MethodPath: "POST /notify", Result: "OK", ReasonCode: "OK"},
	}); err != nil {
		t.Fatalf("AppendAuditEventsBatch failed: %v", err)
	}
	events, err := st.ListAuditEvents(tenantCtx, "rewrap-qris", 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 batch-inserted audit events, got %d err=%v", len(events), err)
	}
}

// TestConcurrentCredentialIssuance proves first-writer protection and rollback.
//
// Purpose: Keep partial or repeated handoffs out of partner metadata and audit.
// Inputs: Fresh PostgreSQL connection and simulated sealed key records.
// Outputs: Exactly one successful concurrent issuer and one matching audit event.
func TestConcurrentCredentialIssuance(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	conn, err := st.CreateConnection(ctx, store.ConnectionRecord{Alias: "partner"})
	if err != nil {
		t.Fatal(err)
	}
	key := store.KeyVersionRecord{ConnectionID: conn.ID, Environment: "sandbox", KeyRole: store.KeyRoleInboundCallbackHMAC, Provider: "local-vault", EncryptedEnvelope: []byte("sealed")}
	if err := st.IssueCredentials(ctx, conn, "sandbox", "rollback", []store.KeyVersionRecord{key, key}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("expected duplicate role conflict")
	}
	if _, err := st.GetPartnerEndpoint(ctx, conn.ID, "sandbox"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("partial endpoint")
	}
	if _, err := st.GetActiveKeyVersion(ctx, conn.ID, "sandbox", key.KeyRole); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("partial envelope")
	}
	if taken, err := st.CredentialConflict(ctx, conn.ID, "sandbox", true, []string{key.KeyRole}); err != nil || taken {
		t.Fatal("rollback blocked issuance")
	}
	results := make(chan error, 4)
	for range cap(results) {
		go func() {
			results <- st.IssueCredentials(ctx, conn, "sandbox", "partner-id", []store.KeyVersionRecord{key})
		}()
	}
	accepted := 0
	for range cap(results) {
		if err := <-results; err == nil {
			accepted++
		} else if !errors.Is(err, store.ErrConflict) {
			t.Error(err)
		}
	}
	for _, tt := range []struct {
		env    string
		client bool
		roles  []string
		want   bool
	}{
		{"sandbox", true, nil, true},
		{"sandbox", false, []string{key.KeyRole}, true},
		{"sandbox", false, []string{store.KeyRoleOutboundRSA}, false},
		{"production", true, []string{key.KeyRole}, false},
	} {
		if taken, err := st.CredentialConflict(ctx, conn.ID, tt.env, tt.client, tt.roles); err != nil || taken != tt.want {
			t.Fatalf("conflict=%t want=%t err=%v", taken, tt.want, err)
		}
	}
	events, err := st.ListAuditEvents(ctx, conn.Alias, 10)
	if err != nil || accepted != 1 || len(events) != 1 || events[0].Action != "CREDENTIALS_GENERATED" {
		t.Fatal("non-atomic generation")
	}
	saved, err := st.GetActiveKeyVersion(ctx, conn.ID, "sandbox", key.KeyRole)
	if err != nil || saved.Version != 1 || string(saved.EncryptedEnvelope) != "sealed" {
		t.Fatal("wrong key version")
	}
	if _, err := st.GetPartnerEndpoint(ctx, conn.ID, "production"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("environment leak")
	}
}
