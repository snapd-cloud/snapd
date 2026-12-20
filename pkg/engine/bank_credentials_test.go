package engine_test

import (
	"context"
	"crypto/rsa"
	"errors"
	"path/filepath"
	"testing"
	"time"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// wib formats t as a SNAP X-TIMESTAMP in UTC+7.
//
// Purpose: Shared timestamp formatting for inbound verification tests.
// Inputs: t.
// Outputs: RFC 3339 timestamp with +07:00 offset.
func wib(t time.Time) string {
	return t.In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02T15:04:05-07:00")
}

// TestSharedBankCredentialAcrossConnections proves one credential serves several payment methods of a bank.
//
// Purpose: Configure once, rotate once, and every connection of the bank follows; Production is activated per connection
// and a connection may override the base URL it calls.
// Inputs: t.
// Outputs: None.
func TestSharedBankCredentialAcrossConnections(t *testing.T) {
	eng, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		req  engine.CreateBankCredentialRequest
		want error
	}{
		{engine.CreateBankCredentialRequest{Name: "x", BankSlug: "nobu"}, engine.ErrInvalidRequest},
		{engine.CreateBankCredentialRequest{Name: "-nobu", BankSlug: "nobu"}, engine.ErrInvalidRequest},
		{engine.CreateBankCredentialRequest{Name: "nobu_main", BankSlug: "nobu"}, engine.ErrInvalidRequest},
		{engine.CreateBankCredentialRequest{Name: "nobu-main", BankSlug: "nobu", SandboxGraceHours: new(721)}, engine.ErrInvalidRequest},
		{engine.CreateBankCredentialRequest{Name: "nobu-main", BankSlug: "missing-bank"}, engine.ErrNotAvailable},
	} {
		if _, err := eng.CreateBankCredential(ctx, tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("create %+v: want %v got %v", tc.req, tc.want, err)
		}
	}
	cred, err := eng.CreateBankCredential(ctx, engine.CreateBankCredentialRequest{Name: " Nobu-Main ", BankSlug: "nobu", Description: "Nobu SNAP"})
	if err != nil || cred.Name != "nobu-main" || cred.BankName == "" {
		t.Fatalf("create credential: %+v %v", cred, err)
	}
	if _, err := eng.CreateBankCredential(ctx, engine.CreateBankCredentialRequest{Name: "nobu-main", BankSlug: "nobu"}); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}

	qris, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5", Credential: "nobu-main"})
	if err != nil || qris.CredentialName != "nobu-main" || qris.SandboxStatus != store.StatusUnconfigured {
		t.Fatalf("connection 1: %+v %v", qris, err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "bca-qris", BankSlug: "bca", PaymentMethod: "qris-mpm", PresetVersion: "2.0.0", Credential: "nobu-main"}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("cross-bank credential: %v", err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-x", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5", Credential: "missing"}); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("missing credential: %v", err)
	}

	bankKey, _ := snapcrypto.GenerateRSAKeyPair(2048)
	bankPEM, _ := snapcrypto.EncodePublicKeyPEM(&bankKey.PublicKey)
	cfg, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-main", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:       "https://sandbox.nobu.test/",
		OutboundClientKey:     "nobu-ck",
		OutboundClientSecret:  "9ef0539f-b84a-4dad-98ef-bb5686006fe9",
		BankPublicKeyPEM:      string(bankPEM),
		InboundCallbackSecret: "11111111-2222-3333-4444-555555555555",
		GenerateOutboundRSA:   true,
		Actor:                 "alice",
	})
	if err != nil || cfg.CredentialVersion != 1 || cfg.Rotated || cfg.Credential != "nobu-main" {
		t.Fatalf("configure: %+v %v", cfg, err)
	}

	// A second connection created after configuration starts with Sandbox active.
	emoney, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-emoney", BankSlug: "nobu", PaymentMethod: "emoney-inquiry", PresetVersion: "2.4.0", Credential: "nobu-main"})
	if err != nil || emoney.SandboxStatus != store.StatusActive {
		t.Fatalf("connection 2: %+v %v", emoney, err)
	}
	detail, err := eng.GetBankCredential(ctx, "nobu-main")
	sbx := detail.Environments[store.EnvSandbox]
	if err != nil || len(detail.Connections) != 2 || !sbx.Configured || sbx.Active.Version != 1 || sbx.Active.OutboundBaseURL != "https://sandbox.nobu.test" ||
		sbx.Active.InboundClientKey != "nobu-ck" || sbx.Active.OutboundPartnerID != "nobu-ck" || sbx.GraceHours != 24 || sbx.GraceSource != engine.GraceSourceDefault ||
		detail.Environments[store.EnvProduction].Configured {
		t.Fatalf("detail: %+v %v", detail, err)
	}
	if _, err := eng.GetBankCredential(ctx, "missing"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("missing detail: %v", err)
	}
	list, err := eng.ListBankCredentials(ctx)
	if err != nil || len(list) != 1 || list[0].Credential.Name != "nobu-main" {
		t.Fatalf("list: %+v %v", list, err)
	}

	// Both connections sign with the shared key; one overrides its base URL.
	sbxKey, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "svc", Environment: store.EnvSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetConnectionBaseURL(ctx, "nobu-emoney", store.EnvSandbox, "ftp://bad"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("bad base url: %v", err)
	}
	if _, err := eng.SetConnectionBaseURL(ctx, "nobu-emoney", "staging", ""); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("bad env: %v", err)
	}
	if _, err := eng.SetConnectionBaseURL(ctx, "missing", store.EnvSandbox, ""); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("missing alias: %v", err)
	}
	over, err := eng.SetConnectionBaseURL(ctx, "nobu-emoney", store.EnvSandbox, "https://emoney.nobu.test/")
	if err != nil || over.SandboxBaseURL != "https://emoney.nobu.test" {
		t.Fatalf("override: %+v %v", over, err)
	}
	for alias, want := range map[string]string{"nobu-qris": "https://sandbox.nobu.test/v2.0/access-token/b2b/", "nobu-emoney": "https://emoney.nobu.test/v2.0/access-token/b2b/"} {
		res, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, engine.SignOutboundRequest{Connection: alias, Path: "/v2.0/access-token/b2b/"})
		if err != nil || res.URL != want || res.KeyVersion != 1 {
			t.Fatalf("%s sign: %+v %v", alias, res, err)
		}
	}

	// Production: configured on the credential, activated per connection.
	if _, err := eng.SetConnectionEnvironmentActive(ctx, "nobu-qris", store.EnvProduction, true, "ops"); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("activate unconfigured production: %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-main", store.EnvProduction, engine.ConfigureEnvironmentRequest{OutboundBaseURL: "https://api.nobu.test", OutboundClientKey: "nobu-live"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := eng.SetConnectionEnvironmentActive(ctx, "nobu-qris", store.EnvProduction, true, "ops"); c.ProdStatus != store.StatusActive {
		t.Fatalf("activate: %+v", c)
	}
	conns, _ := eng.ListConnections(ctx)
	for _, c := range conns {
		if c.Alias == "nobu-emoney" && c.ProdStatus != store.StatusUnconfigured {
			t.Fatal("production activation leaked to another connection")
		}
	}
	if c, err := eng.SetConnectionEnvironmentActive(ctx, "nobu-qris", store.EnvProduction, false, "ops"); err != nil || c.ProdStatus != store.StatusUnconfigured {
		t.Fatalf("deactivate: %+v %v", c, err)
	}
	if _, err := eng.SetConnectionEnvironmentActive(ctx, "missing", store.EnvProduction, true, "ops"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("missing alias: %v", err)
	}
	if _, err := eng.SetConnectionEnvironmentActive(ctx, "nobu-qris", "staging", true, "ops"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("bad env: %v", err)
	}

	// One rotation reaches every connection.
	rot, err := eng.RotateBankCredential(ctx, "nobu-main", store.EnvSandbox, engine.RotateBankCredentialRequest{OutboundClientKey: "nobu-ck-2"})
	if err != nil || len(rot.ImpactedConnections) != 2 || rot.Version.Version != 2 {
		t.Fatalf("rotate: %+v %v", rot, err)
	}
	for _, alias := range []string{"nobu-qris", "nobu-emoney"} {
		res, err := eng.SignOutbound(ctx, sbxKey.PlaintextKey, engine.SignOutboundRequest{Connection: alias, Path: "/v2.0/access-token/b2b/"})
		if err != nil || res.Headers["X-CLIENT-KEY"] != "nobu-ck-2" || res.KeyVersion != 2 {
			t.Fatalf("%s after rotation: %+v %v", alias, res, err)
		}
	}

	// Public key export and handoff metadata are credential-scoped.
	if pemStr, fp, zip, err := eng.ExportCredentialPublicKey(ctx, "nobu-main", store.EnvSandbox); err != nil || pemStr == "" || len(fp) != 64 || len(zip) == 0 {
		t.Fatalf("export: %v", err)
	}
	if meta, err := eng.CredentialMetadata(ctx, "nobu-main", store.EnvSandbox); err != nil || meta.Credential != "nobu-main" || meta.InboundClientKey != "nobu-ck" {
		t.Fatalf("metadata: %+v %v", meta, err)
	}
}

// TestGracePolicyRetireExtendAndUsage covers the per-environment default, the per-credential override, early
// retirement, extension and version usage.
//
// Purpose: Proves the grace resolution order (request > credential > host default > 24h) and the early-end flow.
// Inputs: t.
// Outputs: None.
func TestGracePolicyRetireExtendAndUsage(t *testing.T) {
	ctx := t.Context()
	base, clock := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	eng, err := engine.New(engine.Config{
		Store: base.Store(), Vault: base.Vault(), Now: func() time.Time { return *clock },
		GraceDefault: func(_ context.Context, env string) int {
			if env == store.EnvProduction {
				return 168
			}
			return 12
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}); err != nil {
		t.Fatal(err)
	}
	cred, err := eng.GetBankCredential(ctx, "nobu-qris")
	if err != nil || cred.Environments[store.EnvSandbox].GraceHours != 12 || cred.Environments[store.EnvProduction].GraceHours != 168 {
		t.Fatalf("host defaults: %+v %v", cred.Environments, err)
	}
	if _, err := eng.SetCredentialGracePolicy(ctx, "nobu-qris", store.EnvSandbox, new(721), "a"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("override above 720: %v", err)
	}
	if _, err := eng.SetCredentialGracePolicy(ctx, "nobu-qris", "staging", nil, "a"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("bad env: %v", err)
	}
	if _, err := eng.SetCredentialGracePolicy(ctx, "missing", store.EnvSandbox, nil, "a"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("missing: %v", err)
	}
	if rec, err := eng.SetCredentialGracePolicy(ctx, "nobu-qris", store.EnvSandbox, new(72), "alice"); err != nil || *rec.SandboxGraceHours != 72 {
		t.Fatalf("override: %+v %v", rec, err)
	}
	cred, _ = eng.GetBankCredential(ctx, "nobu-qris")
	if v := cred.Environments[store.EnvSandbox]; v.GraceHours != 72 || v.GraceSource != engine.GraceSourceCredential {
		t.Fatalf("override not applied: %+v", v)
	}

	// Configure, then rotate the callback secret with the credential's 72h policy.
	secretV1, secretV2 := "11111111-2222-3333-4444-555555555555", "77777777-6666-5555-4444-333333333333"
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL: "https://sandbox.nobu.test", OutboundClientKey: "ck", InboundClientKey: "pjp-in", InboundCallbackSecret: secretV1,
	}); err != nil {
		t.Fatal(err)
	}
	// Replacing a filled key slot through configure rotates too.
	cfg, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{InboundCallbackSecret: secretV2})
	if err != nil || !cfg.Rotated || cfg.CredentialVersion != 2 || cfg.GraceHours != 72 {
		t.Fatalf("configure rotation: %+v %v", cfg, err)
	}

	key, _ := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "cb", Environment: store.EnvSandbox})
	rec, _ := eng.GetPreset(ctx, "nobu", "qris-mpm", "1.4.5")
	parsed, _ := preset.ParseYAML([]byte(rec.SchemaYAML))
	callback := func(secret string) engine.VerifyInboundResponse {
		t.Helper()
		ts := wib(*clock)
		sts, err := buildTestCallbackSTS(parsed, "/v1.0/qr/qr-mpm-notify/", "tok", ts, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := snapcrypto.SignHMACSHA512Base64([]byte(secret), sts)
		res, err := eng.VerifyInbound(ctx, key.PlaintextKey, engine.VerifyInboundRequest{
			Connection: "nobu-qris", Method: "POST", Path: "/v1.0/qr/qr-mpm-notify/", Body: `{}`,
			Headers: map[string]string{"Authorization": "Bearer tok", "X-TIMESTAMP": ts, "X-SIGNATURE": sig},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// Same X-CLIENT-KEY, different secret: old and new both verify during the window.
	if r := callback(secretV1); !r.Valid || r.MatchedKeyVersion != 1 {
		t.Fatalf("old secret in grace: %+v", r)
	}
	if r := callback(secretV2); !r.Valid || r.MatchedKeyVersion != 2 {
		t.Fatalf("new secret: %+v", r)
	}

	usage, err := eng.CredentialUsage(ctx, "nobu-qris", store.EnvSandbox, 0)
	if err != nil || len(usage.Versions) != 2 || usage.Versions[0].Version != 2 || usage.Versions[0].Total != 1 ||
		usage.Versions[1].Total != 1 || usage.Versions[1].SafeToRetire || usage.Versions[1].LastSeen == nil {
		t.Fatalf("usage: %+v %v", usage, err)
	}
	if _, err := eng.CredentialUsage(ctx, "nobu-qris", "staging", 0); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("usage bad env: %v", err)
	}

	// Extend: bounded by the 30-day cap; ACTIVE and missing versions are rejected.
	for _, tc := range []struct {
		version int
		hours   int
		want    error
	}{{1, 0, engine.ErrInvalidRequest}, {1, 721, engine.ErrInvalidRequest}, {2, 1, engine.ErrConflict}, {9, 1, engine.ErrNotAvailable}} {
		if _, err := eng.ExtendCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, tc.version, engine.ExtendVersionRequest{Hours: tc.hours}); !errors.Is(err, tc.want) {
			t.Fatalf("extend %+v: %v", tc, err)
		}
	}
	ext, err := eng.ExtendCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, 1, engine.ExtendVersionRequest{Hours: 24, Reason: "bank UAT slipped", Actor: "alice"})
	if err != nil || ext.VerifyUntil.Sub(*ext.SupersededAt) != 96*time.Hour {
		t.Fatalf("extend: %+v %v", ext, err)
	}

	// Retire requires a reason; afterwards the old secret fails at once.
	if _, err := eng.RetireCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, 1, engine.RetireVersionRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("retire without reason: %v", err)
	}
	if _, err := eng.RetireCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, 2, engine.RetireVersionRequest{Reason: "x"}); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("retire ACTIVE: %v", err)
	}
	retired, err := eng.RetireCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, 1, engine.RetireVersionRequest{Reason: "Nobu confirmed the switch", Actor: "alice"})
	if err != nil || retired.State != store.KeyStateRetired || retired.RetiredBy != "alice" {
		t.Fatalf("retire: %+v %v", retired, err)
	}
	if r := callback(secretV1); r.Valid {
		t.Fatalf("retired secret still verifies: %+v", r)
	}
	if r := callback(secretV2); !r.Valid {
		t.Fatalf("active secret: %+v", r)
	}
	if _, err := eng.RetireCredentialVersion(ctx, "nobu-qris", store.EnvSandbox, 1, engine.RetireVersionRequest{Reason: "again"}); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("retire twice: %v", err)
	}
	versions, err := eng.ListCredentialVersions(ctx, "nobu-qris", store.EnvSandbox)
	if err != nil || len(versions) != 2 || versions[1].RetireReason != "Nobu confirmed the switch" {
		t.Fatalf("history: %+v %v", versions, err)
	}

	// Clearing the override falls back to the host default; a per-rotation grace wins over both.
	if _, err := eng.SetCredentialGracePolicy(ctx, "nobu-qris", store.EnvSandbox, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	rot, err := eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{GenerateInboundCallbackSecret: true})
	if err != nil || rot.GraceHours != 12 {
		t.Fatalf("default grace: %+v %v", rot, err)
	}
	rot, err = eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{GenerateInboundCallbackSecret: true, GraceHours: new(720)})
	if err != nil || rot.GraceHours != 720 {
		t.Fatalf("request grace: %+v %v", rot, err)
	}

	// The audit log records policy, rotation, extension and retirement without secrets.
	logs, _ := eng.ListActivityLogs(ctx, "nobu-qris", 100)
	seen := map[string]bool{}
	for _, ev := range logs {
		seen[ev.Action] = true
		for _, secret := range []string{secretV1, secretV2, rot.InboundCallbackSecret} {
			if secret != "" && (ev.DiagnosisHint == secret || ev.MethodPath == secret) {
				t.Fatalf("secret leaked: %+v", ev)
			}
		}
	}
	for _, action := range []string{"CREDENTIAL_GRACE_POLICY_UPDATED", "CREDENTIAL_CONFIGURED", "CREDENTIAL_ROTATED", "CREDENTIAL_VERSION_EXTENDED", "CREDENTIAL_VERSION_RETIRED"} {
		if !seen[action] {
			t.Fatalf("missing audit action %s in %v", action, seen)
		}
	}
}

// TestInboundB2BAcrossClientKeyRotation checks Leg 3 when X-CLIENT-KEY changes and when it stays the same.
//
// Purpose: During a grace window the bank may still send the old X-CLIENT-KEY with the old .pem, or the same
// X-CLIENT-KEY with a new .pem; both must verify and be attributed to the right version.
// Inputs: t.
// Outputs: None.
func TestInboundB2BAcrossClientKeyRotation(t *testing.T) {
	eng, clock := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}); err != nil {
		t.Fatal(err)
	}
	pem := func() (*rsa.PrivateKey, string) {
		k, _ := snapcrypto.GenerateRSAKeyPair(2048)
		p, _ := snapcrypto.EncodePublicKeyPEM(&k.PublicKey)
		return k, string(p)
	}
	k1, p1 := pem()
	k2, p2 := pem()
	k3, p3 := pem()
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL: "https://sbx.test", OutboundClientKey: "ck", InboundClientKey: "bank-a", BankPublicKeyPEM: p1,
	}); err != nil {
		t.Fatal(err)
	}
	// v2: same X-CLIENT-KEY, new .pem. v3: new X-CLIENT-KEY and new .pem.
	if _, err := eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{BankPublicKeyPEM: p2}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{BankPublicKeyPEM: p3, InboundClientKey: "bank-b"}); err != nil {
		t.Fatal(err)
	}
	key, _ := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "gw", Environment: store.EnvSandbox})
	verify := func(signer *rsa.PrivateKey, clientKey string) engine.VerifyInboundResponse {
		t.Helper()
		ts := wib(*clock)
		sig, _ := snapcrypto.SignRSASHA256Base64(signer, []byte(clientKey+"|"+ts))
		res, err := eng.VerifyInbound(ctx, key.PlaintextKey, engine.VerifyInboundRequest{
			Connection: "nobu-qris", Method: "POST", Path: "/v2.0/access-token/b2b/",
			Headers: map[string]string{"X-CLIENT-KEY": clientKey, "X-TIMESTAMP": ts, "X-SIGNATURE": sig},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for _, tc := range []struct {
		signer    *rsa.PrivateKey
		clientKey string
		valid     bool
		version   int
	}{
		{k3, "bank-b", true, 3},  // new client key, new .pem
		{k2, "bank-a", true, 2},  // old client key, newer .pem of v2
		{k1, "bank-a", true, 1},  // old client key, oldest .pem
		{k1, "bank-b", false, 0}, // new client key with a .pem it never had
		{k3, "bank-c", false, 0}, // unknown client key
	} {
		if r := verify(tc.signer, tc.clientKey); r.Valid != tc.valid || r.MatchedKeyVersion != tc.version {
			t.Fatalf("%s: %+v", tc.clientKey, r)
		}
	}
	// After the grace windows close only v3 remains.
	*clock = clock.Add(25 * time.Hour)
	if r := verify(k1, "bank-a"); r.Valid {
		t.Fatalf("expired v1 still valid: %+v", r)
	}
	if r := verify(k3, "bank-b"); !r.Valid || r.MatchedKeyVersion != 3 {
		t.Fatalf("v3 after expiry: %+v", r)
	}
}
