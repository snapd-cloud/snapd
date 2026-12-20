package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

type offlineVault struct{ provider.EnvelopeProvider }

var offline = errors.New("offline vault")

// Purpose: Simulate an unavailable KMS.
// Inputs: Probe context.
// Outputs: Health failure.
func (offlineVault) Health(context.Context) (provider.HealthStatus, error) {
	return provider.HealthStatus{}, offline
}

// Purpose: Simulate failed RSA provisioning.
// Inputs: Provisioning request.
// Outputs: No key and a provider error.
func (offlineVault) CreateRSA(context.Context, provider.CreateRSARequest) (provider.CreatedRSAKey, error) {
	return provider.CreatedRSAKey{}, offline
}

// Purpose: Simulate failed HMAC provisioning.
// Inputs: Provisioning request.
// Outputs: No envelope and a provider error.
func (offlineVault) ProvisionHMAC(context.Context, provider.ProvisionHMACRequest) (provider.ProvisionedHMACKey, error) {
	return provider.ProvisionedHMACKey{}, offline
}

// Purpose: Simulate failed verification at the provider.
// Inputs: Callback material.
// Outputs: Denial and provider error.
func (offlineVault) VerifyHMACEnvelopeBase64(context.Context, []byte, []byte, []byte, string) (bool, error) {
	return false, offline
}

// Purpose: Exercise provisioning, verification and storage failures against real PostgreSQL.
// Inputs: Isolated database, synthetic bank keys and a pinned Nobu profile.
// Outputs: Verifies failed operations do not release credentials or approve callbacks.
func TestEngineDependencyFailures(t *testing.T) {
	ctx := t.Context()
	if engine.CallerIPFromContext(nil) != "" || engine.CallerIPFromContext(engine.WithCallerIP(nil, " 127.0.0.1 ")) != "127.0.0.1" {
		t.Fatal("caller IP")
	}
	root := filepath.Join("..", "..", "presets", "banks")
	e, _ := setupTestEngine(t, root)
	st := e.Store()
	engine.CheckAuditBatch(t, st)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fail := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected operation to fail")
		}
	}
	observer := &signingObserver{}
	fresh := func(v provider.EnvelopeProvider, dir string) *engine.Engine {
		x, err := engine.New(engine.Config{Store: st, Vault: v, Hook: observer, Catalog: preset.NewCatalog(dir)})
		check(err)
		return x
	}
	bad := t.TempDir()
	check(os.WriteFile(filepath.Join(bad, "broken.yaml"), []byte("["), 0o600))
	down := fresh(offlineVault{e.Vault()}, bad)
	_, err := down.Health(ctx)
	fail(err)
	_, err = down.SyncCatalogToStore(ctx)
	fail(err)
	_, err = e.SyncCatalogToStore(ctx)
	check(err)
	const alias, env = "fault", store.EnvSandbox
	p, err := preset.NewCatalog(root).Get("nobu", "qris-mpm", "1.4.5")
	check(err)
	create := engine.CreateConnectionRequest{Alias: alias, BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}
	conn, err := e.CreateConnection(ctx, create)
	check(err)
	create.Alias = "bad\x00"
	_, err = e.CreateConnection(ctx, create)
	fail(err)
	edit := func(patch preset.EditPatch) error {
		_, err := e.EditPresetContribution(ctx, "nobu", "qris-mpm", "1.4.5", patch, "admin")
		return err
	}
	patch := preset.EditPatch{LatestChanges: "update"}
	fail(edit(preset.EditPatch{LatestChanges: "update", Status: new("unknown")}))
	exec("ALTER TABLE bank_presets ADD CONSTRAINT reject_edit CHECK(false) NOT VALID")
	fail(edit(patch))
	exec("ALTER TABLE bank_presets DROP CONSTRAINT reject_edit; UPDATE bank_presets SET schema_yaml='['")
	fail(edit(patch))
	secret := engine.GenerateCredentialsRequest{GenerateClientSecret: true}
	rsa := engine.GenerateCredentialsRequest{GenerateOutboundRSA: true}
	_, err = e.CheckCredentialIssuance(ctx, alias, env, engine.GenerateCredentialsRequest{RSABits: 512})
	fail(err)
	for _, table := range []string{"credential_versions", "key_versions"} {
		func() {
			exec("ALTER TABLE " + table + " RENAME TO unavailable")
			defer exec("ALTER TABLE unavailable RENAME TO " + table)
			if _, err := e.CredentialMetadata(ctx, alias, env); err == nil {
				t.Fatal("missing table")
			}
			if table == "credential_versions" {
				if _, err := e.CheckCredentialIssuance(ctx, alias, env, rsa); err == nil {
					t.Fatal("missing keys")
				}
				_, _, _, err = e.ExportCredentialPublicKey(ctx, alias, env)
				fail(err)
			}
		}()
	}
	exec("UPDATE connections SET profile_yaml_snapshot='['")
	_, err = e.GenerateCredentials(ctx, alias, env, secret)
	fail(err)
	_, err = e.RotateBankCredential(ctx, alias, env, engine.RotateBankCredentialRequest{OutboundClientSecret: "test"})
	fail(err)
	exec("UPDATE connections SET profile_yaml_snapshot='wireRules: {secretPolicy: {allowedByteLengths: [7]}}'")
	_, err = e.GenerateCredentials(ctx, alias, env, secret)
	fail(err)
	exec("UPDATE connections SET profile_yaml_snapshot=$1", strings.ReplaceAll(conn.ProfileYAMLSnapshot, "preserve_verbatim", "require"))
	for _, req := range []engine.GenerateCredentialsRequest{secret, rsa} {
		_, err = down.GenerateCredentials(ctx, alias, env, req)
		fail(err)
	}
	client := engine.GenerateCredentialsRequest{GenerateClientKey: true, ClientKeyGenerator: func() (string, error) { return "invalid\x00", nil }}
	_, err = e.GenerateCredentials(ctx, alias, env, client)
	fail(err)
	client.ClientKeyGenerator = func() (string, error) {
		_, err := e.GenerateCredentials(ctx, alias, env, engine.GenerateCredentialsRequest{GenerateClientKey: true})
		return "loser", err
	}
	if got, err := e.GenerateCredentials(ctx, alias, env, client); !errors.Is(err, engine.ErrConflict) || got.InboundClientKey != "" {
		t.Fatalf("issuance race: %v", err)
	}
	cfg := engine.ConfigureEnvironmentRequest{OutboundBaseURL: "https://example.test", OutboundClientKey: "bad\x00"}
	configure := func() error { _, err := e.ConfigureCredentialEnvironment(ctx, alias, env, cfg); return err }
	fail(configure())
	cfg.OutboundClientKey = "out"
	cfg.GenerateOutboundRSA = true
	cfg.RSABits = 512
	fail(configure())
	cfg.GenerateOutboundRSA = false
	cfg.InboundCallbackSecret = "short"
	fail(configure())
	cfg.InboundCallbackSecret = ""
	exec("ALTER TABLE connections ADD CONSTRAINT reject_update CHECK(false) NOT VALID")
	fail(configure())
	exec("ALTER TABLE connections DROP CONSTRAINT reject_update")
	bank, err := snapcrypto.GenerateRSAKeyPair(2048)
	check(err)
	pub, err := snapcrypto.EncodePublicKeyPEM(&bank.PublicKey)
	check(err)
	cfg.BankPublicKeyPEM = string(pub)
	cfg.InboundClientKey = "bank"
	cfg.InboundCallbackSecret = strings.Repeat("s", 36)
	cfg.GenerateOutboundRSA = true
	cfg.RSABits = 2048
	check(configure())
	issue := engine.IssueAppAPIKeyRequest{Name: "test", Environment: env}
	key, err := e.IssueAppAPIKey(ctx, issue)
	check(err)
	ts := time.Now().UTC().Format(time.RFC3339)
	sig, err := snapcrypto.SignRSASHA256Base64(bank, []byte("bank|"+ts))
	check(err)
	req := engine.VerifyInboundRequest{Connection: alias, Path: "/v2.0/access-token/b2b/", Headers: map[string]string{"X-TIMESTAMP": ts, "X-CLIENT-KEY": "bank", "X-SIGNATURE": sig}}
	verify := func(s *engine.Engine, want bool) error {
		t.Helper()
		got, err := s.VerifyInbound(ctx, key.PlaintextKey, req)
		if got.Valid != want {
			t.Fatalf("valid=%v reason=%v err=%v", got.Valid, got.ReasonCode, err)
		}
		return err
	}
	_, err = e.VerifyInbound(ctx, "bad", req)
	fail(err)
	live := fresh(e.Vault(), root)
	check(verify(live, true))
	if observer.recorded == "" {
		t.Fatal("missing usage")
	}
	exec("ALTER TABLE audit_events ADD CONSTRAINT reject_audit CHECK(false) NOT VALID")
	fail(verify(live, false))
	exec("ALTER TABLE audit_events DROP CONSTRAINT reject_audit")
	req.Headers["X-SIGNATURE"] = "!"
	check(verify(live, false))
	req.Headers["X-SIGNATURE"] = sig
	exec("ALTER TABLE key_versions RENAME TO hidden_keys")
	err = verify(fresh(e.Vault(), root), false)
	exec("ALTER TABLE hidden_keys RENAME TO key_versions")
	fail(err)
	exec("UPDATE key_versions SET public_pem='broken' WHERE key_role IN ('outbound_rsa','inbound_bank_rsa_pub')")
	fail(verify(fresh(e.Vault(), root), false))
	_, _, _, err = e.ExportCredentialPublicKey(ctx, alias, env)
	fail(err)
	req.Path = "/v1.0/qr/qr-mpm-notify/"
	req.Body = "{}"
	req.Headers["Authorization"] = "Bearer synthetic"
	fail(verify(down, false))
	observer.recorded = ""
	check(verify(live, false))
	if observer.recorded == "" {
		t.Fatal("missing mismatch usage")
	}
	st.Close()
	_, err = e.Health(ctx)
	fail(err)
	_, err = e.SyncCatalogToStore(ctx)
	fail(err)
	_, err = e.ContributePreset(ctx, p, "admin")
	fail(err)
	fail(edit(patch))
	fail(configure())
	_, err = e.RotateBankCredential(ctx, alias, env, engine.RotateBankCredentialRequest{})
	fail(err)
	_, _, _, err = e.ExportCredentialPublicKey(ctx, alias, env)
	fail(err)
	fail(e.SetConnectionPaused(ctx, alias, true, "admin"))
	_, err = e.IssueAppAPIKey(ctx, issue)
	fail(err)
	fail(e.RevokeAppAPIKey(ctx, key.Record.ID))
}
