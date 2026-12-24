package engine_test

import (
	"errors"
	"path/filepath"
	"testing"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestPreparedRSAKeySignsOnlyAfterActivation rotates our RSA key the way a bank needs it.
//
// Purpose: The bank verifies Leg 1 with the public key it holds. A new key must therefore wait, with its public part
// readable, until it is activated by name; replaced and discarded keys must never sign.
// Inputs: t (*testing.T).
// Outputs: None.
func TestPreparedRSAKeySignsOnlyAfterActivation(t *testing.T) {
	eng, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PrepareOutboundRSA(ctx, "nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("prepare before the first setup: %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL: "https://sandbox.nobu.test", OutboundClientKey: "nobu-ck", GenerateOutboundRSA: true,
	}); err != nil {
		t.Fatal(err)
	}
	app, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "b2b", Environment: store.EnvSandbox})
	if err != nil {
		t.Fatal(err)
	}
	// signedWith reports whether Leg 1 verifies with the public key the bank holds.
	signedWith := func(pem string) bool {
		t.Helper()
		resp, err := eng.SignOutbound(ctx, app.PlaintextKey, engine.SignOutboundRequest{Connection: "nobu-qris", Path: "/v2.0/access-token/b2b/", Timestamp: "2026-12-19T12:00:00+07:00"})
		if err != nil {
			t.Fatal(err)
		}
		pub, err := snapcrypto.ParsePublicKeyPEM([]byte(pem))
		if err != nil {
			t.Fatal(err)
		}
		ok, _ := snapcrypto.VerifyRSASHA256Base64(pub, []byte("nobu-ck|"+resp.Headers["X-TIMESTAMP"]), resp.Headers["X-SIGNATURE"])
		return ok
	}
	waiting := func() *store.KeyVersionRecord {
		t.Helper()
		d, err := eng.GetBankCredential(ctx, "nobu-qris")
		if err != nil {
			t.Fatal(err)
		}
		return d.Environments[store.EnvSandbox].PreparedRSA
	}
	bankHolds, _, _, err := eng.ExportCredentialPublicKey(ctx, "nobu-qris", store.EnvSandbox)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, env string
		req       engine.PrepareRSARequest
		want      error
	}{
		{"missing", store.EnvSandbox, engine.PrepareRSARequest{}, engine.ErrNotAvailable},
		{"nobu-qris", "uat", engine.PrepareRSARequest{}, engine.ErrInvalidRequest},
		{"nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{RSABits: 1024}, engine.ErrInvalidRequest},
		{"nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{EscrowOutboundRSA: true}, engine.ErrInvalidRequest},
	} {
		if _, err := eng.PrepareOutboundRSA(ctx, tc.name, tc.env, tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("prepare %+v: want %v got %v", tc, tc.want, err)
		}
	}

	replaced, err := eng.PrepareOutboundRSA(ctx, "nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := eng.PrepareOutboundRSA(ctx, "nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{Actor: "rina"})
	if err != nil {
		t.Fatal(err)
	}
	if w := waiting(); w == nil || w.FingerprintSHA256 != next.FingerprintSHA256 || w.PublicPEM != next.PublicPEM {
		t.Fatalf("waiting key: %+v", w)
	}
	if !signedWith(bankHolds) {
		t.Fatal("Leg 1 left the key the bank holds before the new one was activated")
	}

	rotate := func(req engine.RotateBankCredentialRequest) (engine.RotateBankCredentialResult, error) {
		return eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, req)
	}
	if _, err := rotate(engine.RotateBankCredentialRequest{ActivatePreparedRSA: replaced.FingerprintSHA256}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("a replaced key was activated: %v", err)
	}
	if _, err := rotate(engine.RotateBankCredentialRequest{ActivatePreparedRSA: next.FingerprintSHA256, RegenerateOutboundRSA: true}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("both ways at once: %v", err)
	}
	// Another component may rotate while the key waits.
	if _, err := rotate(engine.RotateBankCredentialRequest{OutboundPartnerID: "p-2"}); err != nil || !signedWith(bankHolds) || waiting() == nil {
		t.Fatalf("rotation of another component: %v", err)
	}

	res, err := rotate(engine.RotateBankCredentialRequest{ActivatePreparedRSA: next.FingerprintSHA256})
	if err != nil || res.OutboundRSAFingerprint != next.FingerprintSHA256 || res.OutboundRSAPublicPEM != next.PublicPEM ||
		len(res.Changed) != 1 || res.Changed[0] != store.KeyRoleOutboundRSA {
		t.Fatalf("activate: %+v %v", res, err)
	}
	if signedWith(bankHolds) || !signedWith(next.PublicPEM) || waiting() != nil {
		t.Fatal("the activated key does not sign, or still waits")
	}
	if _, err := rotate(engine.RotateBankCredentialRequest{ActivatePreparedRSA: next.FingerprintSHA256}); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("activated twice: %v", err)
	}

	if _, err := eng.PrepareOutboundRSA(ctx, "nobu-qris", store.EnvSandbox, engine.PrepareRSARequest{}); err != nil {
		t.Fatal(err)
	}
	if err := eng.DiscardPreparedRSA(ctx, "nobu-qris", store.EnvSandbox, "rina"); err != nil || waiting() != nil || !signedWith(next.PublicPEM) {
		t.Fatalf("discard: %v", err)
	}
	if err := eng.DiscardPreparedRSA(ctx, "nobu-qris", store.EnvSandbox, "rina"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("discard without a waiting key: %v", err)
	}
	if err := eng.DiscardPreparedRSA(ctx, "missing", store.EnvSandbox, "rina"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("discard on an unknown credential: %v", err)
	}
}

// TestSetAntiReplayWindowReachesExistingConnections changes the tenant's policy after a connection was created.
//
// Purpose: A stricter window must reject an old callback on every connection of the tenant, and only of that tenant.
// Inputs: t (*testing.T).
// Outputs: None.
func TestSetAntiReplayWindowReachesExistingConnections(t *testing.T) {
	eng, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	other := store.WithTenant(ctx, "someone-else")
	for _, c := range []struct {
		tenant string
		window int
	}{{store.DefaultTenantID, 300}, {"someone-else", 300}} {
		if _, err := eng.CreateConnection(store.WithTenant(ctx, c.tenant), engine.CreateConnectionRequest{
			Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5", AntiReplayWindowSec: c.window,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := eng.SetAntiReplayWindow(ctx, 0); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("zero seconds: %v", err)
	}
	if err := eng.SetAntiReplayWindow(ctx, 60); err != nil {
		t.Fatal(err)
	}
	mine, _ := eng.ListConnections(ctx)
	theirs, _ := eng.ListConnections(other)
	if len(mine) != 1 || mine[0].AntiReplayWindowSec != 60 || len(theirs) != 1 || theirs[0].AntiReplayWindowSec != 300 {
		t.Fatalf("mine %+v theirs %+v", mine, theirs)
	}
}
