package engine_test

import (
	"path/filepath"
	"sync"
	"testing"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestB2BSignatureMemoizationAcrossRotation verifies leg 1 memoization end to end on real PostgreSQL.
//
// Purpose: Identical B2B requests in the same second return the same valid signature (one RSA operation), a new
// timestamp gets a new signature, and after rotating the outbound RSA key the memo never serves the old key's signature.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestB2BSignatureMemoizationAcrossRotation(t *testing.T) {
	eng, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-qris", store.EnvSandbox, engine.ConfigureEnvironmentRequest{
		OutboundBaseURL:     "https://sandbox-api.nobubank.com",
		OutboundClientKey:   "nobu-sbx-client-key",
		OutboundPartnerID:   "partner-0071",
		InboundClientKey:    "pjp-sbx-inbound-client",
		GenerateOutboundRSA: true,
	}); err != nil {
		t.Fatal(err)
	}
	key, err := eng.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "b2b", Environment: store.EnvSandbox, AllowedConnections: []string{"nobu-qris"}})
	if err != nil {
		t.Fatal(err)
	}
	verify := func(t *testing.T, resp engine.SignedOutboundResponse) {
		t.Helper()
		pemStr, _, _, err := eng.ExportCredentialPublicKey(ctx, "nobu-qris", store.EnvSandbox)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := snapcrypto.ParsePublicKeyPEM([]byte(pemStr))
		if err != nil {
			t.Fatal(err)
		}
		ok, err := snapcrypto.VerifyRSASHA256Base64(pub, []byte("nobu-sbx-client-key|"+resp.Headers["X-TIMESTAMP"]), resp.Headers["X-SIGNATURE"])
		if err != nil || !ok {
			t.Fatalf("signature does not verify with the active public key: %v", err)
		}
	}
	req := engine.SignOutboundRequest{Connection: "nobu-qris", Path: "/v2.0/access-token/b2b/", Timestamp: "2026-12-19T12:00:00+07:00"}

	first, err := eng.SignOutbound(ctx, key.PlaintextKey, req)
	if err != nil {
		t.Fatal(err)
	}
	verify(t, first)

	var wg sync.WaitGroup
	sigs := make([]string, 8)
	for i := range sigs {
		wg.Go(func() {
			resp, err := eng.SignOutbound(ctx, key.PlaintextKey, req)
			if err != nil {
				t.Error(err)
				return
			}
			if resp.RequestID == first.RequestID {
				t.Error("every call must get its own request id")
			}
			sigs[i] = resp.Headers["X-SIGNATURE"]
		})
	}
	wg.Wait()
	for _, s := range sigs {
		if s != first.Headers["X-SIGNATURE"] {
			t.Fatal("identical requests in the same second must share one signature")
		}
	}

	next := req
	next.Timestamp = "2026-12-19T12:00:01+07:00"
	other, err := eng.SignOutbound(ctx, key.PlaintextKey, next)
	if err != nil || other.Headers["X-SIGNATURE"] == first.Headers["X-SIGNATURE"] {
		t.Fatalf("a new timestamp must produce a new signature: %v", err)
	}
	verify(t, other)

	if _, err := eng.RotateBankCredential(ctx, "nobu-qris", store.EnvSandbox, engine.RotateBankCredentialRequest{RegenerateOutboundRSA: true}); err != nil {
		t.Fatal(err)
	}
	rotated, err := eng.SignOutbound(ctx, key.PlaintextKey, req)
	if err != nil || rotated.Headers["X-SIGNATURE"] == first.Headers["X-SIGNATURE"] || rotated.KeyVersion == first.KeyVersion {
		t.Fatalf("after rotation the memo must not serve the old key's signature: %v", err)
	}
	verify(t, rotated)
}
