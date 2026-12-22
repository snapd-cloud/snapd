package engine_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/escrow"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// setupEscrowEngine builds an Engine with an escrow KEK and a bundle signing key on a clean database.
//
// Purpose: Escrow-enabled counterpart of setupTestEngine.
// Inputs: t (*testing.T).
// Outputs: Engine and the bundle verification key.
func setupEscrowEngine(t *testing.T) (*engine.Engine, ed25519.PublicKey) {
	t.Helper()
	ctx := t.Context()
	st, err := store.NewPostgresStore(ctx, enginePGConnString)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ResetForTests(ctx); err != nil {
		t.Fatal(err)
	}
	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-engine-test", hex.EncodeToString(bytes.Repeat([]byte{0x55}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := escrow.NewLocalWrapper("escrow-kek-test", bytes.Repeat([]byte{0x66}, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	eng, err := engine.New(engine.Config{
		Store: st, Vault: vault, Catalog: preset.NewCatalog(filepath.Join("..", "..", "presets", "banks")), Escrow: wrapper, BundleSigner: escrow.NewLocalSigner(priv),
		Now: func() time.Time { return time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := eng.BundleVerifier(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return eng, pub
}

// TestSealOnWriteAndExportBundle walks the escrow lifecycle on real PostgreSQL.
//
// Purpose: Proves secrets entering after the Recovery Key are sealed, earlier ones are reported as not sealed,
// non-exportable RSA keys never leave, Escrow-mode RSA keys round-trip, and retired versions cannot be exported.
// Inputs: t (*testing.T).
// Outputs: None.
func TestSealOnWriteAndExportBundle(t *testing.T) {
	eng, verifier := setupEscrowEngine(t)
	ctx := t.Context()
	if _, err := eng.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateBankCredential(ctx, engine.CreateBankCredentialRequest{Name: "nobu-payflow", BankSlug: "nobu"}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "nobu-qris", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5", Credential: "nobu-payflow"}); err != nil {
		t.Fatal(err)
	}
	bankKey, _ := snapcrypto.GenerateRSAKeyPair(2048)
	bankPEM, _ := snapcrypto.EncodePublicKeyPEM(&bankKey.PublicKey)
	base := engine.ConfigureEnvironmentRequest{
		OutboundBaseURL: "https://sandbox.nobu.test", OutboundClientKey: "nobu-ck",
		OutboundClientSecret: "9ef0539f-b84a-4dad-98ef-bb5686006fe9", BankPublicKeyPEM: string(bankPEM),
		InboundCallbackSecret: "11111111-2222-3333-4444-555555555555", GenerateOutboundRSA: true,
	}

	if _, err := eng.RecoveryRecipient(ctx); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatalf("no recipient yet: %v", err)
	}
	escrowRSA := base
	escrowRSA.EscrowOutboundRSA = true
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-payflow", store.EnvSandbox, escrowRSA); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("escrow mode without recovery key: %v", err)
	}
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-payflow", store.EnvSandbox, base); err != nil {
		t.Fatal(err)
	}

	id, _ := age.GenerateX25519Identity()
	if _, err := eng.SetRecoveryRecipient(ctx, "ssh-ed25519 AAAA", "rina"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("bad recipient: %v", err)
	}
	rec, err := eng.SetRecoveryRecipient(ctx, id.Recipient().String(), "rina")
	if err != nil || rec.Recipient != id.Recipient().String() || len(rec.Fingerprint) != 64 {
		t.Fatalf("set recipient: %+v %v", rec, err)
	}

	cov, err := eng.EscrowCoverage(ctx)
	if err != nil || len(cov) != 1 || cov[0].Secrets != 2 || cov[0].Sealed != 0 || cov[0].NotExportable != 1 {
		t.Fatalf("coverage before rotation: %+v %v", cov, err)
	}
	if _, err := eng.RotateBankCredential(ctx, "nobu-payflow", store.EnvSandbox, engine.RotateBankCredentialRequest{OutboundClientSecret: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}); err != nil {
		t.Fatal(err)
	}
	cov, _ = eng.EscrowCoverage(ctx)
	if cov[0].Version != 2 || cov[0].Sealed != 1 || cov[0].Secrets != 2 {
		t.Fatalf("coverage after rotation: %+v", cov)
	}

	raw, m, err := eng.ExportBundle(ctx, "nobu-payflow", store.EnvSandbox, engine.ExportBundleRequest{BundleID: "EXP-0001", Actor: "rina"})
	if err != nil {
		t.Fatal(err)
	}
	if m.BundleID != "EXP-0001" || m.Version != 2 || m.RecipientFingerprint != rec.Fingerprint {
		t.Fatalf("manifest: %+v", m)
	}
	wantOmit := []escrow.Omission{{Path: escrow.PathCallbackSecret, Reason: escrow.OmitNotSealed}, {Path: escrow.PathOurPrivateKey, Reason: escrow.OmitNotExportable}}
	if len(m.Omitted) != 2 || m.Omitted[0] != wantOmit[0] || m.Omitted[1] != wantOmit[1] {
		t.Fatalf("omitted: %+v", m.Omitted)
	}
	if bytes.Contains(raw, []byte("aaaaaaaa-bbbb")) || bytes.Contains(raw, []byte("nobu-ck")) {
		t.Fatal("bundle leaks plaintext")
	}
	opened, err := escrow.OpenBundle(bytes.NewReader(raw), id, verifier)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened.Files[escrow.PathClientSecret]) != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" ||
		string(opened.Files[escrow.PathBankClientKey]) != "nobu-ck" ||
		!bytes.Contains(opened.Files[escrow.PathConnections], []byte(`"alias":"nobu-qris"`)) ||
		!bytes.Equal(opened.Files[escrow.PathBankPublicKey], bankPEM) {
		t.Fatalf("opened files: %v", opened.Files)
	}

	prod := escrowRSA
	prod.OutboundBaseURL = "https://api.nobu.test"
	if _, err := eng.ConfigureCredentialEnvironment(ctx, "nobu-payflow", store.EnvProduction, prod); err != nil {
		t.Fatal(err)
	}
	raw, m, err = eng.ExportBundle(ctx, "nobu-payflow", store.EnvProduction, engine.ExportBundleRequest{})
	if err != nil || len(m.Omitted) != 0 {
		t.Fatalf("production export: %+v %v", m, err)
	}
	opened, err = escrow.OpenBundle(bytes.NewReader(raw), id, verifier)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := snapcrypto.ParsePrivateKeyPEM(opened.Files[escrow.PathOurPrivateKey])
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := snapcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	if !bytes.Equal(pubPEM, opened.Files[escrow.PathOurPublicKey]) {
		t.Fatal("escrowed private key does not match the published public key")
	}

	if _, err := eng.RetireCredentialVersion(ctx, "nobu-payflow", store.EnvSandbox, 1, engine.RetireVersionRequest{Reason: "leaked", Actor: "rina"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.ExportBundle(ctx, "nobu-payflow", store.EnvSandbox, engine.ExportBundleRequest{Version: 1}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("retired export: %v", err)
	}
	if _, _, err := eng.ExportBundle(ctx, "nobu-payflow", store.EnvSandbox, engine.ExportBundleRequest{Version: 9}); err == nil {
		t.Fatal("missing version exported")
	}

	other, _ := age.GenerateX25519Identity()
	if _, err := eng.SetRecoveryRecipient(ctx, other.Recipient().String(), "rina"); err != nil {
		t.Fatal(err)
	}
	cov, _ = eng.EscrowCoverage(ctx)
	for _, c := range cov {
		if c.Sealed != 0 {
			t.Fatalf("items sealed to the old key must not count after rekey: %+v", c)
		}
	}
}

// TestEscrowDisabledWithoutKEK checks that a daemon without SNAP_ESCROW_KEK refuses escrow operations.
//
// Purpose: Escrow is opt-in; signing setups without it behave exactly as before.
// Inputs: t (*testing.T).
// Outputs: None.
func TestEscrowDisabledWithoutKEK(t *testing.T) {
	eng, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	ctx := t.Context()
	id, _ := age.GenerateX25519Identity()
	if _, err := eng.SetRecoveryRecipient(ctx, id.Recipient().String(), "rina"); !errors.Is(err, engine.ErrEscrowDisabled) {
		t.Fatalf("set: %v", err)
	}
	if _, err := eng.RecoveryRecipient(ctx); !errors.Is(err, engine.ErrEscrowDisabled) {
		t.Fatalf("get: %v", err)
	}
	if _, _, err := eng.ExportBundle(ctx, "x", store.EnvSandbox, engine.ExportBundleRequest{}); !errors.Is(err, engine.ErrEscrowDisabled) {
		t.Fatalf("export: %v", err)
	}
	if _, err := eng.BundleVerifier(t.Context()); !errors.Is(err, engine.ErrEscrowDisabled) {
		t.Fatalf("verifier: %v", err)
	}
	if cov, err := eng.EscrowCoverage(ctx); err != nil || len(cov) != 0 {
		t.Fatalf("coverage: %v %v", cov, err)
	}
}
