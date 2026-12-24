package engine_test

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestGeneratedCallback verifies generated material with a simulated bank.
//
// Purpose: Prove the issued value matches the sealed envelope after onboarding.
// Inputs: Testcontainers PostgreSQL, LocalVault and a Nobu connection.
// Outputs: Fails if key scope, replay protection or signature verification breaks.
func TestGeneratedCallback(t *testing.T) {
	ctx := t.Context()
	e, clock := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	if _, err := e.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := e.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "merchant", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"})
	if err != nil {
		t.Fatal(err)
	}
	req := engine.GenerateCredentialsRequest{GenerateClientKey: true, GenerateClientSecret: true, GenerateOutboundRSA: true}
	for _, tt := range []struct {
		alias, env string
		want       error
	}{{"merchant", "bad", engine.ErrInvalidRequest}, {"missing", "sandbox", engine.ErrNotAvailable}} {
		if _, err := e.GenerateCredentials(ctx, tt.alias, tt.env, req); !errors.Is(err, tt.want) {
			t.Fatal(err)
		}
		if _, err := e.CredentialMetadata(ctx, tt.alias, tt.env); !errors.Is(err, tt.want) {
			t.Fatal(err)
		}
	}
	if _, err := e.CredentialMetadata(ctx, conn.Alias, "sandbox"); !errors.Is(err, engine.ErrNotAvailable) {
		t.Fatal(err)
	}
	if _, err := e.GenerateCredentials(ctx, conn.Alias, "sandbox", engine.GenerateCredentialsRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatal(err)
	}
	for _, gen := range []func() (string, error){
		func() (string, error) { return "", errors.New("generator unavailable") },
		func() (string, error) { return "", nil },
	} {
		custom := engine.GenerateCredentialsRequest{GenerateClientKey: true, ClientKeyGenerator: gen}
		if _, err := e.GenerateCredentials(ctx, conn.Alias, "sandbox", custom); err == nil {
			t.Fatal("invalid identifier accepted")
		}
	}
	custom := engine.GenerateCredentialsRequest{GenerateClientKey: true, ClientKeyGenerator: func() (string, error) { return "custom-client", nil }}
	if got, err := e.GenerateCredentials(ctx, conn.Alias, "production", custom); err != nil || got.InboundClientKey != "custom-client" {
		t.Fatal("custom identifier unavailable")
	}
	issued, err := e.GenerateCredentials(ctx, conn.Alias, "sandbox", req)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := e.GenerateCredentials(ctx, conn.Alias, "sandbox", req)
	if !errors.Is(err, engine.ErrConflict) || dup.InboundClientSecret != "" {
		t.Fatal("repeat issuance")
	}
	if _, err = e.ConfigureCredentialEnvironment(ctx, conn.Alias, "sandbox", engine.ConfigureEnvironmentRequest{OutboundBaseURL: "https://bank.example", OutboundClientKey: "out"}); err != nil {
		t.Fatal(err)
	}
	meta, err := e.CredentialMetadata(ctx, conn.Alias, "sandbox")
	if err != nil || meta.InboundClientKey != issued.InboundClientKey || meta.PublicKeyPEM != issued.PublicKeyPEM {
		t.Fatal("metadata mismatch")
	}
	key, err := e.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "verify", Environment: "sandbox"})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := preset.ParseYAML([]byte(conn.ProfileYAMLSnapshot))
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1.0/qr/qr-mpm-notify/"
	ts := clock.Format(time.RFC3339)
	msg, err := buildTestCallbackSTS(profile, path, "token", ts, "{}")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := snapcrypto.SignHMACSHA512Base64([]byte(issued.InboundClientSecret), msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.VerifyInbound(ctx, key.PlaintextKey, engine.VerifyInboundRequest{Connection: conn.Alias, Method: "POST", Path: path, Body: "{}", Headers: map[string]string{"Authorization": "Bearer token", "X-SIGNATURE": sig, "X-TIMESTAMP": ts}})
	if err != nil || !got.Valid {
		t.Fatalf("callback rejected: %v %s", err, got.ReasonCode)
	}
}

type issuanceProbe struct {
	provider.EnvelopeProvider
	calls int
}

// Purpose: Detect unnecessary RSA generation on a conflict.
// Inputs: Provider context and key options.
// Outputs: Counts the call and returns a sentinel failure.
func (p *issuanceProbe) CreateRSA(context.Context, provider.CreateRSARequest) (provider.CreatedRSAKey, error) {
	p.calls++
	return provider.CreatedRSAKey{}, errors.New("unexpected RSA generation")
}

// Purpose: Detect unnecessary HMAC provisioning on a conflict.
// Inputs: Provider context and provisioning request.
// Outputs: Counts the call and returns a sentinel failure.
func (p *issuanceProbe) ProvisionHMAC(context.Context, provider.ProvisionHMACRequest) (provider.ProvisionedHMACKey, error) {
	p.calls++
	return provider.ProvisionedHMACKey{}, errors.New("unexpected HMAC provisioning")
}

// Purpose: Reject any occupied requested slot before preparing even unrelated keys.
// Inputs: A PostgreSQL-backed engine with one occupied slot per alias.
// Outputs: Fails if duplicates reach the vault or block unrelated issuance.
func TestCredentialConflictBeforeProvisioning(t *testing.T) {
	ctx := t.Context()
	e, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	if _, err := e.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	probe := &issuanceProbe{EnvelopeProvider: e.Vault()}
	retry, err := engine.New(engine.Config{Store: e.Store(), Vault: probe})
	if err != nil {
		t.Fatal(err)
	}
	all := engine.GenerateCredentialsRequest{GenerateClientKey: true, GenerateClientSecret: true, GenerateOutboundRSA: true}
	for name, one := range map[string]engine.GenerateCredentialsRequest{
		"identifier": {GenerateClientKey: true}, "callback": {GenerateClientSecret: true}, "rsa": {GenerateOutboundRSA: true},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := e.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: name, BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.GenerateCredentials(ctx, conn.Alias, "sandbox", one); err != nil {
				t.Fatal(err)
			}
			probe.calls = 0
			for _, req := range []engine.GenerateCredentialsRequest{one, all} {
				got, err := retry.GenerateCredentials(ctx, name, "sandbox", req)
				if !errors.Is(err, engine.ErrConflict) || got != (engine.IssuedCredentials{}) || probe.calls != 0 {
					t.Fatalf("conflict: %v, provider calls: %d", err, probe.calls)
				}
			}
			if _, err := e.GenerateCredentials(ctx, name, "production", one); err != nil {
				t.Fatal(err)
			}
			remaining := engine.GenerateCredentialsRequest{GenerateClientKey: !one.GenerateClientKey, GenerateClientSecret: !one.GenerateClientSecret, GenerateOutboundRSA: !one.GenerateOutboundRSA}
			if _, err := e.GenerateCredentials(ctx, name, "sandbox", remaining); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestGeneratedCredentialsNameTheirActor checks who the audit event names.
//
// Purpose: An embedding service passes the person who asked; the standalone daemon keeps "admin".
// Inputs: t; one issuance with an actor and one without, for two environments.
// Outputs: Fails on another actor, or when the administrative log misses the event.
func TestGeneratedCredentialsNameTheirActor(t *testing.T) {
	ctx := t.Context()
	e, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	if _, err := e.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: "named", BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"}); err != nil {
		t.Fatal(err)
	}
	for env, actor := range map[string]string{store.EnvSandbox: "ops@example.test", store.EnvProduction: ""} {
		if _, err := e.GenerateCredentials(ctx, "named", env, engine.GenerateCredentialsRequest{GenerateClientKey: true, Actor: actor}); err != nil {
			t.Fatal(err)
		}
		events, err := e.QueryActivityLogs(ctx, store.AuditQuery{ConnectionAlias: "named", AdminOnly: true, Limit: 1})
		if err != nil || len(events) != 1 || events[0].Action != "CREDENTIALS_GENERATED" || events[0].Actor != cmp.Or(actor, "admin") {
			t.Fatalf("%s: %+v, %v", env, events, err)
		}
		time.Sleep(time.Millisecond)
	}
}
