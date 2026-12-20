package engine_test

import (
	"context"
	"errors"

	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

type signingObserver struct {
	authorized, recorded string
	deny                 bool
}

// Purpose: Track policy selection before signing.
// Inputs: Request context and operation metadata.
// Outputs: Saves the operation and applies the test policy.
func (o *signingObserver) AuthorizeRuntime(_ context.Context, call engine.RuntimeCallContext) error {
	o.authorized = call.Operation
	if o.deny {
		return engine.ErrScopeDenied
	}
	return nil
}

// Purpose: Check metering happens only after durable audit.
// Inputs: Request metadata, ID and signing outcome.
// Outputs: Saves the metered operation.
func (o *signingObserver) RecordRuntime(_ context.Context, call engine.RuntimeCallContext, _ string, _ bool) {
	o.recorded = call.Operation
}

// Purpose: Ensure errors in either signer never release signatures or record successful usage.
// Inputs: Isolated PostgreSQL, pinned Nobu snapshots and synthetic LocalVault keys.
// Outputs: Fails on partial responses, incorrect policy routing or missing errors.
func TestOutboundFailureBoundaries(t *testing.T) {
	ctx := t.Context()
	e, _ := setupTestEngine(t, filepath.Join("..", "..", "presets", "banks"))
	if _, err := e.SyncCatalogToStore(ctx); err != nil {
		t.Fatal(err)
	}
	const alias = "outbound-test"
	conn, err := e.CreateConnection(ctx, engine.CreateConnectionRequest{Alias: alias, BankSlug: "nobu", PaymentMethod: "qris-mpm", PresetVersion: "1.4.5"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewPostgresStore(ctx, enginePGConnString)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	key, err := e.IssueAppAPIKey(ctx, engine.IssueAppAPIKeyRequest{Name: "test", Environment: store.EnvSandbox})
	if err != nil {
		t.Fatal(err)
	}
	config := engine.ConfigureEnvironmentRequest{OutboundBaseURL: "https://sandbox.example.com", OutboundClientKey: "example"}
	if _, err = e.ConfigureCredentialEnvironment(ctx, alias, store.EnvSandbox, config); err != nil {
		t.Fatal(err)
	}
	token := engine.SignOutboundRequest{Connection: alias, Path: "/v2.0/access-token/b2b/"}
	service := engine.SignOutboundRequest{Connection: alias, Path: "/v1.2/qr/qr-mpm-query/", Body: "{}", AccessToken: "synthetic"}
	if _, err = e.SignOutbound(ctx, key.PlaintextKey, service); !errors.Is(err, engine.ErrKeyNotActive) {
		t.Fatalf("missing HMAC key: %v", err)
	}
	config.GenerateOutboundRSA = true
	config.OutboundClientSecret = strings.Repeat("x", 36)
	if _, err = e.ConfigureCredentialEnvironment(ctx, alias, store.EnvSandbox, config); err != nil {
		t.Fatal(err)
	}
	original, err := st.GetConnectionByAlias(ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"policy", "app_api_keys", "connections", "credential_versions", "environment", "absent", "snapshot"} {
		t.Run(fault, func(t *testing.T) {
			vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-engine-test", strings.Repeat("55", 32))
			if err != nil {
				t.Fatal(err)
			}
			observer := &signingObserver{deny: fault == "policy"}
			signer, err := engine.New(engine.Config{Store: st, Vault: vault, Hook: observer})
			if err != nil {
				t.Fatal(err)
			}
			var want error
			var undo string
			switch fault {
			case "policy":
				want = engine.ErrScopeDenied
			case "environment":
				_, err = st.Pool().Exec(ctx, "UPDATE app_api_keys SET environment='production' WHERE id=$1", key.Record.ID)
				undo = "UPDATE app_api_keys SET environment='sandbox'"
				want = engine.ErrScopeDenied
			case "snapshot":
				_, err = st.Pool().Exec(ctx, "UPDATE connections SET profile_yaml_snapshot='[' WHERE id=$1", conn.ID)
				want = preset.ErrInvalidPreset
			case "absent":
				_, err = st.Pool().Exec(ctx, "UPDATE credential_versions SET environment='production' WHERE credential_id=$1", conn.CredentialID)
				undo = "UPDATE credential_versions SET environment='sandbox'"
				want = engine.ErrKeyNotActive
			default:
				_, err = st.Pool().Exec(ctx, "ALTER TABLE "+fault+" RENAME TO unavailable")
				undo = "ALTER TABLE unavailable RENAME TO " + fault
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if undo != "" {
					if _, err := st.Pool().Exec(ctx, undo); err != nil {
						t.Error(err)
					}
				}
				if fault == "snapshot" {
					if _, err := st.Pool().Exec(ctx, "UPDATE connections SET profile_yaml_snapshot=$1 WHERE id=$2", original.ProfileYAMLSnapshot, conn.ID); err != nil {
						t.Error(err)
					}
				}
			})
			response, err := signer.SignOutbound(ctx, "Bearer "+key.PlaintextKey, token)
			if err == nil || response.Headers != nil || observer.recorded != "" {
				t.Fatal("failed authorization must not sign")
			}
			if want != nil {
				if !errors.Is(err, want) {
					t.Fatalf("expected %v, got %v", want, err)
				}
			} else if pg, ok := errors.AsType[*pgconn.PgError](err); !ok || pg.Code != "42P01" {
				t.Fatalf("expected unavailable relation, got %v", err)
			}
		})
	}
	for _, mode := range []string{"token", "hmac", "rsa"} {
		t.Run(mode, func(t *testing.T) {
			req, op := service, "OUTBOUND_SIGN_SERVICE"
			if mode == "token" {
				req, op = token, "OUTBOUND_SIGN_B2B"
			}
			for _, fault := range []string{"none", "canonical", "vault", "keys", "audit", "preset"} {
				t.Run(fault, func(t *testing.T) {
					profile, err := preset.ParseYAML([]byte(original.ProfileYAMLSnapshot))
					if err != nil {
						t.Fatal(err)
					}
					legs := &profile.Legs
					if mode == "rsa" {
						legs.OutboundService.Algorithm = preset.AlgorithmRSASHA256PKCS1V15
					}
					if fault == "canonical" {
						leg := legs.OutboundService
						if mode == "token" {
							leg = legs.OutboundB2BToken
						}
						leg.StringToSign.Segments = []string{"INVALID"}
					}
					if fault == "preset" {
						switch mode {
						case "token":
							legs.OutboundService.Paths = legs.OutboundB2BToken.Paths
						case "hmac":
							legs.OutboundService = nil
						case "rsa":
							legs.OutboundService.Algorithm = "INVALID"
						}
					}
					raw, err := preset.MarshalYAML(profile)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = st.Pool().Exec(ctx, "UPDATE connections SET profile_yaml_snapshot=$1 WHERE id=$2", string(raw), conn.ID); err != nil {
						t.Fatal(err)
					}
					if fault == "keys" || fault == "audit" {
						table := "key_versions"
						if fault == "audit" {
							table = "audit_events"
						}
						if _, err = st.Pool().Exec(ctx, "ALTER TABLE "+table+" RENAME TO unavailable"); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if _, err := st.Pool().Exec(ctx, "ALTER TABLE unavailable RENAME TO "+table); err != nil {
								t.Error(err)
							}
						})
					}
					material := "55"
					if fault == "vault" {
						material = "11"
					}
					vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-engine-test", strings.Repeat(material, 32))
					if err != nil {
						t.Fatal(err)
					}
					observer := new(signingObserver)
					signer, err := engine.New(engine.Config{Store: st, Vault: vault, Hook: observer})
					if err != nil {
						t.Fatal(err)
					}
					result, err := signer.SignOutbound(ctx, key.PlaintextKey, req)
					if observer.authorized != op {
						t.Fatalf("policy operation %q", observer.authorized)
					}
					if fault == "none" {
						if err != nil || observer.recorded != op || result.Headers["X-SIGNATURE"] == "" {
							t.Fatalf("signing failed: %v", err)
						}
						return
					}
					if err == nil || result.Headers != nil || result.URL != "" || observer.recorded != "" {
						t.Fatal("failed signing must not release or meter a signature")
					}
					switch fault {
					case "keys", "audit":
						if pg, ok := errors.AsType[*pgconn.PgError](err); !ok || pg.Code != "42P01" {
							t.Fatalf("expected unavailable table: %v", err)
						}
					case "canonical", "preset":
						want := engine.ErrInvalidRequest
						if fault == "preset" && mode == "token" {
							want = engine.ErrScopeDenied
						}
						if !errors.Is(err, want) {
							t.Fatalf("expected %v, got %v", want, err)
						}
					case "vault":
						if !strings.Contains(err.Error(), "authentication failed") {
							t.Fatalf("unexpected vault failure: %v", err)
						}
					}
				})
			}
		})
	}
}
