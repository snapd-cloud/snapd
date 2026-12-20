package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// Purpose: Check atomic key rotation and rejection of malformed repository inputs.
// Inputs: Fresh real PostgreSQL with temporary constraints on key writes.
// Outputs: Fails if a rejected rotation changes the active version.
func TestRotationFailures(t *testing.T) {
	ctx := t.Context()
	if store.TenantFromContext(nil) != store.DefaultTenantID || store.TenantFromContext(store.WithTenant(nil, "other")) != "other" {
		t.Fatal("tenant fallback")
	}
	if (*store.PostgresStore)(nil).Pool() != nil {
		t.Fatal("unexpected pool")
	}
	if _, err := store.NewPostgresStore(ctx, "postgres://["); err == nil {
		t.Fatal("invalid dsn")
	}
	s := newCleanStore(t)
	conn, err := s.CreateConnection(ctx, store.ConnectionRecord{Alias: "rotation"})
	if err != nil {
		t.Fatal(err)
	}
	key := store.KeyVersionRecord{ConnectionID: conn.ID, Environment: "sandbox", KeyRole: store.KeyRoleInboundCallbackHMAC, Provider: "local-vault", EncryptedEnvelope: []byte("sealed")}
	initial, err := s.RotateKeyVersion(ctx, key, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE FUNCTION reject_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'rejected change'; END $$")
	defer exec("DROP FUNCTION reject_change() CASCADE")
	for _, event := range []string{"UPDATE ON key_versions", "INSERT ON key_versions", "INSERT ON key_versions DEFERRABLE INITIALLY DEFERRED"} {
		exec("CREATE CONSTRAINT TRIGGER reject_change AFTER " + event + " FOR EACH ROW EXECUTE FUNCTION reject_change()")
		_, err = s.RotateKeyVersion(ctx, key, time.Hour, time.Now())
		exec("DROP TRIGGER reject_change ON key_versions")
		if err == nil {
			t.Fatal("expected rotation error")
		}
		active, err := s.GetActiveKeyVersion(ctx, conn.ID, key.Environment, key.KeyRole)
		if err != nil || active.ID != initial.ID {
			t.Fatal("rotation lost active key")
		}
	}
	bad := key
	bad.ConnectionID = "not-uuid"
	if _, err = s.RotateKeyVersion(ctx, bad, 0, time.Now()); err == nil {
		t.Fatal("invalid connection accepted")
	}
	if err = s.IssueCredentials(ctx, store.ConnectionRecord{ID: bad.ConnectionID}, "sandbox", "test", nil); err == nil {
		t.Fatal("orphan credentials")
	}
	if _, err = s.UpsertPartnerEndpoint(ctx, store.PartnerEndpointRecord{ConnectionID: bad.ConnectionID}); err == nil {
		t.Fatal("orphan endpoint")
	}
	for _, err := range []error{s.SetConnectionEnvStatus(ctx, bad.ConnectionID, "sandbox", "ACTIVE"), s.RevokeAppAPIKey(ctx, bad.ConnectionID), s.UpdateKeyVersionEnvelope(ctx, bad.ConnectionID, "test", []byte("test"))} {
		if err == nil {
			t.Error("invalid ID accepted")
		}
	}
	for _, rec := range []store.AppAPIKeyRecord{{AllowedConnections: []string{"\xff"}}, {AllowedDirections: []string{"\xff"}}} {
		if _, err = s.CreateAppAPIKey(ctx, rec); err == nil {
			t.Fatal("invalid scope encoding")
		}
	}
	defaults, err := preset.DefaultCommunityPresets()
	if err != nil {
		t.Fatal(err)
	}
	p := defaults[0]
	p.Metadata.Source.Contributors = []string{"\xff"}
	if _, err = s.CreatePreset(ctx, p); err == nil {
		t.Fatal("invalid contributors")
	}
	if err = s.AppendAuditEventsBatch(ctx, []store.AuditEventRecord{{Actor: "test", Action: "SIGN_OUTBOUND", ConnectionAlias: conn.Alias, Environment: "sandbox", Direction: "OUTBOUND", MethodPath: "POST /v1", Result: "OK", ReasonCode: "OK"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{Name: "test", Environment: "sandbox", KeyHashSHA256: strings.Repeat("1", 64)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePreset(ctx, defaults[1]); err != nil {
		t.Fatal(err)
	}
	// Shadow only the fixture tables to exercise NULL decoding without changing real constraints.
	exec("CREATE SCHEMA malformed")
	defer exec("DROP SCHEMA malformed CASCADE")
	exec("CREATE TABLE malformed.app_api_keys AS TABLE public.app_api_keys; UPDATE malformed.app_api_keys SET name=NULL")
	exec("CREATE TABLE malformed.audit_events AS TABLE public.audit_events; UPDATE malformed.audit_events SET actor=NULL")
	exec("CREATE TABLE malformed.connections AS TABLE public.connections; UPDATE malformed.connections SET bank_name=NULL")
	exec("CREATE TABLE malformed.key_versions AS TABLE public.key_versions; UPDATE malformed.key_versions SET provider=NULL")
	exec("CREATE TABLE malformed.bank_presets AS TABLE public.bank_presets; UPDATE malformed.bank_presets SET bank_name=NULL")
	reader, err := store.NewPostgresStore(ctx, sharedConnString+"&search_path=malformed,public")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	badRows := reader
	if rows, err := badRows.ListConnections(ctx); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListConnections: %v", err)
	}
	if rows, err := badRows.ListAppAPIKeys(ctx); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListAppAPIKeys: %v", err)
	}
	if rows, err := badRows.ListPresets(ctx, preset.ListFilter{}); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListPresets: %v", err)
	}
	if rows, err := badRows.ListVerifiableKeyVersions(ctx, conn.ID, key.Environment, key.KeyRole, time.Now()); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListVerifiableKeyVersions: %v", err)
	}
	if rows, err := badRows.ListTenantKeyEnvelopes(ctx, ""); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListTenantKeyEnvelopes: %v", err)
	}
	if rows, err := badRows.ListAuditEvents(ctx, "", 10); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListAuditEvents: %v", err)
	}
	if err := s.UpdateConnectionStatus(ctx, conn.Alias, "\xff"); err == nil {
		t.Error("accepted invalid status")
	}
	reader.Close()
	if _, err := reader.ListTenantKeyEnvelopes(ctx, ""); err == nil {
		t.Error("read on closed pool")
	}
}

// Purpose: Confirm migration lock contention and read-only DDL failures propagate.
// Inputs: Independent connections to the package PostgreSQL container.
// Outputs: Fails if migration proceeds when the lock or schema is unavailable.
func TestMigrationFailures(t *testing.T) {
	ctx := t.Context()
	owner, err := store.NewPostgresStore(ctx, sharedConnString)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	for option, want := range map[string]string{"lock_timeout=100ms": "acquire migration lock", "default_transaction_read_only=on": "create snapd_schema_migrations"} {
		t.Run(want, func(t *testing.T) {
			db, err := store.NewPostgresStore(ctx, sharedConnString+"&"+option)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if strings.HasPrefix(option, "lock") {
				tx, err := owner.Pool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(76273001)"); err != nil {
					t.Fatal(err)
				}
			}
			target := db
			if err = target.Migrate(ctx); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("expected %s failure, got %v", want, err)
			}
		})
	}
}
