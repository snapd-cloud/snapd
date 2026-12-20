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
	cred := mustCredential(t, s, ctx, "rotation")
	conn, err := s.CreateConnection(ctx, store.ConnectionRecord{Alias: "rotation", CredentialID: cred.ID})
	if err != nil {
		t.Fatal(err)
	}
	key := store.KeyVersionRecord{KeyRole: store.KeyRoleInboundCallbackHMAC, Provider: "local-vault", EncryptedEnvelope: []byte("sealed")}
	initial := mustRevise(t, s, ctx, cred.ID, "sandbox", 0, key)
	exec := func(sql string) {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE FUNCTION reject_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'rejected change'; END $$")
	defer exec("DROP FUNCTION reject_change() CASCADE")
	// A failure at any write step of a rotation leaves the previous version ACTIVE.
	for _, trigger := range []string{
		"AFTER INSERT ON key_versions",
		"AFTER UPDATE ON credential_versions",
		"AFTER INSERT ON credential_versions",
		"AFTER INSERT ON credential_versions DEFERRABLE INITIALLY DEFERRED",
	} {
		table := strings.Fields(trigger)[3]
		exec("CREATE CONSTRAINT TRIGGER reject_change " + trigger + " FOR EACH ROW EXECUTE FUNCTION reject_change()")
		_, _, err = s.ReviseCredential(ctx, store.CredentialRevision{
			CredentialID: cred.ID, Environment: "sandbox", NewKeys: []store.KeyVersionRecord{key}, Grace: time.Hour, Now: time.Now(),
			Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
				cur.ChangedComponents = []string{key.KeyRole}
				return cur, false, nil
			},
		})
		exec("DROP TRIGGER reject_change ON " + table)
		if err == nil {
			t.Fatalf("expected rotation error for %s", trigger)
		}
		live, err := s.ListCredentialVersions(ctx, cred.ID, "sandbox", true, time.Now())
		if err != nil || len(live) != 1 || live[0].ID != initial.ID || live[0].State != store.KeyStateActive {
			t.Fatalf("rotation lost active version: %+v %v", live, err)
		}
	}
	const bad = "not-uuid"
	if _, _, err = s.ReviseCredential(ctx, store.CredentialRevision{CredentialID: bad, Environment: "sandbox"}); err == nil {
		t.Fatal("invalid credential accepted")
	}
	if _, err = s.CreateConnection(ctx, store.ConnectionRecord{Alias: "orphan", CredentialID: bad}); err == nil {
		t.Fatal("orphan connection")
	}
	for _, err := range []error{s.SetConnectionEnvStatus(ctx, bad, "sandbox", "ACTIVE"), s.RevokeAppAPIKey(ctx, bad), s.UpdateKeyVersionEnvelope(ctx, bad, "test", []byte("test")), s.SetCredentialConnectionsEnvStatus(ctx, bad, "sandbox", "ACTIVE")} {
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
	exec("CREATE TABLE malformed.credential_versions AS TABLE public.credential_versions; UPDATE malformed.credential_versions SET created_by=NULL")
	exec("CREATE TABLE malformed.bank_credentials AS TABLE public.bank_credentials; UPDATE malformed.bank_credentials SET bank_name=NULL")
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
	if rows, err := badRows.ListCredentialVersions(ctx, cred.ID, "sandbox", false, time.Now()); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListCredentialVersions: %v", err)
	}
	if rows, err := badRows.ListCredentials(ctx); err == nil || rows != nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("ListCredentials: %v", err)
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
