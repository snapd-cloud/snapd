package store_test

import (
	"errors"
	"io/fs"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// freshDatabase creates an empty PostgreSQL database inside the shared Testcontainer and returns its DSN.
//
// Purpose: Gives migration tests a database with no tables and no migration history, dropped at cleanup.
// Inputs: t (*testing.T) test harness.
// Outputs: DSN of the new database.
func freshDatabase(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	owner, err := store.NewPostgresStore(ctx, sharedConnString)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	name := "mig_" + strings.ReplaceAll(uuid.NewV7().String(), "-", "")
	if _, err := owner.Pool().Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, err := store.NewPostgresStore(t.Context(), sharedConnString)
		if err != nil {
			return
		}
		defer cleanup.Close()
		_, _ = cleanup.Pool().Exec(t.Context(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(sharedConnString)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// openFresh connects to a brand-new empty database without migrating it.
//
// Purpose: Shared setup for tests that need to observe migrations from an empty schema.
// Inputs: t (*testing.T) test harness.
// Outputs: Unmigrated *store.PostgresStore closed at cleanup.
func openFresh(t *testing.T) *store.PostgresStore {
	t.Helper()
	st, err := store.NewPostgresStore(t.Context(), freshDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// versions lists migration versions in order.
//
// Purpose: Keeps assertions on applied migration sets short and readable.
// Inputs: ms (migrations).
// Outputs: Their version numbers.
func versions(ms []store.Migration) []int {
	out := make([]int, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Version)
	}
	return out
}

// historyCount returns the number of rows recorded in snapd_schema_migrations.
//
// Purpose: Verifies that each migration is recorded exactly once.
// Inputs: t (*testing.T), st (store under test).
// Outputs: Row count.
func historyCount(t *testing.T, st *store.PostgresStore) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM snapd_schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// tableExists reports whether a table is visible in the current database.
//
// Purpose: Checks that failed migrations leave no partial schema behind.
// Inputs: t (*testing.T), st (store under test), name (table name).
// Outputs: true if the table exists.
func tableExists(t *testing.T, st *store.PostgresStore, name string) bool {
	t.Helper()
	var ok bool
	if err := st.Pool().QueryRow(t.Context(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestLoadMigrations verifies NNN_name.sql discovery, ordering and validation rules.
//
// Purpose: Guarantees a release can never ship a malformed, duplicated or gapped migration set.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestLoadMigrations(t *testing.T) {
	t.Parallel()

	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatalf("embedded migrations invalid: %v", err)
	}
	if len(embedded) == 0 || embedded[0].Version != 1 || embedded[0].Name != "init" || embedded[0].File() != "001_init.sql" || len(embedded[0].Checksum) != 64 {
		t.Fatalf("unexpected first embedded migration: %+v", embedded[0])
	}

	sql := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	ok, err := store.LoadMigrations(fstest.MapFS{
		"m/002_add_x.sql": sql("SELECT 2"),
		"m/001_init.sql":  sql("SELECT 1"),
		"m/AGENTS.md":     sql("not a migration"),
		"m/010_skip":      sql("no .sql suffix"),
		"m/sub/003_x.sql": sql("nested files are ignored"),
	}, "m")
	if err != nil || len(ok) != 2 || ok[0].Version != 1 || ok[1].Name != "add_x" || ok[1].SQL != "SELECT 2" {
		t.Fatalf("valid set: %+v, %v", ok, err)
	}
	if ok[0].Checksum == ok[1].Checksum || store.NewMigration(2, "add_x", "SELECT 2").Checksum != ok[1].Checksum {
		t.Fatal("checksums must be SHA-256 of the file bytes")
	}

	for name, files := range map[string]fstest.MapFS{
		"empty":          {"m/AGENTS.md": sql("x")},
		"missing dir":    {},
		"short number":   {"m/01_init.sql": sql("x")},
		"no name":        {"m/001.sql": sql("x")},
		"empty name":     {"m/001_.sql": sql("x")},
		"uppercase name": {"m/001_Init.sql": sql("x")},
		"dash in name":   {"m/001_add-x.sql": sql("x")},
		"not a number":   {"m/0a1_init.sql": sql("x")},
		"zero version":   {"m/000_init.sql": sql("x")},
		"gap":            {"m/001_a.sql": sql("x"), "m/003_c.sql": sql("x")},
		"duplicate":      {"m/001_a.sql": sql("x"), "m/001_b.sql": sql("x")},
		"no 001":         {"m/002_b.sql": sql("x")},
	} {
		if ms, err := store.LoadMigrations(files, "m"); err == nil {
			t.Errorf("%s: expected error, got %+v", name, ms)
		}
	}
}

// TestMigrateFreshDatabase verifies first-run application, history recording and idempotent re-runs.
//
// Purpose: A new install must reach the latest schema on first `snapd-cli serve` and do nothing on later starts.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateFreshDatabase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}

	before, err := st.MigrationStatus(ctx)
	if err != nil || len(before) != len(embedded) || before[0].Applied || !before[0].Known {
		t.Fatalf("status before migrate: %+v, %v", before, err)
	}

	applied, err := st.ApplyMigrations(ctx)
	if err != nil || len(applied) != len(embedded) {
		t.Fatalf("first apply: %v, %v", versions(applied), err)
	}
	if !tableExists(t, st, "connections") || historyCount(t, st) != len(embedded) {
		t.Fatal("schema or history missing after first apply")
	}

	again, err := st.ApplyMigrations(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("second apply must be a no-op: %v, %v", versions(again), err)
	}
	if err := st.Migrate(ctx); err != nil || historyCount(t, st) != len(embedded) {
		t.Fatalf("Migrate re-run: %v", err)
	}

	after, err := st.MigrationStatus(ctx)
	if err != nil || !after[0].Applied || after[0].AppliedAt.IsZero() || after[0].Modified || after[0].Checksum != embedded[0].Checksum {
		t.Fatalf("status after migrate: %+v, %v", after, err)
	}
}

// TestMigrateAdoptsLegacyDatabase verifies a database whose tables exist without a migration history table is adopted without data loss.
//
// Purpose: Upgrading an existing install must record 001 as applied and keep its rows.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateAdoptsLegacyDatabase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, embedded[0].SQL); err != nil {
		t.Fatal(err)
	}
	// A 001-era connection with an endpoint, an ACTIVE key and an older VERIFY_ONLY key.
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO connections (id, alias, bank_slug, bank_name, payment_method, preset_version, profile_yaml_snapshot, profile_hash_sha256, rotation_grace_hours)
		VALUES ('11111111-1111-1111-1111-111111111111', 'legacy', 'nobu', 'Nobu', 'qris-mpm', '1.4.5', 'apiVersion: snapd.cloud/v1', 'h', 48);
		INSERT INTO partner_endpoints (id, connection_id, environment, outbound_base_url, outbound_client_key, outbound_partner_id, inbound_client_key)
		VALUES (gen_random_uuid(), '11111111-1111-1111-1111-111111111111', 'sandbox', 'https://sbx.bank', 'ck', 'pid', 'in-ck');
		INSERT INTO key_versions (id, connection_id, environment, key_role, version, provider, encrypted_envelope, state, verify_until)
		VALUES (gen_random_uuid(), '11111111-1111-1111-1111-111111111111', 'sandbox', 'outbound_hmac', 1, 'local-vault', 'old', 'VERIFY_ONLY', NOW() + INTERVAL '1 hour'),
		       (gen_random_uuid(), '11111111-1111-1111-1111-111111111111', 'sandbox', 'outbound_hmac', 2, 'local-vault', 'new', 'ACTIVE', NULL);`); err != nil {
		t.Fatal(err)
	}

	applied, err := st.ApplyMigrations(ctx)
	if err != nil || len(applied) != len(embedded) || applied[0].Version != 1 {
		t.Fatalf("adopt legacy: %v, %v", versions(applied), err)
	}
	conn, err := st.GetConnectionByAlias(ctx, "legacy")
	if err != nil || conn.CredentialName != "legacy" {
		t.Fatalf("legacy row lost: %+v %v", conn, err)
	}
	cred, err := st.GetCredentialByName(ctx, "legacy")
	if err != nil || cred.GraceOverride(store.EnvSandbox) == nil || *cred.GraceOverride(store.EnvSandbox) != 48 {
		t.Fatalf("legacy grace not carried: %+v %v", cred, err)
	}
	live, err := st.ListCredentialVersions(ctx, cred.ID, store.EnvSandbox, true, time.Now())
	if err != nil || len(live) != 1 || live[0].Version != 1 || live[0].OutboundClientKey != "ck" || live[0].InboundClientKey != "in-ck" ||
		string(live[0].Keys[store.KeyRoleOutboundHMAC].EncryptedEnvelope) != "new" {
		t.Fatalf("legacy endpoint and active key not migrated into v1: %+v %v", live, err)
	}
	if tableExists(t, st, "partner_endpoints") {
		t.Fatal("partner_endpoints should be dropped")
	}
}

// TestMigrateAppliesNewVersionsInOrder verifies a later release applies only its new migrations, in order.
//
// Purpose: Simulates upgrading to a release that ships 002 and 003 on top of the current schema.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateAppliesNewVersionsInOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	n := len(embedded)
	next := append(embedded[:n:n],
		store.NewMigration(n+1, "add_widgets", "CREATE TABLE widgets (id INT PRIMARY KEY)"),
		store.NewMigration(n+2, "widgets_label", "ALTER TABLE widgets ADD COLUMN label TEXT NOT NULL DEFAULT ''"),
	)
	applied, err := st.ApplyMigrationSet(ctx, next)
	if err != nil || len(applied) != 2 || applied[0].Version != n+1 || applied[1].Version != n+2 {
		t.Fatalf("upgrade: %v, %v", versions(applied), err)
	}
	if _, err := st.Pool().Exec(ctx, "INSERT INTO widgets (id, label) VALUES (1, 'ok')"); err != nil {
		t.Fatalf("new schema not usable: %v", err)
	}
	if historyCount(t, st) != n+2 {
		t.Fatal("history must list every applied version once")
	}
}

// TestMigrateFailureRollsBackRelease verifies a failing migration leaves the database exactly as before.
//
// Purpose: All pending migrations of a release apply atomically, so `snapd-cli serve` fails closed on a half-applied schema.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateFailureRollsBackRelease(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	n := len(embedded)
	broken := append(embedded[:n:n],
		store.NewMigration(n+1, "add_gadgets", "CREATE TABLE gadgets (id INT PRIMARY KEY)"),
		store.NewMigration(n+2, "broken", "ALTER TABLE does_not_exist ADD COLUMN x INT"),
	)
	applied, err := st.ApplyMigrationSet(ctx, broken)
	if err == nil || applied != nil || !strings.Contains(err.Error(), broken[n+1].File()) {
		t.Fatalf("expected failure naming %s, got %v, %v", broken[n+1].File(), versions(applied), err)
	}
	if tableExists(t, st, "gadgets") || historyCount(t, st) != n {
		t.Fatal("failed release must not leave partial schema or history")
	}
}

// TestMigrateRejectsEditedMigration verifies an applied migration whose SQL changed blocks startup.
//
// Purpose: Applied migrations are immutable; changes must ship as a new NNN file.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateRejectsEditedMigration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	n := len(embedded)
	original := append(embedded[:n:n], store.NewMigration(n+1, "add_things", "CREATE TABLE things (id INT)"))
	if _, err := st.ApplyMigrationSet(ctx, original); err != nil {
		t.Fatal(err)
	}
	edited := append(embedded[:n:n], store.NewMigration(n+1, "add_things", "CREATE TABLE things (id BIGINT)"))
	if _, err := st.ApplyMigrationSet(ctx, edited); !errors.Is(err, store.ErrMigrationChecksum) || !strings.Contains(err.Error(), edited[n].File()) {
		t.Fatalf("expected ErrMigrationChecksum naming %s, got %v", edited[n].File(), err)
	}
	states, err := st.MigrationStatusFor(ctx, edited)
	if err != nil || !states[n].Applied || !states[n].Modified {
		t.Fatalf("status must flag the edited migration: %+v, %v", states, err)
	}
}

// TestMigrateToleratesNewerDatabase verifies an older binary still starts after a newer release migrated the database.
//
// Purpose: Rolling updates and rollbacks run old code against the expanded schema (expand/contract policy).
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateToleratesNewerDatabase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st := openFresh(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	n := len(embedded)
	newer := append(embedded[:n:n], store.NewMigration(n+1, "future_table", "CREATE TABLE future_table (id INT)"))
	if _, err := st.ApplyMigrationSet(ctx, newer); err != nil {
		t.Fatal(err)
	}
	if applied, err := st.ApplyMigrations(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("older binary must start without changes: %v, %v", versions(applied), err)
	}
	states, err := st.MigrationStatus(ctx)
	if err != nil || len(states) != n+1 {
		t.Fatalf("status: %+v, %v", states, err)
	}
	last := states[n]
	if last.Known || !last.Applied || last.Version != n+1 || last.Name != "future_table" {
		t.Fatalf("newer migration must be reported as applied but unknown: %+v", last)
	}
}

// TestMigrateConcurrentReplicas verifies simultaneous replica starts apply each migration exactly once.
//
// Purpose: Multiple `snapd-cli serve` pods booting together must serialize on the advisory lock.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrateConcurrentReplicas(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dsn := freshDatabase(t)
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
		errs  []error
	)
	for range 5 {
		wg.Go(func() {
			st, err := store.NewPostgresStore(ctx, dsn)
			if err == nil {
				var applied []store.Migration
				applied, err = st.ApplyMigrations(ctx)
				st.Close()
				mu.Lock()
				total += len(applied)
				mu.Unlock()
			}
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(errs) != 0 || total != len(embedded) {
		t.Fatalf("replicas: applied %d total (want %d), errors %v", total, len(embedded), errs)
	}
	st, err := store.NewPostgresStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if historyCount(t, st) != len(embedded) {
		t.Fatal("each migration must be recorded exactly once")
	}
}

// unreadableFS lists files but fails to read them.
type unreadableFS struct{ fstest.MapFS }

// ReadFile always fails.
//
// Purpose: Simulates an I/O error while loading a migration file.
// Inputs: name (ignored).
// Outputs: nil and fs.ErrPermission.
func (unreadableFS) ReadFile(string) ([]byte, error) { return nil, fs.ErrPermission }

// TestMigrationLoadFailures verifies broken builds fail closed on load, apply and status.
//
// Purpose: A binary whose embedded migration set is invalid must never touch the database.
// Inputs: t (*testing.T) test harness (swaps a package variable, so not parallel).
// Outputs: None.
func TestMigrationLoadFailures(t *testing.T) {
	if _, err := store.LoadMigrations(unreadableFS{fstest.MapFS{"m/001_init.sql": {Data: []byte("SELECT 1")}}}, "m"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("unreadable file: %v", err)
	}
	st := openFresh(t)
	restore := store.SetMigrationSource(fstest.MapFS{})
	defer restore()
	if _, err := st.ApplyMigrations(t.Context()); err == nil {
		t.Fatal("apply must fail without migrations")
	}
	if err := st.Migrate(t.Context()); err == nil {
		t.Fatal("Migrate must fail without migrations")
	}
	if _, err := st.MigrationStatus(t.Context()); err == nil {
		t.Fatal("status must fail without migrations")
	}
	restore()
	if tableExists(t, st, "snapd_schema_migrations") {
		t.Fatal("a broken build must not create the history table")
	}
}

// TestMigrationDatabaseFailures verifies every database error path of apply and status.
//
// Purpose: Corrupt history tables, failing inserts, failing commits and closed pools surface as errors and change nothing.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestMigrationDatabaseFailures(t *testing.T) {
	t.Parallel()
	embedded, err := store.EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	n := len(embedded)
	exec := func(t *testing.T, st *store.PostgresStore, sql string) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("history missing columns", func(t *testing.T) {
		t.Parallel()
		st := openFresh(t)
		exec(t, st, "CREATE TABLE snapd_schema_migrations (version INTEGER PRIMARY KEY)")
		if _, err := st.ApplyMigrations(t.Context()); err == nil || !strings.Contains(err.Error(), "snapd_schema_migrations") {
			t.Fatalf("apply: %v", err)
		}
		if _, err := st.MigrationStatus(t.Context()); err == nil {
			t.Fatal("status must fail on a corrupt history table")
		}
	})

	t.Run("history row unreadable", func(t *testing.T) {
		t.Parallel()
		st := openFresh(t)
		exec(t, st, "CREATE TABLE snapd_schema_migrations (version TEXT PRIMARY KEY, name TEXT, checksum TEXT, applied_at TIMESTAMPTZ DEFAULT now())")
		exec(t, st, "INSERT INTO snapd_schema_migrations (version, name, checksum) VALUES ('one', 'init', 'x')")
		if _, err := st.MigrationStatus(t.Context()); err == nil || !strings.Contains(err.Error(), "scan") {
			t.Fatalf("status: %v", err)
		}
	})

	t.Run("record fails", func(t *testing.T) {
		t.Parallel()
		st := openFresh(t)
		set := append(embedded[:n:n], store.NewMigration(n+1, "drop_history", "DROP TABLE snapd_schema_migrations"))
		if _, err := st.ApplyMigrationSet(t.Context(), set); err == nil || !strings.Contains(err.Error(), "record "+set[n].File()) {
			t.Fatalf("record: %v", err)
		}
		if tableExists(t, st, "connections") {
			t.Fatal("failed release must roll back")
		}
	})

	t.Run("commit fails", func(t *testing.T) {
		t.Parallel()
		st := openFresh(t)
		set := append(embedded[:n:n], store.NewMigration(n+1, "reject_on_commit", `
CREATE FUNCTION reject_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'rejected on commit'; END $$;
CREATE CONSTRAINT TRIGGER reject_history AFTER INSERT ON snapd_schema_migrations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_history();`))
		if _, err := st.ApplyMigrationSet(t.Context(), set); err == nil || !strings.Contains(err.Error(), "commit migrations") {
			t.Fatalf("commit: %v", err)
		}
		if tableExists(t, st, "snapd_schema_migrations") {
			t.Fatal("failed commit must leave no history")
		}
	})

	t.Run("closed pool", func(t *testing.T) {
		t.Parallel()
		st := openFresh(t)
		st.Close()
		if _, err := st.ApplyMigrations(t.Context()); err == nil || !strings.Contains(err.Error(), "begin migration tx") {
			t.Fatalf("apply: %v", err)
		}
		if _, err := st.MigrationStatus(t.Context()); err == nil || !strings.Contains(err.Error(), "inspect") {
			t.Fatalf("status: %v", err)
		}
	})
}
