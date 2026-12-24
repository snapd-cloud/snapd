package store_test

import (
	"testing"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestAppKeyRemembersItsCreator reads a new key and one issued before the creator was recorded.
//
// Purpose: An operator must be able to tell which keys a person issued, and old keys must stay readable.
// Inputs: t (*testing.T) test harness.
// Outputs: Fails if the creator is lost on insert, lookup or list, or if the previous release cannot insert any more.
func TestAppKeyRemembersItsCreator(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	rec, err := st.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{Name: "new", KeyPrefix: "snap_test_1", KeyHashSHA256: "hash-new", Environment: store.EnvSandbox, CreatedBy: "ops@example.test"})
	if err != nil || rec.CreatedBy != "ops@example.test" {
		t.Fatalf("create: %+v %v", rec, err)
	}
	// The previous release inserts without the column.
	if _, err := st.Pool().Exec(ctx, `INSERT INTO app_api_keys (id, name, key_prefix, key_hash_sha256, environment) VALUES ('00000000-0000-7000-8000-000000000001', 'old', 'snap_test_0', 'hash-old', 'sandbox')`); err != nil {
		t.Fatal(err)
	}
	for hash, want := range map[string]string{"hash-new": "ops@example.test", "hash-old": ""} {
		if got, err := st.GetAppAPIKeyByHash(ctx, hash); err != nil || got.CreatedBy != want {
			t.Errorf("%s: creator %q, %v", hash, got.CreatedBy, err)
		}
	}
	keys, err := st.ListAppAPIKeys(ctx)
	if err != nil || len(keys) != 2 {
		t.Fatalf("list: %+v %v", keys, err)
	}
	for _, k := range keys {
		if (k.Name == "new") != (k.CreatedBy == "ops@example.test") {
			t.Errorf("list: %s was created by %q", k.Name, k.CreatedBy)
		}
	}
}
