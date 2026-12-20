package store_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// mustCredential creates a bank credential for tests.
//
// Purpose: Connections require an existing credential.
// Inputs: t, st, ctx (tenant context), name.
// Outputs: Stored credential; fails the test on error.
func mustCredential(t *testing.T, st *store.PostgresStore, ctx context.Context, name string) store.BankCredentialRecord {
	t.Helper()
	cred, err := st.CreateCredential(ctx, store.BankCredentialRecord{Name: name, BankSlug: "nobu", BankName: "Nobu"})
	if err != nil {
		t.Fatalf("CreateCredential %q: %v", name, err)
	}
	return cred
}

// mustRevise writes a new credential version holding keys, superseding the current one with grace.
//
// Purpose: Shared rotation step for repository tests.
// Inputs: t, st, ctx, credentialID, env, grace, keys.
// Outputs: The new version; fails the test on error.
func mustRevise(t *testing.T, st *store.PostgresStore, ctx context.Context, credentialID, env string, grace time.Duration, keys ...store.KeyVersionRecord) store.CredentialVersionRecord {
	t.Helper()
	ver, _, err := st.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: credentialID,
		Environment:  env,
		NewKeys:      keys,
		Grace:        grace,
		Now:          time.Now(),
		Actor:        "test",
		Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
			cur.OutboundClientKey = "ck"
			cur.ChangedComponents = nil
			for _, k := range keys {
				cur.ChangedComponents = append(cur.ChangedComponents, k.KeyRole)
			}
			return cur, false, nil
		},
	})
	if err != nil {
		t.Fatalf("ReviseCredential: %v", err)
	}
	return ver
}

// TestCredentialCRUDAndGracePolicy covers credential creation, lookup, listing and grace overrides.
//
// Purpose: Credentials are tenant-scoped, uniquely named and carry nullable per-environment grace overrides.
// Inputs: t.
// Outputs: None.
func TestCredentialCRUDAndGracePolicy(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	cred := mustCredential(t, st, ctx, "nobu-main")
	if cred.ID == "" || cred.GraceOverride(store.EnvSandbox) != nil || cred.GraceOverride(store.EnvProduction) != nil {
		t.Fatalf("new credential: %+v", cred)
	}
	if _, err := st.CreateCredential(ctx, store.BankCredentialRecord{Name: "nobu-main", BankSlug: "nobu", BankName: "Nobu"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	other := store.WithTenant(ctx, "tenant-b")
	if _, err := st.CreateCredential(other, store.BankCredentialRecord{Name: "nobu-main", BankSlug: "nobu", BankName: "Nobu"}); err != nil {
		t.Fatalf("same name in another tenant: %v", err)
	}
	if _, err := st.GetCredentialByName(other, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing credential: %v", err)
	}

	updated, err := st.SetCredentialGraceOverride(ctx, cred.ID, store.EnvProduction, new(168))
	if err != nil || *updated.GraceOverride(store.EnvProduction) != 168 || updated.GraceOverride(store.EnvSandbox) != nil {
		t.Fatalf("set override: %+v %v", updated, err)
	}
	if _, err := st.SetCredentialGraceOverride(ctx, cred.ID, store.EnvSandbox, new(721)); err == nil {
		t.Fatal("grace above 720 accepted")
	}
	if _, err := st.SetCredentialGraceOverride(ctx, cred.ID, "staging", new(1)); err == nil {
		t.Fatal("unknown environment accepted")
	}
	cleared, err := st.SetCredentialGraceOverride(ctx, cred.ID, store.EnvProduction, nil)
	if err != nil || cleared.GraceOverride(store.EnvProduction) != nil {
		t.Fatalf("clear override: %+v %v", cleared, err)
	}
	if _, err := st.SetCredentialGraceOverride(ctx, "00000000-0000-0000-0000-000000000000", store.EnvSandbox, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing credential override: %v", err)
	}
	list, err := st.ListCredentials(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "nobu-main" {
		t.Fatalf("tenant-scoped list: %+v %v", list, err)
	}
}

// TestCredentialSharedByConnections checks that several connections share one credential and its status updates.
//
// Purpose: One bank credential serves many payment methods; Sandbox activation and base URL overrides apply per connection.
// Inputs: t.
// Outputs: None.
func TestCredentialSharedByConnections(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	cred := mustCredential(t, st, ctx, "nobu")
	for _, alias := range []string{"nobu-qris", "nobu-emoney"} {
		if _, err := st.CreateConnection(ctx, store.ConnectionRecord{Alias: alias, BankSlug: "nobu", CredentialID: cred.ID}); err != nil {
			t.Fatal(err)
		}
	}
	conns, err := st.ListConnectionsByCredential(ctx, cred.ID)
	if err != nil || len(conns) != 2 || conns[0].CredentialName != "nobu" {
		t.Fatalf("connections by credential: %+v %v", conns, err)
	}
	if err := st.SetCredentialConnectionsEnvStatus(ctx, cred.ID, store.EnvSandbox, store.StatusActive); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredentialConnectionsEnvStatus(ctx, cred.ID, "staging", store.StatusActive); err == nil {
		t.Fatal("unknown environment accepted")
	}
	if err := st.SetConnectionBaseURL(ctx, "nobu-emoney", store.EnvProduction, "https://emoney.bank"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetConnectionBaseURL(ctx, "missing", store.EnvProduction, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing alias: %v", err)
	}
	if err := st.SetConnectionBaseURL(ctx, "nobu-emoney", "staging", ""); err == nil {
		t.Fatal("unknown environment accepted")
	}
	got, err := st.GetConnectionByAlias(ctx, "nobu-emoney")
	if err != nil || got.SandboxStatus != store.StatusActive || got.ProdStatus != store.StatusUnconfigured ||
		got.BaseURLOverride(store.EnvProduction) != "https://emoney.bank" || got.BaseURLOverride(store.EnvSandbox) != "" {
		t.Fatalf("shared connection state: %+v %v", got, err)
	}
}

// TestCredentialVersionLifecycle walks a credential environment through configure, in-place edit, rotation,
// early retirement, extension, expiry and usage counting.
//
// Purpose: Proves versioned bundles keep exactly one ACTIVE version, VERIFY_ONLY windows honour the 30-day cap,
// and retire/extend reject versions outside an open window.
// Inputs: t.
// Outputs: None.
func TestCredentialVersionLifecycle(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	cred := mustCredential(t, st, ctx, "nobu")
	conn, err := st.CreateConnection(ctx, store.ConnectionRecord{Alias: "nobu-qris", CredentialID: cred.ID})
	if err != nil {
		t.Fatal(err)
	}
	hmac := store.KeyVersionRecord{KeyRole: store.KeyRoleOutboundHMAC, Provider: "local-vault", EncryptedEnvelope: []byte("v1")}
	pem := store.KeyVersionRecord{KeyRole: store.KeyRoleInboundBankRSAPub, Provider: "x509-spki", PublicPEM: "pem-1", FingerprintSHA256: "fp1"}

	// v1: first configuration.
	v1 := mustRevise(t, st, ctx, cred.ID, store.EnvSandbox, 24*time.Hour, hmac)
	if v1.Version != 1 || v1.State != store.KeyStateActive || v1.Keys[store.KeyRoleOutboundHMAC].Version != 1 || !slices.Equal(v1.ChangedComponents, []string{store.KeyRoleOutboundHMAC}) {
		t.Fatalf("v1: %+v", v1)
	}

	// In-place edit fills the empty bank key slot without a new version.
	inPlace, prev, err := st.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID, Environment: store.EnvSandbox, NewKeys: []store.KeyVersionRecord{pem},
		Apply: func(cur store.CredentialVersionRecord, exists bool) (store.CredentialVersionRecord, bool, error) {
			if !exists {
				t.Error("expected existing version")
			}
			cur.PartnerCode = "0071"
			cur.ChangedComponents = []string{store.KeyRoleInboundBankRSAPub, "partner_code"}
			return cur, true, nil
		},
	})
	if err != nil || prev != nil || inPlace.Version != 1 || inPlace.PartnerCode != "0071" || inPlace.Keys[store.KeyRoleInboundBankRSAPub].PublicPEM != "pem-1" ||
		!slices.Equal(inPlace.ChangedComponents, []string{store.KeyRoleOutboundHMAC, store.KeyRoleInboundBankRSAPub, "partner_code"}) {
		t.Fatalf("in-place: %+v prev=%v err=%v", inPlace, prev, err)
	}

	// An Apply error rolls back the inserted keys.
	sentinel := errors.New("nope")
	if _, _, err := st.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID, Environment: store.EnvSandbox, NewKeys: []store.KeyVersionRecord{hmac},
		Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
			return cur, false, sentinel
		},
	}); !errors.Is(err, sentinel) {
		t.Fatalf("apply error: %v", err)
	}
	if _, _, err := st.ReviseCredential(ctx, store.CredentialRevision{CredentialID: "00000000-0000-0000-0000-000000000000", Environment: store.EnvSandbox}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing credential: %v", err)
	}

	// v2: rotate client key and secret with a 24h grace window; v1 stays VERIFY_ONLY with both keys.
	hmac.EncryptedEnvelope = []byte("v2")
	before := time.Now()
	v2, prev, err := st.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID, Environment: store.EnvSandbox, NewKeys: []store.KeyVersionRecord{hmac}, Grace: 24 * time.Hour, Now: before, Actor: "alice",
		Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
			cur.OutboundClientKey = "ck-2"
			cur.ChangedComponents = []string{"outbound_client_key", store.KeyRoleOutboundHMAC}
			return cur, false, nil
		},
	})
	if err != nil || v2.Version != 2 || v2.CreatedBy != "alice" || v2.Keys[store.KeyRoleOutboundHMAC].Version != 2 ||
		v2.Keys[store.KeyRoleInboundBankRSAPub].Version != 1 || prev == nil || prev.State != store.KeyStateVerifyOnly ||
		prev.VerifyUntil == nil || prev.VerifyUntil.Sub(before) < 23*time.Hour {
		t.Fatalf("v2: %+v prev=%+v err=%v", v2, prev, err)
	}
	live, err := st.ListCredentialVersions(ctx, cred.ID, store.EnvSandbox, true, time.Now())
	if err != nil || len(live) != 2 || live[0].Version != 2 || live[1].Version != 1 || string(live[1].Keys[store.KeyRoleOutboundHMAC].EncryptedEnvelope) != "v1" {
		t.Fatalf("live during grace: %+v %v", live, err)
	}

	// Extend is capped at 720 hours after the rotation; a second extension at the cap conflicts.
	ext, err := st.ExtendCredentialVersion(ctx, cred.ID, store.EnvSandbox, 1, 10000, time.Now())
	if err != nil || ext.VerifyUntil.Sub(*ext.SupersededAt) != store.MaxGraceHours*time.Hour {
		t.Fatalf("extend capped: %+v %v", ext, err)
	}
	if _, err := st.ExtendCredentialVersion(ctx, cred.ID, store.EnvSandbox, 1, 1, time.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("extend beyond cap: %v", err)
	}
	if _, err := st.ExtendCredentialVersion(ctx, cred.ID, store.EnvSandbox, 2, 1, time.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("extend ACTIVE: %v", err)
	}
	if _, err := st.ExtendCredentialVersion(ctx, cred.ID, store.EnvSandbox, 9, 1, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("extend missing: %v", err)
	}

	// Usage counts successful runtime calls per version.
	for _, ev := range []store.AuditEventRecord{
		{Action: "INBOUND_VERIFY_CALLBACK", KeyVersion: 1, Result: "VALID"},
		{Action: "INBOUND_VERIFY_CALLBACK", KeyVersion: 1, Result: "VALID"},
		{Action: "OUTBOUND_SIGN_SERVICE", KeyVersion: 2, Result: "OK"},
		{Action: "INBOUND_VERIFY_CALLBACK", KeyVersion: 1, Result: "INVALID_SIGNATURE"},
		{Action: "CREDENTIAL_ROTATED", KeyVersion: 2, Result: "OK"},
	} {
		ev.Actor, ev.ConnectionAlias, ev.Environment, ev.Direction, ev.MethodPath, ev.ReasonCode = "k", conn.Alias, store.EnvSandbox, "INBOUND", "POST /x", "OK"
		if err := st.AppendAuditEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	usage, err := st.CredentialUsage(ctx, cred.ID, store.EnvSandbox, time.Now().Add(-time.Hour))
	if err != nil || len(usage) != 2 || usage[0].Version != 2 || usage[0].Count != 1 || usage[1].Version != 1 || usage[1].Count != 2 {
		t.Fatalf("usage: %+v %v", usage, err)
	}

	// Retire ends the window now; a retired version can be neither retired nor extended again.
	retired, err := st.RetireCredentialVersion(ctx, cred.ID, store.EnvSandbox, 1, time.Now(), "alice", "bank switched")
	if err != nil || retired.State != store.KeyStateRetired || retired.RetiredBy != "alice" || retired.RetireReason != "bank switched" {
		t.Fatalf("retire: %+v %v", retired, err)
	}
	for _, err := range []error{
		func() error {
			_, err := st.RetireCredentialVersion(ctx, cred.ID, store.EnvSandbox, 1, time.Now(), "a", "r")
			return err
		}(),
		func() error {
			_, err := st.ExtendCredentialVersion(ctx, cred.ID, store.EnvSandbox, 1, 1, time.Now())
			return err
		}(),
		func() error {
			_, err := st.RetireCredentialVersion(ctx, cred.ID, store.EnvSandbox, 2, time.Now(), "a", "r")
			return err
		}(),
	} {
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected conflict, got %v", err)
		}
	}
	if _, err := st.RetireCredentialVersion(ctx, cred.ID, store.EnvSandbox, 9, time.Now(), "a", "r"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retire missing: %v", err)
	}

	// v3 with zero grace retires v2 immediately; v4 with grace then expires automatically.
	v3 := mustRevise(t, st, ctx, cred.ID, store.EnvSandbox, 0, hmac)
	all, err := st.ListCredentialVersions(ctx, cred.ID, store.EnvSandbox, false, time.Now())
	if err != nil || len(all) != 3 || all[0].ID != v3.ID || all[1].State != store.KeyStateRetired || all[1].RetireReason == "" {
		t.Fatalf("zero grace: %+v %v", all, err)
	}
	mustRevise(t, st, ctx, cred.ID, store.EnvSandbox, time.Hour, hmac)
	if n, err := st.ExpireVerifyOnlyVersions(ctx, time.Now().Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	got, err := st.GetCredentialVersion(ctx, cred.ID, store.EnvSandbox, 3)
	if err != nil || got.State != store.KeyStateRetired || got.RetireReason != "grace period ended" {
		t.Fatalf("expired v3: %+v %v", got, err)
	}
	if live, _ := st.ListCredentialVersions(ctx, cred.ID, store.EnvProduction, true, time.Now()); len(live) != 0 {
		t.Fatal("environment leak")
	}
}

// TestConcurrentCredentialRevisions proves the credential row lock serializes rotations.
//
// Purpose: Concurrent rotations must produce consecutive versions and never two ACTIVE versions.
// Inputs: t.
// Outputs: None.
func TestConcurrentCredentialRevisions(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	cred := mustCredential(t, st, ctx, "race")
	key := store.KeyVersionRecord{KeyRole: store.KeyRoleInboundCallbackHMAC, Provider: "local-vault", EncryptedEnvelope: []byte("sealed")}
	mustRevise(t, st, ctx, cred.ID, store.EnvSandbox, time.Hour, key)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { mustRevise(t, st, ctx, cred.ID, store.EnvSandbox, time.Hour, key) })
	}
	wg.Wait()
	all, err := st.ListCredentialVersions(ctx, cred.ID, store.EnvSandbox, false, time.Now())
	if err != nil || len(all) != 5 {
		t.Fatalf("versions: %d %v", len(all), err)
	}
	active := 0
	for i, v := range all {
		if v.Version != 5-i || v.Keys[key.KeyRole].Version != 5-i {
			t.Fatalf("non-consecutive versions: %+v", all)
		}
		if v.State == store.KeyStateActive {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("expected one ACTIVE version, got %d", active)
	}
}
