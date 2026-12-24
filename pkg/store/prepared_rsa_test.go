package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestPreparedRSAKeyLifecycle stores, replaces, activates and discards a waiting key.
//
// Purpose: At most one key waits per environment, a replaced or discarded key leaves no material behind, and only the
// key that is named becomes part of a version.
// Inputs: t.
// Outputs: None.
func TestPreparedRSAKeyLifecycle(t *testing.T) {
	st := newCleanStore(t)
	ctx := t.Context()
	cred, err := st.CreateCredential(ctx, store.BankCredentialRecord{Name: "nobu", BankSlug: "nobu", BankName: "Nobu"})
	if err != nil {
		t.Fatal(err)
	}
	key := func(fingerprint string) store.KeyVersionRecord {
		return store.KeyVersionRecord{
			CredentialID: cred.ID, Environment: store.EnvSandbox, KeyRole: store.KeyRoleOutboundRSA, Provider: "local",
			EncryptedEnvelope: []byte{1}, PublicPEM: "pem-" + fingerprint, FingerprintSHA256: fingerprint,
			Escrow: &store.EscrowSeal{RecipientFingerprint: "r", Wrapped: []byte{2}},
		}
	}
	revise := func(ctx context.Context, prepared string) (store.CredentialVersionRecord, error) {
		v, _, err := st.ReviseCredential(ctx, store.CredentialRevision{
			CredentialID: cred.ID, Environment: store.EnvSandbox, PreparedRSA: prepared,
			Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
				return cur, false, nil
			},
		})
		return v, err
	}

	if _, err := st.PreparedRSAKey(ctx, cred.ID, store.EnvSandbox); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nothing waits yet: %v", err)
	}
	first, err := st.PrepareRSAKey(ctx, key("one"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PrepareRSAKey(ctx, key("two")); err != nil {
		t.Fatal(err)
	}
	got, err := st.PreparedRSAKey(ctx, cred.ID, store.EnvSandbox)
	if err != nil || got.FingerprintSHA256 != "two" || got.PublicPEM != "pem-two" || got.EncryptedEnvelope != nil {
		t.Fatalf("waiting key: %+v %v", got, err)
	}
	if items, err := st.EscrowItems(ctx, []string{first.ID, got.ID}); err != nil || len(items) != 1 {
		t.Fatalf("the replaced key left its escrow copy: %d %v", len(items), err)
	}

	if _, err := revise(ctx, "one"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("activated a replaced key: %v", err)
	}
	v, err := revise(ctx, "two")
	if err != nil || v.OutboundRSAKeyID != got.ID {
		t.Fatalf("activate: %+v %v", v, err)
	}
	if err := st.DiscardPreparedRSAKey(ctx, cred.ID, store.EnvSandbox); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("discarded a key in use: %v", err)
	}
	if _, err := st.PrepareRSAKey(ctx, key("three")); err != nil {
		t.Fatal(err)
	}
	if err := st.DiscardPreparedRSAKey(ctx, cred.ID, store.EnvSandbox); err != nil {
		t.Fatal(err)
	}

	foreign := store.WithTenant(ctx, "someone-else")
	if _, err := st.PrepareRSAKey(foreign, key("four")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("prepared a key on another tenant's credential: %v", err)
	}
	bad := key("five")
	bad.Environment = "uat"
	if _, err := st.PrepareRSAKey(ctx, bad); err == nil {
		t.Fatal("unknown environment accepted")
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if err := st.DiscardPreparedRSAKey(stopped, cred.ID, store.EnvSandbox); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a database failure must not read as 'nothing waits': %v", err)
	}
	if err := st.SetAntiReplayWindow(stopped, 60); err == nil {
		t.Fatal("a database failure was hidden")
	}
}
