package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memoKey builds a memo key for a StringToSign under key version id.
//
// Purpose: Keeps memo test cases short.
// Inputs: id (key version id), sts (StringToSign).
// Outputs: rsaMemoKey.
func memoKey(id, sts string) rsaMemoKey {
	return rsaMemoKey{keyVersionID: id, aad: "aad", digest: sha256.Sum256([]byte(sts))}
}

// TestRSASignatureMemoSingleflight verifies concurrent identical requests share one RSA computation.
//
// Purpose: Many callers signing the same StringToSign in the same second cost one private-key operation.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRSASignatureMemoSingleflight(t *testing.T) {
	t.Parallel()
	m := newRSASignatureMemo(2*time.Second, 16)
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	release := make(chan struct{})
	compute := func() ([]byte, error) {
		calls.Add(1)
		<-release
		return []byte("signature"), nil
	}
	var wg sync.WaitGroup
	results := make([][]byte, 16)
	for i := range results {
		wg.Go(func() {
			sig, err := m.sign(t.Context(), memoKey("kv1", "a|ts"), now, compute)
			if err != nil {
				t.Error(err)
			}
			results[i] = sig
		})
	}
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("expected 1 computation, got %d", calls.Load())
	}
	results[0][0] = 'X'
	for _, r := range results[1:] {
		if string(r) != "signature" {
			t.Fatalf("callers must get independent copies, got %q", r)
		}
	}

	other, err := m.sign(t.Context(), memoKey("kv2", "a|ts"), now, func() ([]byte, error) { return []byte("other"), nil })
	if err != nil || string(other) != "other" {
		t.Fatalf("a different key version must not share a signature: %q %v", other, err)
	}
}

// TestRSASignatureMemoErrorsAndExpiry verifies errors are never cached, waiters recover, and entries expire.
//
// Purpose: A failed or canceled leader never poisons other requests, and memory is reclaimed after the TTL.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRSASignatureMemoErrorsAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	m := newRSASignatureMemo(2*time.Second, 16)
	var calls int
	ok := func() ([]byte, error) { calls++; return []byte("sig"), nil }

	boom := errors.New("vault down")
	if _, err := m.sign(ctx, memoKey("kv", "err"), now, func() ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("leader error must be returned, got %v", err)
	}
	if sig, err := m.sign(ctx, memoKey("kv", "err"), now, ok); err != nil || string(sig) != "sig" || calls != 1 {
		t.Fatalf("errors must not be cached: %q %v calls=%d", sig, err, calls)
	}

	// A waiter whose leader failed computes on its own instead of inheriting the error.
	failed := &rsaMemoEntry{done: make(chan struct{}), err: boom}
	close(failed.done)
	m.entries[memoKey("kv", "waiter")] = failed
	if sig, err := m.sign(ctx, memoKey("kv", "waiter"), now, ok); err != nil || string(sig) != "sig" || calls != 2 {
		t.Fatalf("waiter must recompute after leader failure: %q %v calls=%d", sig, err, calls)
	}

	// A waiter gives up when its own request is canceled.
	m.entries[memoKey("kv", "stuck")] = &rsaMemoEntry{done: make(chan struct{})}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.sign(canceled, memoKey("kv", "stuck"), now, ok); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter must return its context error, got %v", err)
	}

	if _, err := m.sign(ctx, memoKey("kv", "ttl"), now, ok); err != nil || calls != 3 {
		t.Fatal(err)
	}
	if _, err := m.sign(ctx, memoKey("kv", "ttl"), now.Add(time.Second), ok); err != nil || calls != 3 {
		t.Fatal("entry must be reused within its TTL")
	}
	if _, err := m.sign(ctx, memoKey("kv", "ttl"), now.Add(3*time.Second), ok); err != nil || calls != 4 {
		t.Fatal("entry must be recomputed after its TTL")
	}
}

// TestRSASignatureMemoBound verifies the memo never grows beyond its limit.
//
// Purpose: Expired entries are swept, in-flight entries are kept, and when the memo is full new signatures are
// computed without being stored.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRSASignatureMemoBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	m := newRSASignatureMemo(2*time.Second, 2)
	var calls int
	ok := func() ([]byte, error) { calls++; return []byte("sig"), nil }

	m.entries[memoKey("kv", "inflight")] = &rsaMemoEntry{done: make(chan struct{})}
	if _, err := m.sign(ctx, memoKey("kv", "a"), now, ok); err != nil || len(m.entries) != 2 {
		t.Fatalf("entries=%d err=%v", len(m.entries), err)
	}
	if _, err := m.sign(ctx, memoKey("kv", "b"), now, ok); err != nil || len(m.entries) != 2 {
		t.Fatalf("a full memo must not grow: entries=%d err=%v", len(m.entries), err)
	}
	if _, err := m.sign(ctx, memoKey("kv", "b"), now, ok); err != nil || calls != 3 {
		t.Fatal("a signature computed while full is not stored")
	}
	later := now.Add(3 * time.Second)
	if _, err := m.sign(ctx, memoKey("kv", "b"), later, ok); err != nil || len(m.entries) != 2 {
		t.Fatalf("expired entries must be swept, in-flight kept: entries=%d err=%v", len(m.entries), err)
	}
	if _, ok := m.entries[memoKey("kv", "inflight")]; !ok {
		t.Fatal("sweep must keep in-flight entries")
	}
	if _, err := m.sign(ctx, memoKey("kv", "b"), later, ok); err != nil || calls != 4 {
		t.Fatal("entry stored after the sweep must be reused")
	}
}
