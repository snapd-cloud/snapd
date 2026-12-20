package engine

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	// rsaSignatureMemoTTL is how long a computed RSA signature is reused. SNAP timestamps have one-second resolution,
	// so a StringToSign rarely repeats after this window.
	rsaSignatureMemoTTL = 2 * time.Second
	// rsaSignatureMemoMax bounds the number of memoized signatures.
	rsaSignatureMemoMax = 8192
)

// rsaMemoKey identifies one RSA signature: the key version, its scope AAD and the SHA-256 digest of the StringToSign.
type rsaMemoKey struct {
	keyVersionID string
	aad          string
	digest       [32]byte
}

// rsaMemoEntry is one signature, in flight until done is closed.
type rsaMemoEntry struct {
	done      chan struct{}
	sig       []byte
	err       error
	expiresAt time.Time // zero while in flight
}

// rsaSignatureMemo deduplicates RSA-SHA256 PKCS#1 v1.5 signing. The scheme is deterministic, so the same key and
// StringToSign always yield the same signature: identical requests (leg 1 B2B tokens signed in the same second) share
// one private-key operation, and concurrent ones wait for it (singleflight).
type rsaSignatureMemo struct {
	mu      sync.Mutex
	ttl     time.Duration
	limit   int
	entries map[rsaMemoKey]*rsaMemoEntry
}

// newRSASignatureMemo creates an empty memo.
//
// Purpose: Constructor used by the runtime accelerator (and tests with small limits).
// Inputs: ttl (reuse window), limit (entry limit).
// Outputs: *rsaSignatureMemo.
func newRSASignatureMemo(ttl time.Duration, limit int) *rsaSignatureMemo {
	return &rsaSignatureMemo{ttl: ttl, limit: limit, entries: make(map[rsaMemoKey]*rsaMemoEntry)}
}

// sign returns the memoized signature for key, or computes it once with compute.
//
// Purpose: Collapse identical RSA signing work without ever sharing a failure: errors are not cached, and a caller
// whose leader failed computes on its own.
// Inputs: ctx (caller's request context, honored while waiting), key (memo key), now (engine clock), compute (signer).
// Outputs: A private copy of the signature, or compute's error, or ctx's error if canceled while waiting.
func (m *rsaSignatureMemo) sign(ctx context.Context, key rsaMemoKey, now time.Time, compute func() ([]byte, error)) ([]byte, error) {
	m.mu.Lock()
	if e, ok := m.entries[key]; ok && (e.expiresAt.IsZero() || now.Before(e.expiresAt)) {
		m.mu.Unlock()
		select {
		case <-e.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if e.err != nil {
			return compute()
		}
		return slices.Clone(e.sig), nil
	}
	if len(m.entries) >= m.limit {
		maps.DeleteFunc(m.entries, func(_ rsaMemoKey, e *rsaMemoEntry) bool {
			return !e.expiresAt.IsZero() && !now.Before(e.expiresAt)
		})
	}
	if len(m.entries) >= m.limit {
		m.mu.Unlock()
		return compute()
	}
	e := &rsaMemoEntry{done: make(chan struct{})}
	m.entries[key] = e
	m.mu.Unlock()

	sig, err := compute()

	m.mu.Lock()
	e.sig, e.err = sig, err
	if err != nil {
		delete(m.entries, key) // an in-flight entry is never replaced, so this is still e
	} else {
		e.expiresAt = now.Add(m.ttl)
	}
	close(e.done)
	m.mu.Unlock()
	return slices.Clone(sig), err
}
