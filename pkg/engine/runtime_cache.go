package engine

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/store"
)

const (
	runtimeMetaCacheTTL = 2 * time.Second
	apiKeyTouchInterval = 15 * time.Second
	maxAuditGroupBatch  = 64
	numAuditLanes       = 8
)

type cachedAPIKeyEntry struct {
	rec       store.AppAPIKeyRecord
	expiresAt time.Time
}

type cachedConnBundle struct {
	conn      store.ConnectionRecord
	expiresAt time.Time
}

type cachedVersionsEntry struct {
	versions  []store.CredentialVersionRecord
	expiresAt time.Time
}

type auditCommitReq struct {
	ctx  context.Context
	ev   store.AuditEventRecord
	done chan error
}

type auditLane struct {
	mu       sync.Mutex
	inFlight bool
	pending  []auditCommitReq
}

// runtimeAccelerator provides coherent short-TTL metadata caching, immutable preset caching, and multi-lane group-commit audit batching.
type runtimeAccelerator struct {
	store *store.PostgresStore

	presetMu sync.RWMutex
	presets  map[string]preset.BankPreset

	metaMu      sync.RWMutex
	apiKeys     map[string]cachedAPIKeyEntry
	connections map[string]cachedConnBundle
	versions    map[string]cachedVersionsEntry

	touchMu   sync.Mutex
	lastTouch map[string]time.Time

	lastExpireUnix atomic.Int64

	laneCursor atomic.Uint64
	auditLanes [numAuditLanes]auditLane

	rsaSigs *rsaSignatureMemo
}

// newRuntimeAccelerator constructs a runtimeAccelerator bound to st.
//
// Purpose: Eliminates redundant YAML parsing, per-request row-lock updates, and unbatched SQL round-trips under high concurrency.
// Inputs: st (*store.PostgresStore).
// Outputs: *runtimeAccelerator ready for concurrent runtime calls.
func newRuntimeAccelerator(st *store.PostgresStore) *runtimeAccelerator {
	return &runtimeAccelerator{
		store:       st,
		presets:     make(map[string]preset.BankPreset),
		apiKeys:     make(map[string]cachedAPIKeyEntry),
		connections: make(map[string]cachedConnBundle),
		versions:    make(map[string]cachedVersionsEntry),
		lastTouch:   make(map[string]time.Time),
		rsaSigs:     newRSASignatureMemo(rsaSignatureMemoTTL, rsaSignatureMemoMax),
	}
}

// invalidateAll flushes mutable metadata caches immediately after any administrative key, connection, or endpoint mutation.
//
// Purpose: Guarantees zero stale reads after RevokeAppAPIKey, SetConnectionPaused, credential configuration, rotation or retirement.
// Inputs: None.
// Outputs: None.
func (a *runtimeAccelerator) invalidateAll() {
	a.metaMu.Lock()
	clear(a.apiKeys)
	clear(a.connections)
	clear(a.versions)
	a.metaMu.Unlock()
	a.lastExpireUnix.Store(0)
}

// parseOrCachedPreset returns the parsed preset.BankPreset for an immutable SHA-256 profile snapshot without re-parsing YAML.
//
// Purpose: Eliminates gopkg.in/yaml.v3 parsing and structural validation overhead on every Sign/Verify call.
// Inputs: profileHash (64-hex SHA-256 snapshot digest), rawYAML (immutable connection YAML snapshot).
// Outputs: (preset.BankPreset, error).
func (a *runtimeAccelerator) parseOrCachedPreset(profileHash, rawYAML string) (preset.BankPreset, error) {
	if profileHash != "" {
		a.presetMu.RLock()
		if p, ok := a.presets[profileHash]; ok {
			a.presetMu.RUnlock()
			return p, nil
		}
		a.presetMu.RUnlock()
	}
	parsed, err := preset.ParseYAML([]byte(rawYAML))
	if err != nil {
		return preset.BankPreset{}, err
	}
	if profileHash != "" {
		a.presetMu.Lock()
		a.presets[profileHash] = parsed
		a.presetMu.Unlock()
	}
	return parsed, nil
}

// getAppAPIKeyByHash resolves an AppAPIKeyRecord from the short-TTL cache or PostgreSQL.
//
// Purpose: Avoids repeated SQL lookups for hot Bearer `snap_test_...` / `snap_live_...` hashes.
// Inputs: ctx (request context), hashHex (64-hex SHA-256 digest).
// Outputs: (store.AppAPIKeyRecord, error).
func (a *runtimeAccelerator) getAppAPIKeyByHash(ctx context.Context, hashHex string) (store.AppAPIKeyRecord, error) {
	now := time.Now()
	a.metaMu.RLock()
	if entry, ok := a.apiKeys[hashHex]; ok && now.Before(entry.expiresAt) {
		a.metaMu.RUnlock()
		return entry.rec, nil
	}
	a.metaMu.RUnlock()

	rec, err := a.store.GetAppAPIKeyByHash(ctx, hashHex)
	if err != nil {
		return store.AppAPIKeyRecord{}, err
	}
	a.metaMu.Lock()
	a.apiKeys[hashHex] = cachedAPIKeyEntry{
		rec:       rec,
		expiresAt: now.Add(runtimeMetaCacheTTL),
	}
	a.metaMu.Unlock()
	return rec, nil
}

// getConnectionByAlias resolves a tenant-scoped ConnectionRecord from the short-TTL cache or PostgreSQL.
//
// Purpose: Avoids repeated SQL lookups for active SNAP connection metadata on high-TPS endpoints.
// Inputs: tenantCtx (tenant-scoped context), alias (normalized connection alias).
// Outputs: (store.ConnectionRecord, error).
func (a *runtimeAccelerator) getConnectionByAlias(tenantCtx context.Context, alias string) (store.ConnectionRecord, error) {
	cacheKey := store.TenantFromContext(tenantCtx) + "|" + alias
	now := time.Now()
	a.metaMu.RLock()
	if entry, ok := a.connections[cacheKey]; ok && now.Before(entry.expiresAt) {
		a.metaMu.RUnlock()
		return entry.conn, nil
	}
	a.metaMu.RUnlock()

	conn, err := a.store.GetConnectionByAlias(tenantCtx, alias)
	if err != nil {
		return store.ConnectionRecord{}, err
	}
	a.metaMu.Lock()
	a.connections[cacheKey] = cachedConnBundle{
		conn:      conn,
		expiresAt: now.Add(runtimeMetaCacheTTL),
	}
	a.metaMu.Unlock()
	return conn, nil
}

// liveVersions resolves the ACTIVE and unexpired VERIFY_ONLY versions of a credential environment, newest first.
//
// Purpose: Serves outbound signing (the ACTIVE version) and inbound verification (every live version) from a
// short-TTL cache while applying each grace deadline against refNow on every call.
// Inputs: ctx (tenant context), credentialID, environment, refNow (engine clock).
// Outputs: Live versions with keys loaded, or error.
func (a *runtimeAccelerator) liveVersions(ctx context.Context, credentialID, environment string, refNow time.Time) ([]store.CredentialVersionRecord, error) {
	cacheKey := credentialID + "|" + environment
	wallNow := time.Now()
	a.metaMu.RLock()
	entry, ok := a.versions[cacheKey]
	a.metaMu.RUnlock()
	if !ok || !wallNow.Before(entry.expiresAt) {
		list, err := a.store.ListCredentialVersions(ctx, credentialID, environment, true, refNow)
		if err != nil {
			return nil, err
		}
		entry = cachedVersionsEntry{versions: list, expiresAt: wallNow.Add(runtimeMetaCacheTTL)}
		a.metaMu.Lock()
		a.versions[cacheKey] = entry
		a.metaMu.Unlock()
	}
	return slices.DeleteFunc(slices.Clone(entry.versions), func(v store.CredentialVersionRecord) bool {
		return !v.Live(refNow)
	}), nil
}

// maybeTouchAppAPIKey updates app_api_keys.last_used_at synchronously on first touch and throttles repeat writes for 15s.
//
// Purpose: Eliminates 64-way PostgreSQL row-lock serialization on app_api_keys when concurrent workers share one API key.
// Inputs: ctx (request context), keyID (UUID), now (engine clock timestamp).
// Outputs: None.
func (a *runtimeAccelerator) maybeTouchAppAPIKey(ctx context.Context, keyID string, now time.Time) {
	wallNow := time.Now()
	a.touchMu.Lock()
	last, seen := a.lastTouch[keyID]
	if seen && wallNow.Sub(last) < apiKeyTouchInterval {
		a.touchMu.Unlock()
		return
	}
	a.lastTouch[keyID] = wallNow
	a.touchMu.Unlock()

	_ = a.store.TouchAppAPIKeyUsage(ctx, keyID, now)
}

// maybeExpireVerifyOnlyKeys executes ExpireVerifyOnlyVersions at most once per distinct engine clock second.
//
// Purpose: Eliminates redundant UPDATE credential_versions scans on every VerifyInbound request while honoring simulated clock jumps.
// Inputs: ctx (request context), refNow (engine clock timestamp).
// Outputs: None.
func (a *runtimeAccelerator) maybeExpireVerifyOnlyKeys(ctx context.Context, refNow time.Time) {
	sec := refNow.Unix()
	prev := a.lastExpireUnix.Load()
	if prev == sec {
		return
	}
	if a.lastExpireUnix.CompareAndSwap(prev, sec) {
		if retired, err := a.store.ExpireVerifyOnlyVersions(ctx, refNow); err == nil && retired > 0 {
			a.invalidateAll()
			a.lastExpireUnix.Store(sec)
		}
	}
}

// commitAuditEvent durably commits ev using multi-lane zero-delay group commit backed by bulk UNNEST inserts.
//
// Purpose: Slashes p95/p99 tail latency under high concurrency by sharding group commits across 8 parallel PostgreSQL lanes.
// Inputs: ctx (tenant-scoped request context), ev (secret-free AuditEventRecord).
// Outputs: nil once durably committed in PostgreSQL, or database/context error.
func (a *runtimeAccelerator) commitAuditEvent(ctx context.Context, ev store.AuditEventRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ev.TenantID == "" {
		ev.TenantID = store.TenantFromContext(ctx)
	}
	req := auditCommitReq{
		ctx:  ctx,
		ev:   ev,
		done: make(chan error, 1),
	}

	lane := &a.auditLanes[(a.laneCursor.Add(1)-1)%numAuditLanes]
	lane.mu.Lock()
	lane.pending = append(lane.pending, req)
	shouldLead := !lane.inFlight
	if shouldLead {
		lane.inFlight = true
	}
	lane.mu.Unlock()

	if shouldLead {
		a.drainAuditLane(lane)
	}

	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// drainAuditLane flushes queued auditCommitReq slices on lane via single-statement AppendAuditEventsBatch until empty.
//
// Purpose: Per-lane leader loop executing multi-row UNNEST inserts with 1 WAL commit per batch.
// Inputs: lane (*auditLane).
// Outputs: Completes every drained request's done channel with the PostgreSQL commit result.
func (a *runtimeAccelerator) drainAuditLane(lane *auditLane) {
	for {
		lane.mu.Lock()
		if len(lane.pending) == 0 {
			lane.inFlight = false
			lane.mu.Unlock()
			return
		}
		n := min(len(lane.pending), maxAuditGroupBatch)
		batchReqs := slices.Clone(lane.pending[:n])
		lane.pending = lane.pending[n:]
		lane.mu.Unlock()

		var commitErr error
		if len(batchReqs) == 1 {
			commitErr = a.store.AppendAuditEvent(batchReqs[0].ctx, batchReqs[0].ev)
		} else {
			events := make([]store.AuditEventRecord, len(batchReqs))
			for i, r := range batchReqs {
				events[i] = r.ev
			}
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			commitErr = a.store.AppendAuditEventsBatch(flushCtx, events)
			cancel()
		}
		for _, r := range batchReqs {
			r.done <- commitErr
		}
	}
}
