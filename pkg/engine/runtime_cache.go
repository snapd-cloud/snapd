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

type cachedEndpointEntry struct {
	ep        store.PartnerEndpointRecord
	expiresAt time.Time
}

type cachedKeyVersionsEntry struct {
	versions  []store.KeyVersionRecord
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

	metaMu       sync.RWMutex
	apiKeys      map[string]cachedAPIKeyEntry
	connections  map[string]cachedConnBundle
	endpoints    map[string]cachedEndpointEntry
	activeKeys   map[string]cachedKeyVersionsEntry
	verifiableKV map[string]cachedKeyVersionsEntry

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
		store:        st,
		presets:      make(map[string]preset.BankPreset),
		apiKeys:      make(map[string]cachedAPIKeyEntry),
		connections:  make(map[string]cachedConnBundle),
		endpoints:    make(map[string]cachedEndpointEntry),
		activeKeys:   make(map[string]cachedKeyVersionsEntry),
		verifiableKV: make(map[string]cachedKeyVersionsEntry),
		lastTouch:    make(map[string]time.Time),
		rsaSigs:      newRSASignatureMemo(rsaSignatureMemoTTL, rsaSignatureMemoMax),
	}
}

// invalidateAll flushes mutable metadata caches immediately after any administrative key, connection, or endpoint mutation.
//
// Purpose: Guarantees zero stale reads after RevokeAppAPIKey, SetConnectionPaused, ConfigureEnvironment, or RotateCredential.
// Inputs: None.
// Outputs: None.
func (a *runtimeAccelerator) invalidateAll() {
	a.metaMu.Lock()
	clear(a.apiKeys)
	clear(a.connections)
	clear(a.endpoints)
	clear(a.activeKeys)
	clear(a.verifiableKV)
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

// getPartnerEndpoint resolves a PartnerEndpointRecord for (connectionID, environment) from cache or PostgreSQL.
//
// Purpose: Avoids repeated SQL lookups for partner client/partner header metadata on the hot path.
// Inputs: ctx (request context), connectionID (UUID), environment ("sandbox"|"production").
// Outputs: (store.PartnerEndpointRecord, error).
func (a *runtimeAccelerator) getPartnerEndpoint(ctx context.Context, connectionID, environment string) (store.PartnerEndpointRecord, error) {
	cacheKey := connectionID + "|" + environment
	now := time.Now()
	a.metaMu.RLock()
	if entry, ok := a.endpoints[cacheKey]; ok && now.Before(entry.expiresAt) {
		a.metaMu.RUnlock()
		return entry.ep, nil
	}
	a.metaMu.RUnlock()

	ep, err := a.store.GetPartnerEndpoint(ctx, connectionID, environment)
	if err != nil {
		return store.PartnerEndpointRecord{}, err
	}
	a.metaMu.Lock()
	a.endpoints[cacheKey] = cachedEndpointEntry{
		ep:        ep,
		expiresAt: now.Add(runtimeMetaCacheTTL),
	}
	a.metaMu.Unlock()
	return ep, nil
}

// getActiveKeyVersion resolves the active KeyVersionRecord for (connectionID, environment, keyRole) from cache or PostgreSQL.
//
// Purpose: Eliminates per-request key_versions SELECT round-trips on outbound signing while staying coherent on rotation/rewrap.
// Inputs: ctx (request context), connectionID, environment, keyRole.
// Outputs: (store.KeyVersionRecord, error).
func (a *runtimeAccelerator) getActiveKeyVersion(ctx context.Context, connectionID, environment, keyRole string) (store.KeyVersionRecord, error) {
	cacheKey := connectionID + "|" + environment + "|" + keyRole
	now := time.Now()
	a.metaMu.RLock()
	if entry, ok := a.activeKeys[cacheKey]; ok && now.Before(entry.expiresAt) && len(entry.versions) == 1 {
		kv := entry.versions[0]
		a.metaMu.RUnlock()
		return kv, nil
	}
	a.metaMu.RUnlock()

	kv, err := a.store.GetActiveKeyVersion(ctx, connectionID, environment, keyRole)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	a.metaMu.Lock()
	a.activeKeys[cacheKey] = cachedKeyVersionsEntry{
		versions:  []store.KeyVersionRecord{kv},
		expiresAt: now.Add(runtimeMetaCacheTTL),
	}
	a.metaMu.Unlock()
	return kv, nil
}

// listVerifiableKeyVersions resolves ACTIVE and unexpired VERIFY_ONLY keys, filtering VerifyUntil against refNow on every call.
//
// Purpose: Accelerates inbound callback verification while preserving exact sub-second grace-period expiration semantics.
// Inputs: ctx (request context), connectionID, environment, keyRole, refNow (engine clock timestamp).
// Outputs: ([]store.KeyVersionRecord, error).
func (a *runtimeAccelerator) listVerifiableKeyVersions(
	ctx context.Context,
	connectionID, environment, keyRole string,
	refNow time.Time,
) ([]store.KeyVersionRecord, error) {
	cacheKey := connectionID + "|" + environment + "|" + keyRole
	wallNow := time.Now()
	a.metaMu.RLock()
	if entry, ok := a.verifiableKV[cacheKey]; ok && wallNow.Before(entry.expiresAt) {
		filtered := filterUnexpiredKeyVersions(entry.versions, refNow)
		a.metaMu.RUnlock()
		return filtered, nil
	}
	a.metaMu.RUnlock()

	list, err := a.store.ListVerifiableKeyVersions(ctx, connectionID, environment, keyRole, refNow)
	if err != nil {
		return nil, err
	}
	a.metaMu.Lock()
	a.verifiableKV[cacheKey] = cachedKeyVersionsEntry{
		versions:  slices.Clone(list),
		expiresAt: wallNow.Add(runtimeMetaCacheTTL),
	}
	a.metaMu.Unlock()
	return list, nil
}

// filterUnexpiredKeyVersions retains ACTIVE keys and VERIFY_ONLY keys whose VerifyUntil is strictly after refNow.
//
// Purpose: Ensures deterministic Engine clock advances expire cached VERIFY_ONLY keys immediately in memory.
// Inputs: list ([]store.KeyVersionRecord), refNow (reference UTC timestamp).
// Outputs: Filtered []store.KeyVersionRecord slice.
func filterUnexpiredKeyVersions(list []store.KeyVersionRecord, refNow time.Time) []store.KeyVersionRecord {
	out := make([]store.KeyVersionRecord, 0, len(list))
	utcNow := refNow.UTC()
	for _, kv := range list {
		if kv.State == store.KeyStateActive ||
			(kv.State == store.KeyStateVerifyOnly && kv.VerifyUntil != nil && kv.VerifyUntil.After(utcNow)) {
			out = append(out, kv)
		}
	}
	return out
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

// maybeExpireVerifyOnlyKeys executes ExpireVerifyOnlyKeys at most once per distinct engine clock second.
//
// Purpose: Eliminates redundant UPDATE key_versions scans on every VerifyInbound request while honoring simulated clock jumps.
// Inputs: ctx (request context), refNow (engine clock timestamp).
// Outputs: None.
func (a *runtimeAccelerator) maybeExpireVerifyOnlyKeys(ctx context.Context, refNow time.Time) {
	sec := refNow.Unix()
	prev := a.lastExpireUnix.Load()
	if prev == sec {
		return
	}
	if a.lastExpireUnix.CompareAndSwap(prev, sec) {
		if retired, err := a.store.ExpireVerifyOnlyKeys(ctx, refNow); err == nil && retired > 0 {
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
