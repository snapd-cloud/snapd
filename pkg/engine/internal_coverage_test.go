package engine

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// Purpose: Verify cancellations before and during an audit wait.
// Inputs: Isolated runtime with an occupied lane.
// Outputs: Both requests must observe cancellation.
func TestCancelAuditWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newRuntimeAccelerator(nil)
		a.auditLanes[0].inFlight = true
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- a.commitAuditEvent(ctx, store.AuditEventRecord{}) }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-done, context.Canceled) || !errors.Is(a.commitAuditEvent(ctx, store.AuditEventRecord{}), context.Canceled) {
			t.Fatal("missed cancellation")
		}
	})
}

// Purpose: Verify a queued audit batch reaches durable storage.
// Inputs: Migrated engine test store.
// Outputs: Checks acknowledgements and persisted event count.
func CheckAuditBatch(t *testing.T, st *store.PostgresStore) {
	a := newRuntimeAccelerator(st)
	lane := &auditLane{inFlight: true}
	requests := make([]auditCommitReq, 2)
	for i := range requests {
		requests[i] = auditCommitReq{ctx: t.Context(), done: make(chan error, 1), ev: store.AuditEventRecord{ConnectionAlias: "batch", Result: "OK", Action: "verify"}}
	}
	lane.pending = requests
	a.drainAuditLane(lane)
	for _, r := range requests {
		if err := <-r.done; err != nil {
			t.Fatal(err)
		}
	}
	if got, err := st.ListAuditEvents(t.Context(), "batch", 10); err != nil || len(got) != 2 || lane.inFlight {
		t.Fatalf("batch count %d: %v", len(got), err)
	}
}

// Purpose: Reject invalid RSA material before storage or export.
// Inputs: Missing key and synthetic metadata.
// Outputs: No key record or archive is released.
func TestInvalidRSAMaterial(t *testing.T) {
	if _, err := new(Engine).storeBankKey(t.Context(), "id", "sandbox", nil, 0); err == nil {
		t.Fatal("stored invalid RSA")
	}
	if pem, _, zip, err := publicBundle("test", "sandbox", "pem", nil); err == nil || pem != "" || zip != nil {
		t.Fatal("exported invalid RSA")
	}
}
