package store_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestQueryAuditEventsPagesThroughAdminChanges reads a mixed log page by page.
//
// Purpose: Administrative changes must stay reachable however many sign and verify events a tenant has.
// Inputs: t; two tenants, several events in the same instant.
// Outputs: Fails on a lost, repeated or foreign event, or a sign event in the administrative view.
func TestQueryAuditEventsPagesThroughAdminChanges(t *testing.T) {
	st := newCleanStore(t)
	ctx := store.WithTenant(t.Context(), "audit-paging")
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	directions := []string{store.DirectionOutbound, "ADMIN", store.DirectionInbound, "CATALOG", store.DirectionOutbound}
	for i := range 20 {
		// Pairs share one instant, so the order inside a pair comes from the ID.
		if err := st.AppendAuditEvent(ctx, store.AuditEventRecord{
			OccurredAt: at.Add(time.Duration(i/2) * time.Second), Actor: "a", Action: fmt.Sprint("E", i),
			ConnectionAlias: "conn", Direction: directions[i%len(directions)], Result: "OK",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AppendAuditEvent(store.WithTenant(t.Context(), "someone-else"), store.AuditEventRecord{Actor: "b", Action: "FOREIGN", Direction: "ADMIN", Result: "OK"}); err != nil {
		t.Fatal(err)
	}
	read := func(q store.AuditQuery) []string {
		t.Helper()
		var got []string
		for {
			page, err := st.QueryAuditEvents(ctx, q)
			if err != nil || len(page) > q.Limit {
				t.Fatalf("%d events, %v", len(page), err)
			}
			if len(page) == 0 {
				return got
			}
			for _, ev := range page {
				got = append(got, ev.Action)
			}
			q.Before = page[len(page)-1].ID
		}
	}
	all := read(store.AuditQuery{Limit: 3, ConnectionAlias: "conn"})
	if len(all) != 20 || len(slices.Compact(slices.Sorted(slices.Values(all)))) != 20 || all[19] != "E0" && all[19] != "E1" {
		t.Fatalf("whole log: %v", all)
	}
	admin := read(store.AuditQuery{Limit: 3, AdminOnly: true})
	slices.Sort(admin)
	if want := []string{"E1", "E11", "E13", "E16", "E18", "E3", "E6", "E8"}; !slices.Equal(admin, want) {
		t.Fatalf("administrative changes: %v", admin)
	}
	for i, result := range []string{"VALID", "INVALID_SIGNATURE", "SCOPE_DENIED"} {
		if err := st.AppendAuditEvent(ctx, store.AuditEventRecord{
			OccurredAt: at.Add(-time.Hour), Actor: "a", Action: fmt.Sprint("R", i), ConnectionAlias: "conn", Direction: store.DirectionInbound, Result: result,
		}); err != nil {
			t.Fatal(err)
		}
	}
	failed := read(store.AuditQuery{Limit: 1, FailedOnly: true})
	slices.Sort(failed)
	if want := []string{"R1", "R2"}; !slices.Equal(failed, want) {
		t.Fatalf("failed events: %v", failed)
	}
	if page, err := st.QueryAuditEvents(ctx, store.AuditQuery{Before: "00000000-0000-0000-0000-000000000000"}); err != nil || len(page) != 0 {
		t.Fatalf("unknown cursor: %d events, %v", len(page), err)
	}
	if _, err := st.QueryAuditEvents(ctx, store.AuditQuery{Before: "not-an-id"}); err == nil {
		t.Fatal("malformed cursor accepted")
	}
}
