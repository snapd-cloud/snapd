package store

import (
	"context"
	"strings"
	"time"
)

// EscrowSeal is the escrow copy written with a key version: the secret sealed to the Recovery Key, then wrapped under
// the escrow KEK. It never holds plaintext.
type EscrowSeal struct {
	RecipientFingerprint string
	Wrapped              []byte
}

// EscrowRecipientRecord is a tenant's Recovery Key public recipient.
type EscrowRecipientRecord struct {
	TenantID    string    `json:"tenantId"`
	Recipient   string    `json:"recipient"`
	Fingerprint string    `json:"fingerprint"`
	SetBy       string    `json:"setBy"`
	SetAt       time.Time `json:"setAt"`
}

// EscrowItemRecord is the stored escrow copy of one key version.
type EscrowItemRecord struct {
	KeyVersionID         string
	RecipientFingerprint string
	Wrapped              []byte
	CreatedAt            time.Time
}

// SetEscrowRecipient sets or replaces the Recovery Key recipient of the context tenant.
//
// Purpose: Activates seal-on-write; secrets entering afterwards are sealed to this recipient. Replacing it (rekey)
// leaves existing items sealed to the previous recipient.
// Inputs: ctx (tenant context), recipient (validated age1...), fingerprint, actor.
// Outputs: Stored record, or a mapped database error.
func (s *PostgresStore) SetEscrowRecipient(ctx context.Context, recipient, fingerprint, actor string) (EscrowRecipientRecord, error) {
	var out EscrowRecipientRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO escrow_recipients (tenant_id, recipient, fingerprint, set_by, set_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (tenant_id) DO UPDATE SET recipient = EXCLUDED.recipient, fingerprint = EXCLUDED.fingerprint,
			set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at
		RETURNING tenant_id, recipient, fingerprint, set_by, set_at`,
		TenantFromContext(ctx), recipient, fingerprint, strings.TrimSpace(actor),
	).Scan(&out.TenantID, &out.Recipient, &out.Fingerprint, &out.SetBy, &out.SetAt)
	if err != nil {
		return EscrowRecipientRecord{}, mapDBError(err)
	}
	return out, nil
}

// GetEscrowRecipient returns the context tenant's Recovery Key recipient.
//
// Purpose: Seal-on-write and export look up the current recipient.
// Inputs: ctx (tenant context).
// Outputs: Record, ErrNotFound when escrow is not set up, or a database error.
func (s *PostgresStore) GetEscrowRecipient(ctx context.Context) (EscrowRecipientRecord, error) {
	var out EscrowRecipientRecord
	err := s.pool.QueryRow(ctx, `SELECT tenant_id, recipient, fingerprint, set_by, set_at FROM escrow_recipients WHERE tenant_id = $1`,
		TenantFromContext(ctx)).Scan(&out.TenantID, &out.Recipient, &out.Fingerprint, &out.SetBy, &out.SetAt)
	if err != nil {
		return EscrowRecipientRecord{}, mapDBError(err)
	}
	return out, nil
}

// EscrowItems returns the escrow copies of the given key versions of the context tenant.
//
// Purpose: Export and coverage reporting; versions without a copy are absent from the map.
// Inputs: ctx (tenant context), keyVersionIDs.
// Outputs: Items by key version id, or a database error.
func (s *PostgresStore) EscrowItems(ctx context.Context, keyVersionIDs []string) (map[string]EscrowItemRecord, error) {
	out := map[string]EscrowItemRecord{}
	if len(keyVersionIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.key_version_id::text, e.recipient_fingerprint, e.wrapped_ciphertext, e.created_at
		FROM escrow_items e
		JOIN key_versions k ON k.id = e.key_version_id
		JOIN bank_credentials b ON b.id = k.credential_id
		WHERE b.tenant_id = $1 AND e.key_version_id::text = ANY($2)`, TenantFromContext(ctx), keyVersionIDs)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var it EscrowItemRecord
		if err := rows.Scan(&it.KeyVersionID, &it.RecipientFingerprint, &it.Wrapped, &it.CreatedAt); err != nil {
			return nil, mapDBError(err)
		}
		out[it.KeyVersionID] = it
	}
	return out, mapDBError(rows.Err())
}
