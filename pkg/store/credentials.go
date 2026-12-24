package store

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// dbtx is the query surface shared by the pool and a transaction.
type dbtx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// credentialColumns lists bank_credentials columns in scanCredentialRow order.
const credentialColumns = `id, tenant_id, name, bank_slug, bank_name, description,
	sandbox_grace_hours, production_grace_hours, created_at, updated_at`

// versionColumns lists credential_versions columns in scanVersionRow order.
const versionColumns = `id, credential_id, environment, version, state,
	outbound_base_url, outbound_client_key, outbound_partner_id, partner_code, inbound_client_key, inbound_partner_id,
	outbound_rsa_key_id::text, outbound_hmac_key_id::text, inbound_bank_key_id::text, inbound_callback_key_id::text,
	changed_components, created_by, created_at, superseded_at, verify_until, retired_at, retired_by, retire_reason`

// CreateCredential stores a new bank credential with no versions yet.
//
// Purpose: Registers the shared 4-leg credential of one bank so several connections can use it.
// Inputs: ctx (tenant context), rec (Name, BankSlug, BankName, optional Description and grace overrides).
// Outputs: Persisted BankCredentialRecord, or ErrConflict when the name is taken in the tenant.
func (s *PostgresStore) CreateCredential(ctx context.Context, rec BankCredentialRecord) (BankCredentialRecord, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO bank_credentials (id, tenant_id, name, bank_slug, bank_name, description, sandbox_grace_hours, production_grace_hours)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING `+credentialColumns,
		cmp.Or(rec.ID, uuid.NewV7().String()), cmp.Or(strings.TrimSpace(rec.TenantID), TenantFromContext(ctx)),
		rec.Name, rec.BankSlug, rec.BankName, rec.Description, rec.SandboxGraceHours, rec.ProductionGraceHours,
	)
	return scanCredentialRow(row)
}

// GetCredentialByName retrieves one bank credential of the tenant.
//
// Purpose: Resolves the credential addressed by admin APIs.
// Inputs: ctx (tenant context), name (credential name).
// Outputs: BankCredentialRecord, or ErrNotFound.
func (s *PostgresStore) GetCredentialByName(ctx context.Context, name string) (BankCredentialRecord, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+credentialColumns+` FROM bank_credentials WHERE tenant_id = $1 AND name = $2`,
		TenantFromContext(ctx), strings.TrimSpace(name))
	return scanCredentialRow(row)
}

// ListCredentials returns every bank credential of the tenant ordered by name.
//
// Purpose: Powers the bank credential inventory.
// Inputs: ctx (tenant context).
// Outputs: Credentials, or error.
func (s *PostgresStore) ListCredentials(ctx context.Context) ([]BankCredentialRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+credentialColumns+` FROM bank_credentials WHERE tenant_id = $1 ORDER BY name ASC`,
		TenantFromContext(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BankCredentialRecord
	for rows.Next() {
		rec, err := scanCredentialRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetCredentialGraceOverride sets or clears the rotation grace override of one environment.
//
// Purpose: Lets one integration use a different grace window than the workspace default.
// Inputs: ctx (tenant context), credentialID, environment, hours (nil follows the default; 0..MaxGraceHours).
// Outputs: Updated credential, ErrNotFound, or error for an invalid environment.
func (s *PostgresStore) SetCredentialGraceOverride(ctx context.Context, credentialID, environment string, hours *int) (BankCredentialRecord, error) {
	column := "sandbox_grace_hours"
	switch environment {
	case EnvSandbox:
	case EnvProduction:
		column = "production_grace_hours"
	default:
		return BankCredentialRecord{}, fmt.Errorf("store: invalid environment %q", environment)
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE bank_credentials SET `+column+` = $3, updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2
		RETURNING `+credentialColumns, TenantFromContext(ctx), credentialID, hours)
	return scanCredentialRow(row)
}

// scanCredentialRow decodes a bank_credentials row.
//
// Purpose: Centralizes column scanning for credential queries.
// Inputs: row (pgx.Row).
// Outputs: BankCredentialRecord, or mapped domain error.
func scanCredentialRow(row pgx.Row) (BankCredentialRecord, error) {
	var rec BankCredentialRecord
	err := row.Scan(&rec.ID, &rec.TenantID, &rec.Name, &rec.BankSlug, &rec.BankName, &rec.Description,
		&rec.SandboxGraceHours, &rec.ProductionGraceHours, &rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return BankCredentialRecord{}, mapDBError(err)
	}
	return rec, nil
}

// CredentialRevision describes one atomic change to a credential environment.
type CredentialRevision struct {
	CredentialID string
	Environment  string
	// NewKeys are sealed keys to store; each replaces its role on the resulting version.
	NewKeys []KeyVersionRecord
	// PreparedRSA is the fingerprint of the waiting outbound RSA key that this revision puts to work; "" leaves it waiting.
	PreparedRSA string
	// Apply receives the current ACTIVE version (exists=false before the first one) under a row lock and returns
	// the next identifiers, with next.ChangedComponents naming what this revision changed. inPlace=true updates the
	// ACTIVE row; false writes a new version and starts a grace window.
	Apply func(current CredentialVersionRecord, exists bool) (next CredentialVersionRecord, inPlace bool, err error)
	Grace time.Duration
	Now   time.Time
	Actor string
}

// ReviseCredential applies a CredentialRevision in one transaction.
//
// Purpose: Implements first configuration, in-place onboarding edits and multi-component rotation: the previous
// version moves to VERIFY_ONLY (or RETIRED when Grace <= 0) in the same commit that activates the new one.
// Inputs: ctx (tenant context), rev (CredentialRevision).
// Outputs: (new or updated version with keys loaded, previous version when one was superseded, error).
func (s *PostgresStore) ReviseCredential(ctx context.Context, rev CredentialRevision) (CredentialVersionRecord, *CredentialVersionRecord, error) {
	now := cmp.Or(rev.Now, time.Now()).UTC()
	var out CredentialVersionRecord
	var previous *CredentialVersionRecord
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM bank_credentials WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			TenantFromContext(ctx), rev.CredentialID).Scan(&locked); err != nil {
			return mapDBError(err)
		}
		current, err := scanVersionRow(tx.QueryRow(ctx, `SELECT `+versionColumns+` FROM credential_versions
			WHERE credential_id = $1 AND environment = $2 AND state = 'ACTIVE'`, rev.CredentialID, rev.Environment))
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		next, inPlace, err := rev.Apply(current, exists)
		if err != nil {
			return err
		}
		for _, key := range rev.NewKeys {
			key.CredentialID, key.Environment = rev.CredentialID, rev.Environment
			stored, err := insertKeyVersion(ctx, tx, key)
			if err != nil {
				return err
			}
			next.SetKeyID(key.KeyRole, stored.ID)
		}
		if rev.PreparedRSA != "" {
			id, err := takePreparedRSA(ctx, tx, rev)
			if err != nil {
				return err
			}
			next.SetKeyID(KeyRoleOutboundRSA, id)
		}
		switch {
		case !exists:
			next.Version = 1
			out, err = insertVersion(ctx, tx, rev, next, now)
		case inPlace:
			next.ChangedComponents = mergeComponents(current.ChangedComponents, next.ChangedComponents)
			out, err = updateVersionInPlace(ctx, tx, current.ID, next)
		default:
			previous, err = supersedeVersion(ctx, tx, current.ID, rev, now)
			if err == nil {
				next.Version = current.Version + 1
				out, err = insertVersion(ctx, tx, rev, next, now)
			}
		}
		if err != nil {
			return err
		}
		return loadVersionKeys(ctx, tx, []*CredentialVersionRecord{&out})
	})
	if err != nil {
		return CredentialVersionRecord{}, nil, err
	}
	return out, previous, nil
}

// takePreparedRSA ends the wait of the outbound RSA key that rev puts to work.
//
// Purpose: The caller names the key it means, so a key that was replaced in the meantime is not activated by mistake.
// Inputs: ctx, tx (holds the credential lock), rev (scope and PreparedRSA fingerprint).
// Outputs: Key version id, or ErrNotFound when no such key waits.
func takePreparedRSA(ctx context.Context, tx pgx.Tx, rev CredentialRevision) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		DELETE FROM prepared_rsa_keys p USING key_versions k
		WHERE p.credential_id = $1 AND p.environment = $2 AND k.id = p.key_version_id AND k.fingerprint_sha256 = $3
		RETURNING k.id::text
	`, rev.CredentialID, rev.Environment, rev.PreparedRSA).Scan(&id)
	return id, mapDBError(err)
}

// PrepareRSAKey stores an outbound RSA key that waits to be activated, in place of an earlier one.
//
// Purpose: The bank can install the public key while the current key keeps signing.
// Inputs: ctx (tenant context), key (sealed RSA key with CredentialID and Environment).
// Outputs: Stored key, ErrNotFound for an unknown credential, or error.
func (s *PostgresStore) PrepareRSAKey(ctx context.Context, key KeyVersionRecord) (KeyVersionRecord, error) {
	var out KeyVersionRecord
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM bank_credentials WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			TenantFromContext(ctx), key.CredentialID).Scan(&locked); err != nil {
			return mapDBError(err)
		}
		if _, err := deletePreparedRSA(ctx, tx, key.CredentialID, key.Environment); err != nil {
			return err
		}
		var err error
		if out, err = insertKeyVersion(ctx, tx, key); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO prepared_rsa_keys (credential_id, environment, key_version_id) VALUES ($1, $2, $3)`,
			key.CredentialID, key.Environment, out.ID)
		return mapDBError(err)
	})
	return out, err
}

// PreparedRSAKey returns the outbound RSA key that waits to be activated.
//
// Purpose: Shows its public key until the bank has installed it.
// Inputs: ctx, credentialID, environment.
// Outputs: Key, or ErrNotFound when none waits.
func (s *PostgresStore) PreparedRSAKey(ctx context.Context, credentialID, environment string) (KeyVersionRecord, error) {
	var out KeyVersionRecord
	err := s.pool.QueryRow(ctx, `
		SELECT k.id, k.credential_id, k.environment, k.key_role, k.version, k.provider, k.public_pem, k.fingerprint_sha256, k.created_at
		FROM prepared_rsa_keys p JOIN key_versions k ON k.id = p.key_version_id
		WHERE p.credential_id = $1 AND p.environment = $2
	`, credentialID, environment).Scan(&out.ID, &out.CredentialID, &out.Environment, &out.KeyRole, &out.Version,
		&out.Provider, &out.PublicPEM, &out.FingerprintSHA256, &out.CreatedAt)
	return out, mapDBError(err)
}

// DiscardPreparedRSAKey deletes the outbound RSA key that waits to be activated.
//
// Purpose: A key nobody will use must not stay in the vault.
// Inputs: ctx, credentialID, environment.
// Outputs: nil, ErrNotFound when none waits, or error.
func (s *PostgresStore) DiscardPreparedRSAKey(ctx context.Context, credentialID, environment string) error {
	n, err := deletePreparedRSA(ctx, s.pool, credentialID, environment)
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// deletePreparedRSA removes the waiting key together with its material and escrow copy.
//
// Purpose: Shared by replacing and discarding a waiting key. Keys of a credential version are never touched.
// Inputs: ctx, db (pool or transaction), credentialID, environment.
// Outputs: Number of keys removed, or error.
func deletePreparedRSA(ctx context.Context, db dbtx, credentialID, environment string) (int64, error) {
	tag, err := db.Exec(ctx, `
		DELETE FROM key_versions WHERE id IN (SELECT key_version_id FROM prepared_rsa_keys WHERE credential_id = $1 AND environment = $2)
	`, credentialID, environment)
	return tag.RowsAffected(), mapDBError(err)
}

// insertKeyVersion stores one sealed key with the next version number of its role.
//
// Purpose: Keeps per-role key version numbers monotonic inside the revision transaction and writes the escrow copy,
// when present, in the same commit.
// Inputs: ctx, tx (open transaction), rec (CredentialID, Environment, KeyRole and material set; ID preset when the
// escrow copy is bound to it).
// Outputs: Stored KeyVersionRecord, or mapped database error.
func insertKeyVersion(ctx context.Context, tx pgx.Tx, rec KeyVersionRecord) (KeyVersionRecord, error) {
	var out KeyVersionRecord
	err := tx.QueryRow(ctx, `
		INSERT INTO key_versions (id, credential_id, environment, key_role, version, provider, encrypted_envelope, public_pem, fingerprint_sha256)
		SELECT $1, $2, $3, $4, COALESCE(MAX(version), 0) + 1, $5, $6, $7, $8
		FROM key_versions WHERE credential_id = $2 AND environment = $3 AND key_role = $4
		RETURNING id, credential_id, environment, key_role, version, provider, encrypted_envelope, public_pem, fingerprint_sha256, created_at
	`, cmp.Or(rec.ID, uuid.NewV7().String()), rec.CredentialID, rec.Environment, rec.KeyRole,
		rec.Provider, rec.EncryptedEnvelope, rec.PublicPEM, rec.FingerprintSHA256,
	).Scan(&out.ID, &out.CredentialID, &out.Environment, &out.KeyRole, &out.Version,
		&out.Provider, &out.EncryptedEnvelope, &out.PublicPEM, &out.FingerprintSHA256, &out.CreatedAt)
	if err != nil {
		return KeyVersionRecord{}, mapDBError(err)
	}
	if rec.Escrow != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO escrow_items (key_version_id, recipient_fingerprint, wrapped_ciphertext) VALUES ($1, $2, $3)`,
			out.ID, rec.Escrow.RecipientFingerprint, rec.Escrow.Wrapped); err != nil {
			return KeyVersionRecord{}, mapDBError(err)
		}
	}
	return out, nil
}

// insertVersion writes a new ACTIVE credential version.
//
// Purpose: Shares the INSERT between first configuration and rotation.
// Inputs: ctx, tx, rev (scope, actor), next (fields, Version and ChangedComponents), now.
// Outputs: Stored version (keys not yet loaded), or mapped database error.
func insertVersion(ctx context.Context, tx pgx.Tx, rev CredentialRevision, next CredentialVersionRecord, now time.Time) (CredentialVersionRecord, error) {
	changed, err := json.Marshal(next.ChangedComponents)
	if err != nil {
		return CredentialVersionRecord{}, err
	}
	return scanVersionRow(tx.QueryRow(ctx, `
		INSERT INTO credential_versions (
			id, credential_id, environment, version, state,
			outbound_base_url, outbound_client_key, outbound_partner_id, partner_code, inbound_client_key, inbound_partner_id,
			outbound_rsa_key_id, outbound_hmac_key_id, inbound_bank_key_id, inbound_callback_key_id,
			changed_components, created_by, created_at
		) VALUES ($1, $2, $3, $4, 'ACTIVE', $5, $6, $7, $8, $9, $10,
			NULLIF($11, '')::uuid, NULLIF($12, '')::uuid, NULLIF($13, '')::uuid, NULLIF($14, '')::uuid, $15, $16, $17)
		RETURNING `+versionColumns,
		uuid.NewV7().String(), rev.CredentialID, rev.Environment, next.Version,
		next.OutboundBaseURL, next.OutboundClientKey, next.OutboundPartnerID, next.PartnerCode,
		next.InboundClientKey, next.InboundPartnerID,
		next.OutboundRSAKeyID, next.OutboundHMACKeyID, next.InboundBankKeyID, next.InboundCallbackKeyID,
		changed, rev.Actor, now,
	))
}

// updateVersionInPlace overwrites the identifiers and key slots of the ACTIVE version.
//
// Purpose: Fills empty slots and edits non-secret metadata during onboarding without opening a grace window.
// Inputs: ctx, tx, id (ACTIVE version id), next (fields and merged ChangedComponents).
// Outputs: Updated version (keys not yet loaded), or mapped database error.
func updateVersionInPlace(ctx context.Context, tx pgx.Tx, id string, next CredentialVersionRecord) (CredentialVersionRecord, error) {
	changed, err := json.Marshal(next.ChangedComponents)
	if err != nil {
		return CredentialVersionRecord{}, err
	}
	return scanVersionRow(tx.QueryRow(ctx, `
		UPDATE credential_versions SET
			outbound_base_url = $2, outbound_client_key = $3, outbound_partner_id = $4, partner_code = $5,
			inbound_client_key = $6, inbound_partner_id = $7,
			outbound_rsa_key_id = NULLIF($8, '')::uuid, outbound_hmac_key_id = NULLIF($9, '')::uuid,
			inbound_bank_key_id = NULLIF($10, '')::uuid, inbound_callback_key_id = NULLIF($11, '')::uuid,
			changed_components = $12
		WHERE id = $1
		RETURNING `+versionColumns,
		id, next.OutboundBaseURL, next.OutboundClientKey, next.OutboundPartnerID, next.PartnerCode,
		next.InboundClientKey, next.InboundPartnerID,
		next.OutboundRSAKeyID, next.OutboundHMACKeyID, next.InboundBankKeyID, next.InboundCallbackKeyID, changed,
	))
}

// supersedeVersion moves the ACTIVE version to VERIFY_ONLY until now+Grace, or RETIRED when Grace <= 0.
//
// Purpose: Opens the rotation grace window in the same transaction that activates the next version.
// Inputs: ctx, tx, id (ACTIVE version id), rev (Grace, Actor), now.
// Outputs: The superseded version, or mapped database error.
func supersedeVersion(ctx context.Context, tx pgx.Tx, id string, rev CredentialRevision, now time.Time) (*CredentialVersionRecord, error) {
	query := `UPDATE credential_versions SET state = 'VERIFY_ONLY', superseded_at = $2, verify_until = $3 WHERE id = $1 RETURNING ` + versionColumns
	args := []any{id, now, now.Add(rev.Grace)}
	if rev.Grace <= 0 {
		query = `UPDATE credential_versions SET state = 'RETIRED', superseded_at = $2, verify_until = $2, retired_at = $2,
			retired_by = $3, retire_reason = 'rotated without grace period' WHERE id = $1 RETURNING ` + versionColumns
		args = []any{id, now, rev.Actor}
	}
	prev, err := scanVersionRow(tx.QueryRow(ctx, query, args...))
	if err != nil {
		return nil, err
	}
	return &prev, nil
}

// mergeComponents appends newly changed component names without duplicates.
//
// Purpose: Records every component touched while a version is being onboarded in place.
// Inputs: current, added (component names).
// Outputs: Combined list in first-seen order.
func mergeComponents(current, added []string) []string {
	out := slices.Clone(current)
	for _, c := range added {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// ListCredentialVersions returns the versions of a credential environment, newest first, with keys loaded.
//
// Purpose: Serves version history (liveOnly=false) and the runtime set of verifiable versions (liveOnly=true).
// Inputs: ctx, credentialID, environment, liveOnly (ACTIVE plus VERIFY_ONLY before refNow), refNow.
// Outputs: Versions with Keys populated, or error.
func (s *PostgresStore) ListCredentialVersions(ctx context.Context, credentialID, environment string, liveOnly bool, refNow time.Time) ([]CredentialVersionRecord, error) {
	filter := ""
	args := []any{credentialID, environment}
	if liveOnly {
		filter = ` AND (state = 'ACTIVE' OR (state = 'VERIFY_ONLY' AND verify_until > $3))`
		args = append(args, cmp.Or(refNow, time.Now()).UTC())
	}
	rows, err := s.pool.Query(ctx, `SELECT `+versionColumns+` FROM credential_versions
		WHERE credential_id = $1 AND environment = $2`+filter+` ORDER BY version DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialVersionRecord
	for rows.Next() {
		v, err := scanVersionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ptrs := make([]*CredentialVersionRecord, len(out))
	for i := range out {
		ptrs[i] = &out[i]
	}
	return out, loadVersionKeys(ctx, s.pool, ptrs)
}

// GetCredentialVersion retrieves one version of a credential environment with keys loaded.
//
// Purpose: Disambiguates retire/extend failures and backs single-version reads.
// Inputs: ctx, credentialID, environment, version.
// Outputs: Version, or ErrNotFound.
func (s *PostgresStore) GetCredentialVersion(ctx context.Context, credentialID, environment string, version int) (CredentialVersionRecord, error) {
	v, err := scanVersionRow(s.pool.QueryRow(ctx, `SELECT `+versionColumns+` FROM credential_versions
		WHERE credential_id = $1 AND environment = $2 AND version = $3`, credentialID, environment, version))
	if err != nil {
		return CredentialVersionRecord{}, err
	}
	return v, loadVersionKeys(ctx, s.pool, []*CredentialVersionRecord{&v})
}

// RetireCredentialVersion ends a VERIFY_ONLY grace window immediately.
//
// Purpose: Lets an operator reject old material as soon as the bank has moved to the new version.
// Inputs: ctx, credentialID, environment, version, now, actor, reason.
// Outputs: Retired version, ErrNotFound, or ErrConflict when the version is not in an open grace window.
func (s *PostgresStore) RetireCredentialVersion(ctx context.Context, credentialID, environment string, version int, now time.Time, actor, reason string) (CredentialVersionRecord, error) {
	v, err := scanVersionRow(s.pool.QueryRow(ctx, `
		UPDATE credential_versions SET state = 'RETIRED', verify_until = $4, retired_at = $4, retired_by = $5, retire_reason = $6
		WHERE credential_id = $1 AND environment = $2 AND version = $3 AND state = 'VERIFY_ONLY' AND verify_until > $4
		RETURNING `+versionColumns, credentialID, environment, version, now.UTC(), actor, reason))
	if errors.Is(err, ErrNotFound) {
		return CredentialVersionRecord{}, s.versionStateError(ctx, credentialID, environment, version)
	}
	return v, err
}

// ExtendCredentialVersion moves the end of a VERIFY_ONLY grace window later, capped at MaxGraceHours after rotation.
//
// Purpose: Gives a bank that has not switched yet more time without rotating again.
// Inputs: ctx, credentialID, environment, version, hours (> 0), now.
// Outputs: Updated version, ErrNotFound, or ErrConflict when the window is closed or already at the cap.
func (s *PostgresStore) ExtendCredentialVersion(ctx context.Context, credentialID, environment string, version, hours int, now time.Time) (CredentialVersionRecord, error) {
	v, err := scanVersionRow(s.pool.QueryRow(ctx, `
		UPDATE credential_versions
		SET verify_until = LEAST(verify_until + make_interval(hours => $4), superseded_at + make_interval(hours => $6))
		WHERE credential_id = $1 AND environment = $2 AND version = $3 AND state = 'VERIFY_ONLY'
		  AND verify_until > $5 AND verify_until < superseded_at + make_interval(hours => $6)
		RETURNING `+versionColumns, credentialID, environment, version, hours, now.UTC(), MaxGraceHours))
	if errors.Is(err, ErrNotFound) {
		return CredentialVersionRecord{}, s.versionStateError(ctx, credentialID, environment, version)
	}
	return v, err
}

// versionStateError explains why a grace-window update matched no row.
//
// Purpose: Distinguishes a missing version (ErrNotFound) from one whose state forbids the change (ErrConflict).
// Inputs: ctx, credentialID, environment, version.
// Outputs: ErrNotFound, a wrapped ErrConflict naming the state, or a database error.
func (s *PostgresStore) versionStateError(ctx context.Context, credentialID, environment string, version int) error {
	var state string
	err := s.pool.QueryRow(ctx, `SELECT state FROM credential_versions WHERE credential_id = $1 AND environment = $2 AND version = $3`,
		credentialID, environment, version).Scan(&state)
	if err != nil {
		return mapDBError(err)
	}
	return fmt.Errorf("%w: version %d is %s", ErrConflict, version, state)
}

// ExpireVerifyOnlyVersions retires every VERIFY_ONLY version whose grace window has ended.
//
// Purpose: Closes rotation grace windows automatically.
// Inputs: ctx, now.
// Outputs: Number of versions retired, or error.
func (s *PostgresStore) ExpireVerifyOnlyVersions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE credential_versions SET state = 'RETIRED', retired_at = verify_until, retire_reason = 'grace period ended'
		WHERE state = 'VERIFY_ONLY' AND verify_until <= $1
	`, cmp.Or(now, time.Now()).UTC())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CredentialUsage counts successful runtime calls per credential version and action since a point in time.
//
// Purpose: Shows whether a bank still uses an old version before its grace window is ended early.
// Inputs: ctx (tenant context), credentialID, environment, since.
// Outputs: One record per (version, action), newest version first, or error.
func (s *PostgresStore) CredentialUsage(ctx context.Context, credentialID, environment string, since time.Time) ([]CredentialUsageRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.key_version, a.action, COUNT(*), MAX(a.occurred_at)
		FROM audit_events a
		JOIN connections c ON c.tenant_id = a.tenant_id AND c.alias = a.connection_alias
		WHERE a.tenant_id = $1 AND c.credential_id = $2 AND a.environment = $3 AND a.occurred_at >= $4
		  AND a.key_version > 0 AND a.result IN ('OK', 'VALID')
		  AND a.action IN ('OUTBOUND_SIGN_B2B', 'OUTBOUND_SIGN_SERVICE', 'INBOUND_VERIFY_B2B', 'INBOUND_VERIFY_CALLBACK')
		GROUP BY a.key_version, a.action
		ORDER BY a.key_version DESC, a.action ASC
	`, TenantFromContext(ctx), credentialID, environment, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialUsageRecord
	for rows.Next() {
		var rec CredentialUsageRecord
		if err := rows.Scan(&rec.Version, &rec.Action, &rec.Count, &rec.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// scanVersionRow decodes a credential_versions row.
//
// Purpose: Centralizes column scanning, nullable key ids and the changed-components JSON.
// Inputs: row (pgx.Row).
// Outputs: CredentialVersionRecord without keys loaded, or mapped domain error.
func scanVersionRow(row pgx.Row) (CredentialVersionRecord, error) {
	var v CredentialVersionRecord
	var rsa, hmac, bank, callback *string
	var changed []byte
	err := row.Scan(&v.ID, &v.CredentialID, &v.Environment, &v.Version, &v.State,
		&v.OutboundBaseURL, &v.OutboundClientKey, &v.OutboundPartnerID, &v.PartnerCode, &v.InboundClientKey, &v.InboundPartnerID,
		&rsa, &hmac, &bank, &callback,
		&changed, &v.CreatedBy, &v.CreatedAt, &v.SupersededAt, &v.VerifyUntil, &v.RetiredAt, &v.RetiredBy, &v.RetireReason)
	if err != nil {
		return CredentialVersionRecord{}, mapDBError(err)
	}
	for role, id := range map[string]*string{
		KeyRoleOutboundRSA: rsa, KeyRoleOutboundHMAC: hmac, KeyRoleInboundBankRSAPub: bank, KeyRoleInboundCallbackHMAC: callback,
	} {
		if id != nil {
			v.SetKeyID(role, *id)
		}
	}
	if err := json.Unmarshal(changed, &v.ChangedComponents); err != nil {
		return CredentialVersionRecord{}, err
	}
	return v, nil
}

// loadVersionKeys fills Keys on each version from key_versions in one query.
//
// Purpose: Gives runtime and admin callers each version's key material and fingerprints without N+1 queries.
// Inputs: ctx, q (pool or transaction), versions (pointers updated in place).
// Outputs: nil, or database error.
func loadVersionKeys(ctx context.Context, q dbtx, versions []*CredentialVersionRecord) error {
	var ids []string
	for _, v := range versions {
		v.Keys = make(map[string]KeyVersionRecord, 4)
		for _, role := range KeyRoles {
			if id := v.KeyID(role); id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.Query(ctx, `SELECT id, credential_id, environment, key_role, version, provider, encrypted_envelope,
		public_pem, fingerprint_sha256, created_at FROM key_versions WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	byID := make(map[string]KeyVersionRecord, len(ids))
	for rows.Next() {
		var k KeyVersionRecord
		if err := rows.Scan(&k.ID, &k.CredentialID, &k.Environment, &k.KeyRole, &k.Version, &k.Provider,
			&k.EncryptedEnvelope, &k.PublicPEM, &k.FingerprintSHA256, &k.CreatedAt); err != nil {
			return err
		}
		byID[k.ID] = k
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range versions {
		for _, role := range KeyRoles {
			if k, ok := byID[v.KeyID(role)]; ok {
				v.Keys[role] = k
			}
		}
	}
	return nil
}
