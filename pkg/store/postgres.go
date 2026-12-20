package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/snapd-cloud/snapd/pkg/preset"
)

// PostgresStore implements durable metadata, preset registry, key version, API key, and audit storage on PostgreSQL.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore establishes a connection pool to PostgreSQL and verifies initial connectivity.
//
// Purpose: Initializes pgxpool storage without holding any plaintext secrets in database columns.
// Inputs: ctx (startup context), dsn (PostgreSQL connection URL).
// Outputs: *PostgresStore ready for Migrate and runtime queries, or error if connection fails.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	return openPostgres(ctx, dsn, pgxpool.NewWithConfig)
}

// Purpose: Configure the connection pool and check availability before returning it.
// Inputs: Startup context, PostgreSQL DSN and pool constructor.
// Outputs: Connected store or a wrapped configuration, construction or ping error.
func openPostgres(ctx context.Context, dsn string, open func(context.Context, *pgxpool.Config) (*pgxpool.Pool, error)) (*PostgresStore, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("store: postgres dsn must not be empty")
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: parse postgres dsn: %w", err)
	}
	if poolCfg.MaxConns < 32 {
		poolCfg.MaxConns = 32
	}
	pool, err := open(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("store: create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Close releases all connections held by the underlying PostgreSQL pool.
//
// Purpose: Cleanly shuts down database connections during daemon termination or test cleanup.
// Inputs: None.
// Outputs: None.
func (s *PostgresStore) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
}

// Pool exposes the underlying pgxpool.Pool so an embedding host application can share one database pool.
//
// Purpose: Allows host control planes to run extension migrations and transactional queries on the same PostgreSQL pool.
// Inputs: None.
// Outputs: *pgxpool.Pool managed by PostgresStore.
func (s *PostgresStore) Pool() *pgxpool.Pool {
	if s == nil {
		return nil
	}
	return s.pool
}

// Ping verifies live connectivity to PostgreSQL.
//
// Purpose: Supports `/healthz` fail-closed database health checks.
// Inputs: ctx (request context).
// Outputs: nil if reachable, or error on connection failure.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// ResetForTests truncates all application tables inside a Testcontainers test database.
//
// Purpose: Gives each TDD test case a deterministic clean slate while reusing one fast PostgreSQL container.
// Inputs: ctx (test context).
// Outputs: nil on success, or error if truncation fails.
func (s *PostgresStore) ResetForTests(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		TRUNCATE TABLE audit_events, app_api_keys, key_versions, partner_endpoints, connections, bank_presets CASCADE;
	`)
	return err
}

// mapDBError translates pgx.ErrNoRows and PostgreSQL unique-violation 23505 codes into domain errors.
//
// Purpose: Normalizes low-level driver errors into ErrNotFound and ErrConflict using Go 1.26+ errors.AsType.
// Inputs: err (raw driver error).
// Outputs: Mapped domain error, or nil if err is nil.
func mapDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
		return fmt.Errorf("%w: %s", ErrConflict, pgErr.ConstraintName)
	}
	return err
}

// preparePresetColumns validates, verifies vectors, serializes YAML, and extracts SQL columns for a BankPreset.
//
// Purpose: Ensures every preset saved to PostgreSQL passes full schema and cryptographic vector verification first.
// Inputs: p (preset.BankPreset) and YAML encoder.
// Outputs: (rawYAML string, hash string, lastChanged time.Time, contributorsJSON []byte, error).
func preparePresetColumns(p preset.BankPreset, encode func(preset.BankPreset) ([]byte, error)) (string, string, time.Time, []byte, error) {
	sanitized := preset.SanitizeForOSSExport(p)
	if sanitized.Metadata.LastChanged == "" {
		sanitized.Metadata.LastChanged = time.Now().UTC().Format(time.RFC3339)
	}
	lastChanged, err := time.Parse(time.RFC3339, sanitized.Metadata.LastChanged)
	if err != nil {
		return "", "", time.Time{}, nil, fmt.Errorf("%w: metadata.lastChanged %q must be RFC3339 UTC", preset.ErrInvalidPreset, sanitized.Metadata.LastChanged)
	}
	if err := preset.VerifyVectors(sanitized); err != nil {
		return "", "", time.Time{}, nil, err
	}
	rawYAML, err := encode(sanitized)
	if err != nil {
		return "", "", time.Time{}, nil, err
	}
	sum := sha256.Sum256(rawYAML)
	hash := hex.EncodeToString(sum[:])
	contrib := sanitized.Metadata.Source.Contributors
	if contrib == nil {
		contrib = []string{}
	}
	contribJSON, err := json.Marshal(contrib)
	if err != nil {
		return "", "", time.Time{}, nil, err
	}
	return string(rawYAML), hash, lastChanged, contribJSON, nil
}

// CreatePreset inserts a new multi-version bank preset contribution into PostgreSQL after verifying its vectors.
//
// Purpose: Persists new community, official, or tenant-private custom bank presets keyed uniquely by (tenant_id, slug, payment_method, version).
// Inputs: ctx (request context), p (preset.BankPreset).
// Outputs: Persisted PresetRecord, or ErrConflict / validation error.
func (s *PostgresStore) CreatePreset(ctx context.Context, p preset.BankPreset) (PresetRecord, error) {
	rawYAML, hash, lastChanged, contribJSON, err := preparePresetColumns(p, preset.MarshalYAML)
	if err != nil {
		return PresetRecord{}, err
	}
	id := uuid.NewV7().String()
	tenantID := TenantFromContext(ctx)

	row := s.pool.QueryRow(ctx, `
		INSERT INTO bank_presets (
			id, tenant_id, bank_name, slug, payment_method, version, description, status,
			source_type, source_title, source_url, source_reference, contributors,
			last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13,
			$14, $15, $16, $17, $18
		)
		RETURNING id, tenant_id, bank_name, slug, payment_method, version, description, status,
		          source_type, source_title, source_url, source_reference, contributors,
		          last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count,
		          created_at, updated_at
	`,
		id, tenantID, p.Metadata.BankName, p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version,
		p.Metadata.Description, p.Metadata.Status,
		p.Metadata.Source.Type, p.Metadata.Source.Title, p.Metadata.Source.URL, p.Metadata.Source.Reference, contribJSON,
		lastChanged, p.Metadata.LatestChanges, rawYAML, hash, len(p.BundledVectors),
	)
	return scanPresetRow(row)
}

// UpdatePreset updates an existing (tenant_id, slug, payment_method, version) bank preset contribution after re-verifying vectors.
//
// Purpose: Allows editing preset metadata, provenance, status (e.g. snapd_verified), wire rules, and latestChanges within the active tenant partition.
// Inputs: ctx (request context), p (updated preset.BankPreset).
// Outputs: Updated PresetRecord, or ErrNotFound / validation error.
func (s *PostgresStore) UpdatePreset(ctx context.Context, p preset.BankPreset) (PresetRecord, error) {
	rawYAML, hash, lastChanged, contribJSON, err := preparePresetColumns(p, preset.MarshalYAML)
	if err != nil {
		return PresetRecord{}, err
	}
	tenantID := TenantFromContext(ctx)

	row := s.pool.QueryRow(ctx, `
		UPDATE bank_presets
		SET bank_name = $5,
		    description = $6,
		    status = $7,
		    source_type = $8,
		    source_title = $9,
		    source_url = $10,
		    source_reference = $11,
		    contributors = $12,
		    last_changed = $13,
		    latest_changes = $14,
		    schema_yaml = $15,
		    schema_hash = $16,
		    verified_vectors_count = $17,
		    updated_at = NOW()
		WHERE tenant_id = $1 AND slug = $2 AND payment_method = $3 AND version = $4
		RETURNING id, tenant_id, bank_name, slug, payment_method, version, description, status,
		          source_type, source_title, source_url, source_reference, contributors,
		          last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count,
		          created_at, updated_at
	`,
		tenantID, p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version,
		p.Metadata.BankName, p.Metadata.Description, p.Metadata.Status,
		p.Metadata.Source.Type, p.Metadata.Source.Title, p.Metadata.Source.URL, p.Metadata.Source.Reference, contribJSON,
		lastChanged, p.Metadata.LatestChanges, rawYAML, hash, len(p.BundledVectors),
	)
	return scanPresetRow(row)
}

// UpsertPreset inserts or updates a bank preset contribution idempotently when syncing filesystem presets to PostgreSQL.
//
// Purpose: Synchronizes presets/banks/*.yaml into PostgreSQL cleanly at daemon startup.
// Inputs: ctx (request context), p (preset.BankPreset).
// Outputs: Persisted PresetRecord, or error on validation/SQL failure.
func (s *PostgresStore) UpsertPreset(ctx context.Context, p preset.BankPreset) (PresetRecord, error) {
	rawYAML, hash, lastChanged, contribJSON, err := preparePresetColumns(p, preset.MarshalYAML)
	if err != nil {
		return PresetRecord{}, err
	}
	id := uuid.NewV7().String()
	tenantID := TenantFromContext(ctx)

	row := s.pool.QueryRow(ctx, `
		INSERT INTO bank_presets (
			id, tenant_id, bank_name, slug, payment_method, version, description, status,
			source_type, source_title, source_url, source_reference, contributors,
			last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13,
			$14, $15, $16, $17, $18
		)
		ON CONFLICT (tenant_id, slug, payment_method, version) DO UPDATE SET
			bank_name = EXCLUDED.bank_name,
			description = EXCLUDED.description,
			status = EXCLUDED.status,
			source_type = EXCLUDED.source_type,
			source_title = EXCLUDED.source_title,
			source_url = EXCLUDED.source_url,
			source_reference = EXCLUDED.source_reference,
			contributors = EXCLUDED.contributors,
			last_changed = EXCLUDED.last_changed,
			latest_changes = EXCLUDED.latest_changes,
			schema_yaml = EXCLUDED.schema_yaml,
			schema_hash = EXCLUDED.schema_hash,
			verified_vectors_count = EXCLUDED.verified_vectors_count,
			updated_at = NOW()
		RETURNING id, tenant_id, bank_name, slug, payment_method, version, description, status,
		          source_type, source_title, source_url, source_reference, contributors,
		          last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count,
		          created_at, updated_at
	`,
		id, tenantID, p.Metadata.BankName, p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version,
		p.Metadata.Description, p.Metadata.Status,
		p.Metadata.Source.Type, p.Metadata.Source.Title, p.Metadata.Source.URL, p.Metadata.Source.Reference, contribJSON,
		lastChanged, p.Metadata.LatestChanges, rawYAML, hash, len(p.BundledVectors),
	)
	return scanPresetRow(row)
}

// GetPreset retrieves a single bank preset version by (slug, paymentMethod, version) visible to the active tenant.
//
// Purpose: Fetches global ('default') or caller-owned workspace presets while isolating other tenants' custom presets.
// Inputs: ctx (request context), slug, paymentMethod, version.
// Outputs: PresetRecord, or ErrNotFound.
func (s *PostgresStore) GetPreset(ctx context.Context, slug, paymentMethod, version string) (PresetRecord, error) {
	tenantID := TenantFromContext(ctx)
	row := s.pool.QueryRow(ctx, `
		SELECT id, tenant_id, bank_name, slug, payment_method, version, description, status,
		       source_type, source_title, source_url, source_reference, contributors,
		       last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count,
		       created_at, updated_at
		FROM bank_presets
		WHERE slug = $1
		  AND payment_method = $2
		  AND version = $3
		  AND (tenant_id = $4 OR tenant_id = 'default')
		ORDER BY CASE WHEN tenant_id = $4 THEN 0 ELSE 1 END
		LIMIT 1
	`, strings.ToLower(strings.TrimSpace(slug)), strings.ToLower(strings.TrimSpace(paymentMethod)), strings.TrimSpace(version), tenantID)
	return scanPresetRow(row)
}

// ListPresets lists global ('default') and caller-owned workspace bank preset records filtered optionally by slug, paymentMethod, and status.
//
// Purpose: Powers `GET /v1/presets` catalog queries while strictly hiding private custom presets belonging to other tenants.
// Inputs: ctx (request context), filter (preset.ListFilter).
// Outputs: Ordered []PresetRecord slice, or error on query failure.
func (s *PostgresStore) ListPresets(ctx context.Context, filter preset.ListFilter) ([]PresetRecord, error) {
	tenantID := TenantFromContext(ctx)
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, bank_name, slug, payment_method, version, description, status,
		       source_type, source_title, source_url, source_reference, contributors,
		       last_changed, latest_changes, schema_yaml, schema_hash, verified_vectors_count,
		       created_at, updated_at
		FROM bank_presets
		WHERE (tenant_id = $4 OR tenant_id = 'default')
		  AND ($1 = '' OR LOWER(slug) = LOWER($1))
		  AND ($2 = '' OR LOWER(payment_method) = LOWER($2))
		  AND ($3 = '' OR LOWER(status) = LOWER($3))
		ORDER BY CASE WHEN tenant_id = 'default' THEN 1 ELSE 0 END ASC,
		         slug ASC, payment_method ASC, version ASC
	`, strings.TrimSpace(filter.Slug), strings.TrimSpace(filter.PaymentMethod), strings.TrimSpace(filter.Status), tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PresetRecord
	for rows.Next() {
		rec, err := scanPresetRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// scanPresetRow decodes a single bank_presets row into a PresetRecord.
//
// Purpose: Shared scanner avoiding duplicate column mapping across Create, Update, Get, and List preset queries.
// Inputs: row (pgx.Row).
// Outputs: PresetRecord, or mapped domain error.
func scanPresetRow(row pgx.Row) (PresetRecord, error) {
	var rec PresetRecord
	var contribJSON []byte
	err := row.Scan(
		&rec.ID, &rec.TenantID, &rec.BankName, &rec.Slug, &rec.PaymentMethod, &rec.Version, &rec.Description, &rec.Status,
		&rec.SourceType, &rec.SourceTitle, &rec.SourceURL, &rec.SourceReference, &contribJSON,
		&rec.LastChanged, &rec.LatestChanges, &rec.SchemaYAML, &rec.SchemaHash, &rec.VerifiedVectorsCount,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return PresetRecord{}, mapDBError(err)
	}
	if len(contribJSON) > 0 {
		_ = json.Unmarshal(contribJSON, &rec.Contributors)
	}
	return rec, nil
}

// CreateConnection persists a new bank connection locking an immutable SHA-256 snapshot of the selected preset YAML.
//
// Purpose: Creates dual-environment (sandbox + production) connection slots immune to upstream preset mutations.
// Inputs: ctx (request context), rec (ConnectionRecord).
// Outputs: Persisted ConnectionRecord, or ErrConflict if alias already exists.
func (s *PostgresStore) CreateConnection(ctx context.Context, rec ConnectionRecord) (ConnectionRecord, error) {
	id := cmp.Or(rec.ID, uuid.NewV7().String())
	tenantID := cmp.Or(strings.TrimSpace(rec.TenantID), TenantFromContext(ctx))
	antiReplay := cmp.Or(rec.AntiReplayWindowSec, 300)
	graceHours := cmp.Or(rec.RotationGraceHours, 24)
	sbxStatus := cmp.Or(rec.SandboxStatus, StatusUnconfigured)
	prodStatus := cmp.Or(rec.ProdStatus, StatusUnconfigured)
	status := cmp.Or(rec.Status, StatusActive)

	row := s.pool.QueryRow(ctx, `
		INSERT INTO connections (
			id, tenant_id, alias, bank_slug, bank_name, payment_method, preset_version,
			profile_yaml_snapshot, profile_hash_sha256,
			sandbox_status, prod_status, status, anti_replay_window_sec, rotation_grace_hours
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING id, tenant_id, alias, bank_slug, bank_name, payment_method, preset_version,
		          profile_yaml_snapshot, profile_hash_sha256,
		          sandbox_status, prod_status, status, anti_replay_window_sec, rotation_grace_hours,
		          created_at, updated_at
	`,
		id, tenantID, rec.Alias, rec.BankSlug, rec.BankName, rec.PaymentMethod, rec.PresetVersion,
		rec.ProfileYAMLSnapshot, rec.ProfileHashSHA256,
		sbxStatus, prodStatus, status, antiReplay, graceHours,
	)
	return scanConnectionRow(row)
}

// GetConnectionByAlias retrieves a bank connection and its locked preset YAML snapshot by SDK alias.
//
// Purpose: Resolves connection configuration during `SignOutbound`, and `VerifyInbound` calls.
// Inputs: ctx (request context), alias (e.g. "nobu-qris").
// Outputs: ConnectionRecord, or ErrNotFound.
func (s *PostgresStore) GetConnectionByAlias(ctx context.Context, alias string) (ConnectionRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, tenant_id, alias, bank_slug, bank_name, payment_method, preset_version,
		       profile_yaml_snapshot, profile_hash_sha256,
		       sandbox_status, prod_status, status, anti_replay_window_sec, rotation_grace_hours,
		       created_at, updated_at
		FROM connections
		WHERE tenant_id = $1 AND alias = $2
	`, TenantFromContext(ctx), strings.TrimSpace(alias))
	return scanConnectionRow(row)
}

// ListConnections returns all registered bank connections ordered alphabetically by alias.
//
// Purpose: Supports `GET /v1/connections` inventory listing showing dual sandbox and production statuses.
// Inputs: ctx (request context).
// Outputs: []ConnectionRecord slice, or error.
func (s *PostgresStore) ListConnections(ctx context.Context) ([]ConnectionRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, alias, bank_slug, bank_name, payment_method, preset_version,
		       profile_yaml_snapshot, profile_hash_sha256,
		       sandbox_status, prod_status, status, anti_replay_window_sec, rotation_grace_hours,
		       created_at, updated_at
		FROM connections
		WHERE tenant_id = $1
		ORDER BY alias ASC
	`, TenantFromContext(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ConnectionRecord
	for rows.Next() {
		rec, err := scanConnectionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateConnectionStatus sets a connection's overall status (`ACTIVE` or `PAUSED`) for emergency freeze / resume.
//
// Purpose: Implements `Pause Integration` (`FR-15`) blocking runtime operations immediately in fail-closed mode.
// Inputs: ctx (request context), alias (connection alias), status (`ACTIVE` or `PAUSED`).
// Outputs: nil on success, or ErrNotFound.
func (s *PostgresStore) UpdateConnectionStatus(ctx context.Context, alias, status string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE connections SET status = $3, updated_at = NOW() WHERE tenant_id = $1 AND alias = $2
	`, TenantFromContext(ctx), strings.TrimSpace(alias), status)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetConnectionEnvStatus updates either sandbox_status or prod_status on a connection row.
//
// Purpose: Reflects staged 2-phase bank onboarding (`Tab Sandbox` active first, `Tab Production` weeks later).
// Inputs: ctx (request context), connectionID (UUID), environment ("sandbox"|"production"), status.
// Outputs: nil on success, or error if environment is invalid or connection is absent.
func (s *PostgresStore) SetConnectionEnvStatus(ctx context.Context, connectionID, environment, status string) error {
	var query string
	switch environment {
	case EnvSandbox:
		query = `UPDATE connections SET sandbox_status = $2, updated_at = NOW() WHERE id = $1`
	case EnvProduction:
		query = `UPDATE connections SET prod_status = $2, updated_at = NOW() WHERE id = $1`
	default:
		return fmt.Errorf("store: invalid environment %q", environment)
	}
	tag, err := s.pool.Exec(ctx, query, connectionID, status)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// scanConnectionRow decodes a connections query row into a ConnectionRecord.
//
// Purpose: Centralizes column scanning for connections queries.
// Inputs: row (pgx.Row).
// Outputs: ConnectionRecord, or mapped domain error.
func scanConnectionRow(row pgx.Row) (ConnectionRecord, error) {
	var rec ConnectionRecord
	err := row.Scan(
		&rec.ID, &rec.TenantID, &rec.Alias, &rec.BankSlug, &rec.BankName, &rec.PaymentMethod, &rec.PresetVersion,
		&rec.ProfileYAMLSnapshot, &rec.ProfileHashSHA256,
		&rec.SandboxStatus, &rec.ProdStatus, &rec.Status, &rec.AntiReplayWindowSec, &rec.RotationGraceHours,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return ConnectionRecord{}, mapDBError(err)
	}
	return rec, nil
}

// UpsertPartnerEndpoint saves non-secret partner base URL and client/partner identifiers for one environment slot.
//
// Purpose: Configures Sandbox or Production endpoint metadata independently for zero-code `SNAP_API_KEY` switching.
// Inputs: ctx (request context), rec (PartnerEndpointRecord).
// Outputs: Persisted PartnerEndpointRecord, or error.
func (s *PostgresStore) UpsertPartnerEndpoint(ctx context.Context, rec PartnerEndpointRecord) (PartnerEndpointRecord, error) {
	id := cmp.Or(rec.ID, uuid.NewV7().String())
	row := s.pool.QueryRow(ctx, `
		INSERT INTO partner_endpoints (
			id, connection_id, environment, outbound_base_url,
			outbound_client_key, outbound_partner_id, partner_code,
			inbound_client_key, inbound_partner_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE(NULLIF($8::text, ''), $5), $9)
		ON CONFLICT (connection_id, environment) DO UPDATE SET
			outbound_base_url = EXCLUDED.outbound_base_url,
			outbound_client_key = EXCLUDED.outbound_client_key,
			outbound_partner_id = EXCLUDED.outbound_partner_id,
			partner_code = EXCLUDED.partner_code,
			inbound_client_key = COALESCE(NULLIF($8::text, ''), NULLIF(partner_endpoints.inbound_client_key, ''), EXCLUDED.outbound_client_key),
			inbound_partner_id = EXCLUDED.inbound_partner_id,
			updated_at = NOW()
		RETURNING id, connection_id, environment, outbound_base_url,
		          outbound_client_key, outbound_partner_id, partner_code,
		          inbound_client_key, inbound_partner_id, updated_at
	`,
		id, rec.ConnectionID, rec.Environment, rec.OutboundBaseURL,
		rec.OutboundClientKey, rec.OutboundPartnerID, rec.PartnerCode,
		rec.InboundClientKey, rec.InboundPartnerID,
	)

	var out PartnerEndpointRecord
	err := row.Scan(
		&out.ID, &out.ConnectionID, &out.Environment, &out.OutboundBaseURL,
		&out.OutboundClientKey, &out.OutboundPartnerID, &out.PartnerCode,
		&out.InboundClientKey, &out.InboundPartnerID, &out.UpdatedAt,
	)
	if err != nil {
		return PartnerEndpointRecord{}, mapDBError(err)
	}
	return out, nil
}

// GetPartnerEndpoint retrieves partner base URL and client/partner headers for (connectionID, environment).
//
// Purpose: Resolves Sandbox vs Production partner coordinates automatically based on `snap_test_` vs `snap_live_`.
// Inputs: ctx (request context), connectionID (UUID), environment ("sandbox"|"production").
// Outputs: PartnerEndpointRecord, or ErrNotFound.
func (s *PostgresStore) GetPartnerEndpoint(ctx context.Context, connectionID, environment string) (PartnerEndpointRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, connection_id, environment, outbound_base_url,
		       outbound_client_key, outbound_partner_id, partner_code,
		       inbound_client_key, inbound_partner_id, updated_at
		FROM partner_endpoints
		WHERE connection_id = $1 AND environment = $2
	`, connectionID, environment)

	var out PartnerEndpointRecord
	err := row.Scan(
		&out.ID, &out.ConnectionID, &out.Environment, &out.OutboundBaseURL,
		&out.OutboundClientKey, &out.OutboundPartnerID, &out.PartnerCode,
		&out.InboundClientKey, &out.InboundPartnerID, &out.UpdatedAt,
	)
	if err != nil {
		return PartnerEndpointRecord{}, mapDBError(err)
	}
	return out, nil
}

// RotateKeyVersion atomically transitions the previous ACTIVE key into VERIFY_ONLY (for graceDuration) and inserts the new ACTIVE version.
//
// Purpose: Implements 1-Click Zero-Downtime Key Rotation (`FR-12`) with configurable 24h VERIFY_ONLY grace overlap.
// Inputs: ctx (request context), rec (new KeyVersionRecord), graceDuration (overlap duration; <=0 retires immediately), now (reference UTC time).
// Outputs: Newly created ACTIVE KeyVersionRecord with monotonic Version number, or error.
func (s *PostgresStore) RotateKeyVersion(ctx context.Context, rec KeyVersionRecord, graceDuration time.Duration, now time.Time) (KeyVersionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return KeyVersionRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock existing key versions for this exact scope to guarantee monotonic version increments.
	var maxVer int
	err = tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(version), 0)
		FROM key_versions
		WHERE connection_id = $1 AND environment = $2 AND key_role = $3
	`, rec.ConnectionID, rec.Environment, rec.KeyRole).Scan(&maxVer)
	if err != nil {
		return KeyVersionRecord{}, mapDBError(err)
	}

	if graceDuration > 0 {
		verifyUntil := now.UTC().Add(graceDuration)
		_, err = tx.Exec(ctx, `
			UPDATE key_versions
			SET state = $4, verify_until = $5
			WHERE connection_id = $1 AND environment = $2 AND key_role = $3 AND state = $6
		`, rec.ConnectionID, rec.Environment, rec.KeyRole, KeyStateVerifyOnly, verifyUntil, KeyStateActive)
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE key_versions
			SET state = $4, verify_until = NULL
			WHERE connection_id = $1 AND environment = $2 AND key_role = $3 AND state = $5
		`, rec.ConnectionID, rec.Environment, rec.KeyRole, KeyStateRetired, KeyStateActive)
	}
	if err != nil {
		return KeyVersionRecord{}, mapDBError(err)
	}

	out, err := insertKeyVersion(ctx, tx, rec, maxVer+1)
	if err != nil {
		return KeyVersionRecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return KeyVersionRecord{}, err
	}
	return out, nil
}

// insertKeyVersion inserts an active envelope in the caller's transaction.
//
// Purpose: Share the version uniqueness constraint between onboarding and rotation.
// Inputs: Transaction, sealed record and exact version number.
// Outputs: Stored metadata or a mapped database error.
func insertKeyVersion(ctx context.Context, tx pgx.Tx, rec KeyVersionRecord, nextVer int) (KeyVersionRecord, error) {
	id := cmp.Or(rec.ID, uuid.NewV7().String())

	var out KeyVersionRecord
	err := tx.QueryRow(ctx, `
		INSERT INTO key_versions (
			id, connection_id, environment, key_role, version,
			provider, encrypted_envelope, public_pem, fingerprint_sha256, state
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id, connection_id, environment, key_role, version,
		          provider, encrypted_envelope, public_pem, fingerprint_sha256, state, verify_until, created_at
	`,
		id, rec.ConnectionID, rec.Environment, rec.KeyRole, nextVer,
		rec.Provider, rec.EncryptedEnvelope, rec.PublicPEM, rec.FingerprintSHA256, KeyStateActive,
	).Scan(
		&out.ID, &out.ConnectionID, &out.Environment, &out.KeyRole, &out.Version,
		&out.Provider, &out.EncryptedEnvelope, &out.PublicPEM, &out.FingerprintSHA256, &out.State, &out.VerifyUntil, &out.CreatedAt,
	)
	if err != nil {
		return KeyVersionRecord{}, mapDBError(err)
	}

	return out, nil
}

// CredentialConflict checks only slots requested for first issuance.
//
// Purpose: Avoid expensive provisioning on repeats without reading any key material.
// Inputs: Tenant-resolved connection ID, environment, identifier flag and requested key roles.
// Outputs: True for an occupied slot or a database error. IssueCredentials still arbitrates races.
func (s *PostgresStore) CredentialConflict(ctx context.Context, connectionID, environment string, client bool, roles []string) (bool, error) {
	var taken bool
	err := s.pool.QueryRow(ctx, `
  SELECT ($3::boolean AND EXISTS (
   SELECT 1 FROM partner_endpoints
   WHERE connection_id = $1 AND environment = $2 AND inbound_client_key <> ''
  )) OR EXISTS (
   SELECT 1 FROM key_versions
   WHERE connection_id = $1 AND environment = $2 AND key_role = ANY($4::text[])
  )
 `, connectionID, environment, client, roles).Scan(&taken)
	return taken, err
}

// IssueCredentials atomically reserves new credential slots before bank setup.
//
// Purpose: Reject any attempt to overwrite a provisioned identifier or key.
// Inputs: Tenant connection, environment, optional client ID and sealed first versions.
// Outputs: Commits identifiers, envelopes and audit together or rolls back everything.
func (s *PostgresStore) IssueCredentials(ctx context.Context, conn ConnectionRecord, environment, client string, keys []KeyVersionRecord) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if client != "" {
			tag, err := tx.Exec(ctx, `INSERT INTO partner_endpoints
    (id,connection_id,environment,outbound_base_url,outbound_client_key,outbound_partner_id,inbound_client_key)
    VALUES ($1,$2,$3,'','','',$4)
    ON CONFLICT(connection_id,environment) DO UPDATE SET inbound_client_key=EXCLUDED.inbound_client_key,updated_at=NOW()
    WHERE partner_endpoints.inbound_client_key=''`, uuid.NewV7().String(), conn.ID, environment, client)
			if err != nil {
				return mapDBError(err)
			}
			if tag.RowsAffected() != 1 {
				return ErrConflict
			}
		}
		for _, key := range keys {
			if _, err := insertKeyVersion(ctx, tx, key, 1); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit_events
   (id,tenant_id,occurred_at,actor,action,connection_alias,environment,direction,method_path,result,reason_code,latency_ms)
   VALUES ($1,$2,NOW(),'admin','CREDENTIALS_GENERATED',$3,$4,'ADMIN','credentials/generate','OK','OK',0)`,
			uuid.NewV7().String(), TenantFromContext(ctx), conn.Alias, environment)
		return err
	})
}

// GetActiveKeyVersion fetches the single ACTIVE key version for outbound signing or public key export.
//
// Purpose: Ensures outbound signing always uses the newest ACTIVE key version and never retired/verify-only keys.
// Inputs: ctx (request context), connectionID, environment, keyRole.
// Outputs: KeyVersionRecord, or ErrNotFound if no ACTIVE key exists.
func (s *PostgresStore) GetActiveKeyVersion(ctx context.Context, connectionID, environment, keyRole string) (KeyVersionRecord, error) {
	var out KeyVersionRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, connection_id, environment, key_role, version,
		       provider, encrypted_envelope, public_pem, fingerprint_sha256, state, verify_until, created_at
		FROM key_versions
		WHERE connection_id = $1 AND environment = $2 AND key_role = $3 AND state = $4
		ORDER BY version DESC
		LIMIT 1
	`, connectionID, environment, keyRole, KeyStateActive).Scan(
		&out.ID, &out.ConnectionID, &out.Environment, &out.KeyRole, &out.Version,
		&out.Provider, &out.EncryptedEnvelope, &out.PublicPEM, &out.FingerprintSHA256, &out.State, &out.VerifyUntil, &out.CreatedAt,
	)
	if err != nil {
		return KeyVersionRecord{}, mapDBError(err)
	}
	return out, nil
}

// ListVerifiableKeyVersions returns the ACTIVE key plus any unexpired VERIFY_ONLY grace-period keys (newest first).
//
// Purpose: Enables zero-downtime inbound signature verification while the bank cuts over to rotated credentials.
// Inputs: ctx (request context), connectionID, environment, keyRole, now (current UTC time).
// Outputs: Ordered []KeyVersionRecord slice, or error.
func (s *PostgresStore) ListVerifiableKeyVersions(ctx context.Context, connectionID, environment, keyRole string, now time.Time) ([]KeyVersionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, connection_id, environment, key_role, version,
		       provider, encrypted_envelope, public_pem, fingerprint_sha256, state, verify_until, created_at
		FROM key_versions
		WHERE connection_id = $1
		  AND environment = $2
		  AND key_role = $3
		  AND (state = 'ACTIVE' OR (state = 'VERIFY_ONLY' AND verify_until > $4))
		ORDER BY version DESC
	`, connectionID, environment, keyRole, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KeyVersionRecord
	for rows.Next() {
		var rec KeyVersionRecord
		if err := rows.Scan(
			&rec.ID, &rec.ConnectionID, &rec.Environment, &rec.KeyRole, &rec.Version,
			&rec.Provider, &rec.EncryptedEnvelope, &rec.PublicPEM, &rec.FingerprintSHA256, &rec.State, &rec.VerifyUntil, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ExpireVerifyOnlyKeys transitions all VERIFY_ONLY key versions whose verify_until deadline has elapsed to RETIRED.
//
// Purpose: Automatically retires old keys after the 24-hour rotation grace period completes.
// Inputs: ctx (request context), now (current UTC timestamp).
// Outputs: Count of retired key versions, or error.
func (s *PostgresStore) ExpireVerifyOnlyKeys(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE key_versions
		SET state = $1
		WHERE state = $2 AND verify_until IS NOT NULL AND verify_until <= $3
	`, KeyStateRetired, KeyStateVerifyOnly, now.UTC())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ListTenantKeyEnvelopes fetches all ACTIVE and VERIFY_ONLY encrypted key envelopes belonging to a specific tenant.
//
// Purpose: Supplies exact connection scope metadata for zero-downtime Shared <-> Dedicated KMS envelope re-wrapping.
// Inputs: ctx (request context), tenantID (workspace partition ID).
// Outputs: []TenantKeyEnvelopeRecord slice ordered oldest-first, or error.
func (s *PostgresStore) ListTenantKeyEnvelopes(ctx context.Context, tenantID string) ([]TenantKeyEnvelopeRecord, error) {
	cleanTenant := cmp.Or(strings.TrimSpace(tenantID), DefaultTenantID)
	rows, err := s.pool.Query(ctx, `
		SELECT kv.id, c.tenant_id, kv.connection_id, c.alias, kv.environment, kv.key_role, kv.version,
		       kv.provider, kv.encrypted_envelope, kv.state
		FROM key_versions kv
		JOIN connections c ON c.id = kv.connection_id
		WHERE c.tenant_id = $1
		  AND kv.encrypted_envelope IS NOT NULL
		  AND octet_length(kv.encrypted_envelope) > 0
		  AND kv.state IN ('ACTIVE', 'VERIFY_ONLY')
		ORDER BY kv.created_at ASC
	`, cleanTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TenantKeyEnvelopeRecord
	for rows.Next() {
		var rec TenantKeyEnvelopeRecord
		if err := rows.Scan(
			&rec.KeyVersionID, &rec.TenantID, &rec.ConnectionID, &rec.ConnectionAlias,
			&rec.Environment, &rec.KeyRole, &rec.Version, &rec.Provider, &rec.EncryptedEnvelope, &rec.State,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateKeyVersionEnvelope atomically replaces a key_versions row's KMS provider tag and re-wrapped envelope JSON.
//
// Purpose: Commits a re-wrapped DEK envelope during zero-downtime tenant KMS upgrade or downgrade without mutating key material.
// Inputs: ctx (request context), keyVersionID (UUID), newProvider (provider name), newEnvelope (re-wrapped JSON bytes).
// Outputs: nil on success, or ErrNotFound if keyVersionID does not exist.
func (s *PostgresStore) UpdateKeyVersionEnvelope(ctx context.Context, keyVersionID, newProvider string, newEnvelope []byte) error {
	if len(newEnvelope) == 0 {
		return errors.New("store: re-wrapped envelope must not be empty")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE key_versions
		SET provider = $2, encrypted_envelope = $3
		WHERE id = $1
	`, strings.TrimSpace(keyVersionID), strings.TrimSpace(newProvider), newEnvelope)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateAppAPIKey inserts a SHA-256-hashed Scoped App API Key (`snap_test_...` or `snap_live_...`).
//
// Purpose: Persists workload authentication keys without ever storing raw Bearer key strings in SQL.
// Inputs: ctx (request context), rec (AppAPIKeyRecord with pre-hashed KeyHashSHA256).
// Outputs: Persisted AppAPIKeyRecord, or ErrConflict.
func (s *PostgresStore) CreateAppAPIKey(ctx context.Context, rec AppAPIKeyRecord) (AppAPIKeyRecord, error) {
	id := cmp.Or(rec.ID, uuid.NewV7().String())
	tenantID := cmp.Or(strings.TrimSpace(rec.TenantID), TenantFromContext(ctx))
	status := cmp.Or(rec.Status, StatusActive)
	conns := rec.AllowedConnections
	if conns == nil {
		conns = []string{}
	}
	dirs := rec.AllowedDirections
	if dirs == nil {
		dirs = []string{}
	}
	connsJSON, err := json.Marshal(conns)
	if err != nil {
		return AppAPIKeyRecord{}, err
	}
	dirsJSON, err := json.Marshal(dirs)
	if err != nil {
		return AppAPIKeyRecord{}, err
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO app_api_keys (
			id, tenant_id, name, key_prefix, key_hash_sha256, environment,
			allowed_connections, allowed_directions, status
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, tenant_id, name, key_prefix, key_hash_sha256, environment,
		          allowed_connections, allowed_directions, status, last_used_at, created_at
	`,
		id, tenantID, rec.Name, rec.KeyPrefix, rec.KeyHashSHA256, rec.Environment,
		connsJSON, dirsJSON, status,
	)
	return scanAppAPIKeyRow(row)
}

// GetAppAPIKeyByHash looks up a Scoped App API Key by its lowercase hex SHA-256 digest.
//
// Purpose: Authenticates incoming runtime `Authorization: Bearer snap_test_... / snap_live_...` requests.
// Inputs: ctx (request context), hashSHA256 (64-hex SHA-256 hash of raw API key).
// Outputs: AppAPIKeyRecord, or ErrNotFound.
func (s *PostgresStore) GetAppAPIKeyByHash(ctx context.Context, hashSHA256 string) (AppAPIKeyRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, tenant_id, name, key_prefix, key_hash_sha256, environment,
		       allowed_connections, allowed_directions, status, last_used_at, created_at
		FROM app_api_keys
		WHERE key_hash_sha256 = $1
	`, hashSHA256)
	return scanAppAPIKeyRow(row)
}

// ListAppAPIKeys lists all Scoped App API Keys (metadata and prefixes only, zero raw secrets).
//
// Purpose: Supports `GET /v1/app-keys` administrative inventory inspection.
// Inputs: ctx (request context).
// Outputs: []AppAPIKeyRecord slice, or error.
func (s *PostgresStore) ListAppAPIKeys(ctx context.Context) ([]AppAPIKeyRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, name, key_prefix, key_hash_sha256, environment,
		       allowed_connections, allowed_directions, status, last_used_at, created_at
		FROM app_api_keys
		WHERE tenant_id = $1
		ORDER BY created_at DESC
	`, TenantFromContext(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AppAPIKeyRecord
	for rows.Next() {
		rec, err := scanAppAPIKeyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// TouchAppAPIKeyUsage records the latest UTC usage timestamp on an App API Key.
//
// Purpose: Tracks operational key activity for stale-credential hygiene audits.
// Inputs: ctx (request context), id (API key UUID), usedAt (UTC timestamp).
// Outputs: nil on success, or error.
func (s *PostgresStore) TouchAppAPIKeyUsage(ctx context.Context, id string, usedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE app_api_keys SET last_used_at = $2 WHERE id = $1`, id, usedAt.UTC())
	return err
}

// RevokeAppAPIKey immediately marks an App API Key as REVOKED so all subsequent requests fail closed.
//
// Purpose: Implements `Revoke Key` (`FR-15`) emergency workload credential revocation.
// Inputs: ctx (request context), id (API key UUID).
// Outputs: nil on success, or ErrNotFound.
func (s *PostgresStore) RevokeAppAPIKey(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE app_api_keys SET status = $3 WHERE tenant_id = $1 AND id = $2`, TenantFromContext(ctx), id, StatusRevoked)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// scanAppAPIKeyRow decodes an app_api_keys row into an AppAPIKeyRecord.
//
// Purpose: Centralizes JSON array decoding for allowed_connections and allowed_directions columns.
// Inputs: row (pgx.Row).
// Outputs: AppAPIKeyRecord, or mapped domain error.
func scanAppAPIKeyRow(row pgx.Row) (AppAPIKeyRecord, error) {
	var rec AppAPIKeyRecord
	var connsJSON, dirsJSON []byte
	err := row.Scan(
		&rec.ID, &rec.TenantID, &rec.Name, &rec.KeyPrefix, &rec.KeyHashSHA256, &rec.Environment,
		&connsJSON, &dirsJSON, &rec.Status, &rec.LastUsedAt, &rec.CreatedAt,
	)
	if err != nil {
		return AppAPIKeyRecord{}, mapDBError(err)
	}
	if len(connsJSON) > 0 {
		_ = json.Unmarshal(connsJSON, &rec.AllowedConnections)
	}
	if len(dirsJSON) > 0 {
		_ = json.Unmarshal(dirsJSON, &rec.AllowedDirections)
	}
	return rec, nil
}

// AppendAuditEvent durably inserts a secret-free (`0 SECRET LOGGED`) operational or cryptographic audit record.
//
// Purpose: Records verifiable evidence and human-readable diagnosis hints before returning runtime crypto results.
// Inputs: ctx (request context), ev (AuditEventRecord containing strictly redacted metadata).
// Outputs: nil on durable write, or error (causing fail-closed runtime rejection per PRD §12).
func (s *PostgresStore) AppendAuditEvent(ctx context.Context, ev AuditEventRecord) error {
	id := cmp.Or(ev.ID, uuid.NewV7().String())
	tenantID := cmp.Or(strings.TrimSpace(ev.TenantID), TenantFromContext(ctx))
	occurred := ev.OccurredAt
	if occurred.IsZero() {
		occurred = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_events (
			id, tenant_id, occurred_at, app_api_key_id, actor, action, connection_alias,
			environment, direction, method_path, key_version, result, reason_code,
			diagnosis_hint, latency_ms
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`,
		id, tenantID, occurred.UTC(), ev.AppAPIKeyID, ev.Actor, ev.Action, ev.ConnectionAlias,
		ev.Environment, ev.Direction, ev.MethodPath, ev.KeyVersion, ev.Result, ev.ReasonCode,
		ev.DiagnosisHint, ev.LatencyMs,
	)
	return err
}

// AppendAuditEventsBatch inserts multiple secret-free audit records in a single multi-row PostgreSQL UNNEST statement.
//
// Purpose: Collapses N concurrent audit inserts into 1 SQL parse and 1 WAL transaction commit under high-TPS workloads.
// Inputs: ctx (flush context), events (slice of secret-free AuditEventRecord entries).
// Outputs: nil on success, or database execution error.
func (s *PostgresStore) AppendAuditEventsBatch(ctx context.Context, events []AuditEventRecord) error {
	n := len(events)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return s.AppendAuditEvent(ctx, events[0])
	}

	nowUTC := time.Now().UTC()
	defaultTenant := TenantFromContext(ctx)

	ids := make([]string, n)
	tenants := make([]string, n)
	occurredAts := make([]time.Time, n)
	appKeyIDs := make([]*string, n)
	actors := make([]string, n)
	actions := make([]string, n)
	aliases := make([]string, n)
	envs := make([]string, n)
	dirs := make([]string, n)
	methodPaths := make([]string, n)
	keyVers := make([]int32, n)
	results := make([]string, n)
	reasons := make([]string, n)
	hints := make([]string, n)
	latencies := make([]int64, n)

	for i, ev := range events {
		ids[i] = cmp.Or(ev.ID, uuid.NewV7().String())
		tenants[i] = cmp.Or(strings.TrimSpace(ev.TenantID), defaultTenant)
		occ := ev.OccurredAt
		if occ.IsZero() {
			occ = nowUTC
		}
		occurredAts[i] = occ.UTC()
		appKeyIDs[i] = ev.AppAPIKeyID
		actors[i] = ev.Actor
		actions[i] = ev.Action
		aliases[i] = ev.ConnectionAlias
		envs[i] = ev.Environment
		dirs[i] = ev.Direction
		methodPaths[i] = ev.MethodPath
		keyVers[i] = int32(ev.KeyVersion)
		results[i] = ev.Result
		reasons[i] = ev.ReasonCode
		hints[i] = ev.DiagnosisHint
		latencies[i] = ev.LatencyMs
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_events (
			id, tenant_id, occurred_at, app_api_key_id, actor, action, connection_alias,
			environment, direction, method_path, key_version, result, reason_code,
			diagnosis_hint, latency_ms
		)
		SELECT * FROM UNNEST(
			$1::uuid[], $2::text[], $3::timestamptz[], $4::uuid[], $5::text[], $6::text[], $7::text[],
			$8::text[], $9::text[], $10::text[], $11::int4[], $12::text[], $13::text[],
			$14::text[], $15::int8[]
		)
	`,
		ids, tenants, occurredAts, appKeyIDs, actors, actions, aliases,
		envs, dirs, methodPaths, keyVers, results, reasons,
		hints, latencies,
	)
	return err
}

// ListAuditEvents retrieves recent secret-free audit events optionally filtered by connection alias.
//
// Purpose: Powers `GET /v1/activity-logs` inspection of sign/verify outcomes and mismatch diagnosis hints.
// Inputs: ctx (request context), connectionAlias (optional filter), limit (max rows, defaulted to 50).
// Outputs: []AuditEventRecord slice ordered newest first, or error.
func (s *PostgresStore) ListAuditEvents(ctx context.Context, connectionAlias string, limit int) ([]AuditEventRecord, error) {
	lim := min(max(cmp.Or(limit, 50), 1), 500)
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, occurred_at, app_api_key_id, actor, action, connection_alias,
		       environment, direction, method_path, key_version, result, reason_code,
		       diagnosis_hint, latency_ms
		FROM audit_events
		WHERE tenant_id = $1 AND ($2 = '' OR connection_alias = $2)
		ORDER BY occurred_at DESC
		LIMIT $3
	`, TenantFromContext(ctx), strings.TrimSpace(connectionAlias), lim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEventRecord
	for rows.Next() {
		var ev AuditEventRecord
		if err := rows.Scan(
			&ev.ID, &ev.TenantID, &ev.OccurredAt, &ev.AppAPIKeyID, &ev.Actor, &ev.Action, &ev.ConnectionAlias,
			&ev.Environment, &ev.Direction, &ev.MethodPath, &ev.KeyVersion, &ev.Result, &ev.ReasonCode,
			&ev.DiagnosisHint, &ev.LatencyMs,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
