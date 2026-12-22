package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/escrow"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// ErrEscrowDisabled reports an escrow operation on a daemon started without SNAP_ESCROW_KEK.
var ErrEscrowDisabled = errors.New("ESCROW_DISABLED")

// escrowedRoles are the key roles that carry secret material and therefore get an escrow copy.
var escrowedRoles = map[string]string{
	store.KeyRoleOutboundRSA:         escrow.PathOurPrivateKey,
	store.KeyRoleOutboundHMAC:        escrow.PathClientSecret,
	store.KeyRoleInboundCallbackHMAC: escrow.PathCallbackSecret,
}

// EscrowCoverage counts sealed secrets for one credential environment's ACTIVE version.
type EscrowCoverage struct {
	Credential    string `json:"credential"`
	Environment   string `json:"environment"`
	Version       int    `json:"version"`
	Secrets       int    `json:"secrets"`
	Sealed        int    `json:"sealed"`
	NotExportable int    `json:"notExportable"`
}

// ExportBundleRequest selects what to package.
type ExportBundleRequest struct {
	BundleID string `json:"bundleId"`
	// Version selects a live (ACTIVE or VERIFY_ONLY) credential version; 0 means the ACTIVE one.
	Version int    `json:"version,omitzero"`
	Actor   string `json:"actor,omitempty"`
}

// recoveryRecipient returns the tenant's Recovery Key recipient, or the zero value when escrow is off for it.
//
// Purpose: Single decision point for seal-on-write.
// Inputs: ctx (tenant context).
// Outputs: Recipient (zero when SNAP_ESCROW_KEK is unset or the tenant has none), or a database error.
func (e *Engine) recoveryRecipient(ctx context.Context) (escrow.Recipient, error) {
	if e.escrow == nil {
		return escrow.Recipient{}, nil
	}
	rec, err := e.store.GetEscrowRecipient(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return escrow.Recipient{}, nil
	}
	if err != nil {
		return escrow.Recipient{}, err
	}
	return escrow.ParseRecipient(rec.Recipient)
}

// sealEscrow builds the two-layer escrow copy of one secret bound to a pre-assigned key version id.
//
// Purpose: Seal-on-write: inner age layer to the Recovery Key, outer layer under the escrow KEK.
// Inputs: ctx, rcpt (non-zero), cred, env, keyRole, keyVersionID, secret (raw bytes, never modified).
// Outputs: *store.EscrowSeal, or an encryption error.
func (e *Engine) sealEscrow(ctx context.Context, rcpt escrow.Recipient, cred store.BankCredentialRecord, env, keyRole, keyVersionID string, secret []byte) (*store.EscrowSeal, error) {
	inner, err := escrow.Seal(rcpt, secret)
	if err != nil {
		return nil, err
	}
	wrapped, err := e.escrow.Wrap(ctx, escrow.ItemAAD(cred.TenantID, cred.Name, env, keyRole, keyVersionID), inner)
	if err != nil {
		return nil, err
	}
	return &store.EscrowSeal{RecipientFingerprint: rcpt.Fingerprint(), Wrapped: wrapped}, nil
}

// SetRecoveryRecipient sets the Recovery Key public recipient for the context tenant.
//
// Purpose: Turns on seal-on-write for every secret that enters afterwards. The identity is never sent to snapd.
// Inputs: ctx (tenant context), recipient (age1...), actor.
// Outputs: Stored record, ErrEscrowDisabled, or ErrInvalidRequest for a non-X25519 recipient.
func (e *Engine) SetRecoveryRecipient(ctx context.Context, recipient, actor string) (store.EscrowRecipientRecord, error) {
	if e.escrow == nil {
		return store.EscrowRecipientRecord{}, ErrEscrowDisabled
	}
	rcpt, err := escrow.ParseRecipient(recipient)
	if err != nil {
		return store.EscrowRecipientRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	rec, err := e.store.SetEscrowRecipient(ctx, rcpt.String(), rcpt.Fingerprint(), cmp.Or(strings.TrimSpace(actor), "admin"))
	if err != nil {
		return store.EscrowRecipientRecord{}, err
	}
	e.auditCredential(ctx, actor, "RECOVERY_KEY_SET", "", "", 0, "fingerprint="+rcpt.Fingerprint()[:16])
	return rec, nil
}

// RecoveryRecipient returns the context tenant's Recovery Key recipient.
//
// Purpose: Status screens and the CLI.
// Inputs: ctx (tenant context).
// Outputs: Record, ErrEscrowDisabled, or ErrNotAvailable when none is set.
func (e *Engine) RecoveryRecipient(ctx context.Context) (store.EscrowRecipientRecord, error) {
	if e.escrow == nil {
		return store.EscrowRecipientRecord{}, ErrEscrowDisabled
	}
	rec, err := e.store.GetEscrowRecipient(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return store.EscrowRecipientRecord{}, fmt.Errorf("%w: no Recovery Key is set for this workspace", ErrNotAvailable)
	}
	return rec, err
}

// BundleVerifier returns the public key that verifies export bundle manifests.
//
// Purpose: Served to the vault and the CLI so they can check a bundle came from this snapd.
// Inputs: ctx.
// Outputs: Ed25519 public key, ErrEscrowDisabled, or a KMS error.
func (e *Engine) BundleVerifier(ctx context.Context) (ed25519.PublicKey, error) {
	if e.signer == nil {
		return nil, ErrEscrowDisabled
	}
	return e.signer.Public(ctx)
}

// EscrowEnabled reports whether this daemon can seal and export.
//
// Purpose: Cheap check for status screens that must not call a KMS.
// Inputs: None.
// Outputs: true when an escrow layer and a signer are configured.
func (e *Engine) EscrowEnabled() bool { return e.escrow != nil && e.signer != nil }

// EscrowCoverage reports, per credential environment, how many secrets of the ACTIVE version are sealed to the
// current Recovery Key.
//
// Purpose: Drives the escrow coverage card and the per-item sealed badges.
// Inputs: ctx (tenant context).
// Outputs: One row per configured credential environment, or an error.
func (e *Engine) EscrowCoverage(ctx context.Context) ([]EscrowCoverage, error) {
	rcpt, err := e.recoveryRecipient(ctx)
	if err != nil {
		return nil, err
	}
	creds, err := e.ListBankCredentials(ctx)
	if err != nil {
		return nil, err
	}
	var out []EscrowCoverage
	for _, c := range creds {
		for _, env := range []string{store.EnvSandbox, store.EnvProduction} {
			view := c.Environments[env]
			if view.Active == nil {
				continue
			}
			items, err := e.versionEscrow(ctx, *view.Active)
			if err != nil {
				return nil, err
			}
			row := EscrowCoverage{Credential: c.Credential.Name, Environment: env, Version: view.Active.Version}
			for role, kv := range view.Active.Keys {
				if _, secret := escrowedRoles[role]; !secret {
					continue
				}
				it, ok := items[kv.ID]
				switch {
				case ok && !rcpt.IsZero() && it.RecipientFingerprint == rcpt.Fingerprint():
					row.Secrets++
					row.Sealed++
				case role == store.KeyRoleOutboundRSA:
					row.NotExportable++
				default:
					row.Secrets++
				}
			}
			out = append(out, row)
		}
	}
	return out, nil
}

// versionEscrow loads the escrow copies of a version's keys.
//
// Purpose: Shared lookup for coverage and export.
// Inputs: ctx, ver (with Keys loaded).
// Outputs: Items by key version id.
func (e *Engine) versionEscrow(ctx context.Context, ver store.CredentialVersionRecord) (map[string]store.EscrowItemRecord, error) {
	ids := make([]string, 0, len(ver.Keys))
	for _, kv := range ver.Keys {
		ids = append(ids, kv.ID)
	}
	return e.store.EscrowItems(ctx, ids)
}

// exportVersion resolves the credential version to package, refusing retired versions.
//
// Purpose: A bundle may never resurrect a retired key.
// Inputs: ctx, cred, env, version (0 = ACTIVE).
// Outputs: Live version with keys, ErrKeyNotActive, or ErrInvalidRequest for a retired version.
func (e *Engine) exportVersion(ctx context.Context, cred store.BankCredentialRecord, env string, version int) (store.CredentialVersionRecord, error) {
	if version == 0 {
		ver, ok, err := e.activeVersion(ctx, cred.ID, env)
		if err != nil {
			return store.CredentialVersionRecord{}, err
		}
		if !ok {
			return store.CredentialVersionRecord{}, ErrKeyNotActive
		}
		return ver, nil
	}
	ver, err := e.store.GetCredentialVersion(ctx, cred.ID, env, version)
	if err != nil {
		return store.CredentialVersionRecord{}, mapVersionError(err, cred.Name, env, version)
	}
	if ver.State == store.KeyStateRetired {
		return store.CredentialVersionRecord{}, fmt.Errorf("%w: version %d is retired and cannot be exported", ErrInvalidRequest, version)
	}
	return ver, nil
}

// ExportBundle packages one credential version as a locked bundle (`snapd.cloud/bundle/v1`).
//
// Purpose: Export worker. Secrets are copied as their inner Recovery Key ciphertext after removing only the outer
// escrow-KEK layer; public identifiers are encrypted to the same recipient. Nothing is readable without a quorum.
// Inputs: ctx (tenant context), name, env, req (bundle id, optional version, actor).
// Outputs: Bundle bytes and its manifest, ErrEscrowDisabled, ErrNotAvailable when the tenant has no Recovery Key,
// ErrKeyNotActive, or ErrInvalidRequest.
func (e *Engine) ExportBundle(ctx context.Context, name, env string, req ExportBundleRequest) ([]byte, escrow.Manifest, error) {
	if e.escrow == nil || e.signer == nil {
		return nil, escrow.Manifest{}, ErrEscrowDisabled
	}
	recRec, err := e.RecoveryRecipient(ctx)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	rcpt, err := escrow.ParseRecipient(recRec.Recipient)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	ver, err := e.exportVersion(ctx, cred, env, req.Version)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	items, err := e.versionEscrow(ctx, ver)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	contents := escrow.BundleContents{
		BundleID: cmp.Or(strings.TrimSpace(req.BundleID), uuid.NewV7().String()), TenantID: cred.TenantID,
		Credential: cred.Name, BankSlug: cred.BankSlug, Environment: env, Version: ver.Version,
		Recipient: rcpt, CreatedAt: e.now(),
	}
	for role, path := range escrowedRoles {
		kv, ok := ver.Keys[role]
		if !ok {
			continue
		}
		it, sealed := items[kv.ID]
		switch {
		case sealed && it.RecipientFingerprint == rcpt.Fingerprint():
			inner, err := e.escrow.Unwrap(ctx, escrow.ItemAAD(cred.TenantID, cred.Name, env, role, kv.ID), it.Wrapped)
			if err != nil {
				return nil, escrow.Manifest{}, err
			}
			contents.Items = append(contents.Items, escrow.BundleItem{Path: path, Sealed: inner})
		case !sealed && role == store.KeyRoleOutboundRSA:
			contents.Omitted = append(contents.Omitted, escrow.Omission{Path: path, Reason: escrow.OmitNotExportable})
		default:
			contents.Omitted = append(contents.Omitted, escrow.Omission{Path: path, Reason: escrow.OmitNotSealed})
		}
	}
	plain := map[string]string{
		escrow.PathBankClientKey:   ver.OutboundClientKey,
		escrow.PathBankPartnerID:   ver.OutboundPartnerID,
		escrow.PathBankPartnerCode: ver.PartnerCode,
		escrow.PathOurClientKey:    ver.InboundClientKey,
		escrow.PathOurPartnerID:    ver.InboundPartnerID,
		escrow.PathOurPublicKey:    ver.Keys[store.KeyRoleOutboundRSA].PublicPEM,
		escrow.PathBankPublicKey:   ver.Keys[store.KeyRoleInboundBankRSAPub].PublicPEM,
	}
	for path, v := range plain {
		if v != "" {
			contents.Items = append(contents.Items, escrow.BundleItem{Path: path, Plain: []byte(v)})
		}
	}
	slices.SortFunc(contents.Omitted, func(a, b escrow.Omission) int { return cmp.Compare(a.Path, b.Path) })
	conns, err := e.connectionsJSON(ctx, cred, env, ver)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	contents.Items = append(contents.Items, escrow.BundleItem{Path: escrow.PathConnections, Plain: conns})
	raw, err := escrow.BuildBundle(ctx, contents, e.signer)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	verifier, err := e.BundleVerifier(ctx)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	m, err := escrow.ReadManifest(bytes.NewReader(raw), verifier)
	if err != nil {
		return nil, escrow.Manifest{}, err
	}
	e.auditCredential(ctx, req.Actor, "CREDENTIAL_EXPORTED", cred.Name, env, ver.Version, "bundle="+contents.BundleID)
	return raw, m, nil
}

// connectionsJSON describes the connections sharing the credential, for re-creating them elsewhere.
//
// Purpose: Bundle item connections.json (aliases, payment methods, preset versions and profile hashes, base URL).
// Inputs: ctx, cred, env, ver.
// Outputs: JSON bytes, or an error.
func (e *Engine) connectionsJSON(ctx context.Context, cred store.BankCredentialRecord, env string, ver store.CredentialVersionRecord) ([]byte, error) {
	detail, err := e.credentialDetail(ctx, cred)
	if err != nil {
		return nil, err
	}
	type conn struct {
		Alias         string `json:"alias"`
		PaymentMethod string `json:"paymentMethod"`
		PresetVersion string `json:"presetVersion"`
		ProfileSHA256 string `json:"profileSha256"`
		BaseURL       string `json:"baseUrl"`
	}
	out := struct {
		Credential  string `json:"credential"`
		BankSlug    string `json:"bankSlug"`
		Environment string `json:"environment"`
		Version     int    `json:"version"`
		Connections []conn `json:"connections"`
	}{Credential: cred.Name, BankSlug: cred.BankSlug, Environment: env, Version: ver.Version, Connections: []conn{}}
	for _, c := range detail.Connections {
		out.Connections = append(out.Connections, conn{
			Alias: c.Alias, PaymentMethod: c.PaymentMethod, PresetVersion: c.PresetVersion,
			ProfileSHA256: c.ProfileHashSHA256, BaseURL: outboundBaseURL(c, ver, env),
		})
	}
	return json.Marshal(out)
}
