package engine

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// GenerateCredentialsRequest selects which bank-facing credentials snapd generates for a credential environment.
type GenerateCredentialsRequest struct {
	// ClientKeyGenerator lets an embedding service enforce its identifier format after conflict checks.
	ClientKeyGenerator   func() (string, error) `json:"-"`
	GenerateClientKey    bool                   `json:"generateClientKey"`
	GenerateClientSecret bool                   `json:"generateClientSecret"`
	GenerateOutboundRSA  bool                   `json:"generateOutboundRsa"`
	// EscrowOutboundRSA generates the RSA key in Escrow mode (sealed to the Recovery Key); fixed for the key's life.
	EscrowOutboundRSA bool `json:"escrowOutboundRsa,omitzero"`
	RSABits           int  `json:"rsaBits,omitzero"`
	// Actor is who the audit event names ("admin" when empty). The embedding service sets it; a request body cannot.
	Actor string `json:"-"`
}

// PartnerCredentials deliberately excludes the callback secret.
type PartnerCredentials struct {
	Credential        string `json:"credential"`
	Environment       string `json:"environment"`
	InboundClientKey  string `json:"inboundClientKey,omitempty"`
	PublicKeyPEM      string `json:"publicKeyPem,omitempty"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
}

// IssuedCredentials is only returned at creation. Never log or persist this object.
type IssuedCredentials struct {
	PartnerCredentials
	InboundClientSecret string `json:"inboundClientSecret,omitempty"`
	SecretShownOnce     bool   `json:"secretShownOnce"`
}

// callbackSecret generates the first supported representation in the locked policy.
//
// Purpose: Keep length decisions out of the client API.
// Inputs: Ordered allowed byte lengths, unrestricted when empty.
// Outputs: Random ASCII UUID or 64 printable characters, or a policy error.
func callbackSecret(lengths []int) (string, error) {
	if len(lengths) == 0 {
		lengths = []int{64}
	}
	for _, size := range lengths {
		switch size {
		case 36:
			return uuid.NewV4().String(), nil
		case 64:
			var entropy [32]byte
			rand.Read(entropy[:])
			return hex.EncodeToString(entropy[:]), nil
		}
	}
	return "", ErrInvalidRequest
}

// generateClientKey produces an inbound X-CLIENT-KEY with the host's generator or a random UUID.
//
// Purpose: One place for client identifier generation during issuance and rotation.
// Inputs: gen (optional host generator).
// Outputs: Non-empty identifier, or ErrInvalidRequest / generator error.
func generateClientKey(gen func() (string, error)) (string, error) {
	if gen == nil {
		return uuid.NewV4().String(), nil
	}
	key, err := gen()
	if err != nil {
		return "", err
	}
	if key == "" {
		return "", ErrInvalidRequest
	}
	return key, nil
}

// CheckCredentialIssuance validates a proposed handoff without provisioning.
//
// Purpose: Reject invalid or conflicting proposals before queueing or generating keys.
// Inputs: Tenant-scoped context, credential name, environment and requested components.
// Outputs: The resolved credential or an error. This does not reserve any slot.
func (e *Engine) CheckCredentialIssuance(ctx context.Context, name, env string, req GenerateCredentialsRequest) (store.BankCredentialRecord, error) {
	switch req.RSABits {
	case 0, 2048, 3072, 4096:
	default:
		return store.BankCredentialRecord{}, ErrInvalidRequest
	}
	if !req.GenerateOutboundRSA && (req.RSABits != 0 || (!req.GenerateClientKey && !req.GenerateClientSecret)) {
		return store.BankCredentialRecord{}, ErrInvalidRequest
	}
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return store.BankCredentialRecord{}, err
	}
	cur, _, err := e.activeVersion(ctx, cred.ID, env)
	if err != nil {
		return store.BankCredentialRecord{}, err
	}
	if issuanceConflict(cur, req) {
		return store.BankCredentialRecord{}, ErrConflict
	}
	return cred, nil
}

// issuanceConflict reports whether any requested slot is already filled on the ACTIVE version.
//
// Purpose: First issuance never overwrites; replacing material is a rotation.
// Inputs: cur (ACTIVE version, zero when none), req.
// Outputs: true on conflict.
func issuanceConflict(cur store.CredentialVersionRecord, req GenerateCredentialsRequest) bool {
	return (req.GenerateClientKey && cur.InboundClientKey != "") ||
		(req.GenerateClientSecret && cur.InboundCallbackKeyID != "") ||
		(req.GenerateOutboundRSA && cur.OutboundRSAKeyID != "")
}

// GenerateCredentials issues selected bank-facing credentials once.
//
// Purpose: Bootstrap a PJP before receiving outbound credentials from the bank.
// Inputs: Tenant context, credential name, environment, explicitly requested roles and the actor for the audit event.
// Outputs: Newly issued data only after atomic commit, or no material on error.
func (e *Engine) GenerateCredentials(ctx context.Context, name, env string, req GenerateCredentialsRequest) (IssuedCredentials, error) {
	cred, err := e.CheckCredentialIssuance(ctx, name, env, req)
	if err != nil {
		return IssuedCredentials{}, err
	}
	out := IssuedCredentials{PartnerCredentials: PartnerCredentials{Credential: cred.Name, Environment: env}}
	actor := cmp.Or(strings.TrimSpace(req.Actor), "admin")
	var keys []store.KeyVersionRecord
	if req.GenerateClientKey {
		if out.InboundClientKey, err = generateClientKey(req.ClientKeyGenerator); err != nil {
			return IssuedCredentials{}, err
		}
	}
	if req.GenerateClientSecret {
		allowed, restricted, err := e.secretPolicy(ctx, cred)
		if err != nil {
			return IssuedCredentials{}, err
		}
		if restricted && len(allowed) == 0 {
			return IssuedCredentials{}, ErrInvalidRequest
		}
		secret, err := callbackSecret(allowed)
		if err != nil {
			return IssuedCredentials{}, err
		}
		key, err := e.prepareHMAC(ctx, cred, env, store.DirectionInbound, store.KeyRoleInboundCallbackHMAC, []byte(secret))
		if err != nil {
			return IssuedCredentials{}, err
		}
		keys = append(keys, key)
		out.InboundClientSecret, out.SecretShownOnce = secret, true
	}
	if req.GenerateOutboundRSA {
		key, err := e.prepareRSA(ctx, cred, env, cmp.Or(req.RSABits, 2048), req.EscrowOutboundRSA)
		if err != nil {
			return IssuedCredentials{}, err
		}
		keys = append(keys, key)
		out.PublicKeyPEM, out.FingerprintSHA256 = key.PublicPEM, key.FingerprintSHA256
	}
	_, _, err = e.store.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID,
		Environment:  env,
		NewKeys:      keys,
		Now:          e.now(),
		Actor:        actor,
		Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
			if issuanceConflict(cur, req) {
				return cur, false, ErrConflict
			}
			next := cur
			next.ChangedComponents = nil
			if out.InboundClientKey != "" {
				next.InboundClientKey = out.InboundClientKey
				next.ChangedComponents = append(next.ChangedComponents, ComponentInboundClientKey)
			}
			for _, k := range keys {
				next.ChangedComponents = append(next.ChangedComponents, k.KeyRole)
			}
			return next, true, nil
		},
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return IssuedCredentials{}, ErrConflict
		}
		return IssuedCredentials{}, err
	}
	e.accel.invalidateAll()
	e.auditCredential(ctx, actor, "CREDENTIALS_GENERATED", cred.Name, env, 0, "")
	return out, nil
}

// CredentialMetadata retrieves only identifiers and public material.
//
// Purpose: Reconstruct the non-secret portion of a bank handoff.
// Inputs: Tenant context, credential name and environment.
// Outputs: Available client identifier and active public key, or a lookup error.
func (e *Engine) CredentialMetadata(ctx context.Context, name, env string) (PartnerCredentials, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return PartnerCredentials{}, err
	}
	cur, _, err := e.activeVersion(ctx, cred.ID, env)
	if err != nil {
		return PartnerCredentials{}, err
	}
	key, _ := cur.Key(store.KeyRoleOutboundRSA)
	if cur.InboundClientKey == "" && key.PublicPEM == "" {
		return PartnerCredentials{}, fmt.Errorf("%w: no handoff material for %s/%s", ErrNotAvailable, cred.Name, env)
	}
	return PartnerCredentials{Credential: cred.Name, Environment: env, InboundClientKey: cur.InboundClientKey, PublicKeyPEM: key.PublicPEM, FingerprintSHA256: key.FingerprintSHA256}, nil
}
