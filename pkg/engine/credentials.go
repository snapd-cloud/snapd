package engine

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/store"
)

type GenerateCredentialsRequest struct {
	// ClientKeyGenerator lets an embedding service enforce its identifier format after conflict checks.
	ClientKeyGenerator   func() (string, error) `json:"-"`
	GenerateClientKey    bool                   `json:"generateClientKey"`
	GenerateClientSecret bool                   `json:"generateClientSecret"`
	GenerateOutboundRSA  bool                   `json:"generateOutboundRsa"`
	RSABits              int                    `json:"rsaBits,omitzero"`
}

// PartnerCredentials deliberately excludes the callback secret.
type PartnerCredentials struct {
	Connection        string `json:"connection"`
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

// credentialConnection resolves an administrative credential scope.
//
// Purpose: Validate the environment before provisioning any key material.
// Inputs: Tenant-scoped context, alias and environment.
// Outputs: Snapshot or mapped lookup error.
func (e *Engine) credentialConnection(ctx context.Context, alias, env string) (store.ConnectionRecord, error) {
	if env != store.EnvSandbox && env != store.EnvProduction {
		return store.ConnectionRecord{}, ErrInvalidRequest
	}
	conn, err := e.store.GetConnectionByAlias(ctx, alias)
	if errors.Is(err, store.ErrNotFound) {
		return store.ConnectionRecord{}, ErrNotAvailable
	}
	return conn, err
}

// CheckCredentialIssuance validates a proposed handoff without provisioning.
//
// Purpose: Reject invalid or conflicting proposals before queueing or generating keys.
// Inputs: Tenant-scoped context, alias, environment and requested components.
// Outputs: The resolved connection or an error. This does not reserve any slot.
func (e *Engine) CheckCredentialIssuance(ctx context.Context, alias, env string, req GenerateCredentialsRequest) (store.ConnectionRecord, error) {
	switch req.RSABits {
	case 0, 2048, 3072, 4096:
	default:
		return store.ConnectionRecord{}, ErrInvalidRequest
	}
	if !req.GenerateOutboundRSA && (req.RSABits != 0 || (!req.GenerateClientKey && !req.GenerateClientSecret)) {
		return store.ConnectionRecord{}, ErrInvalidRequest
	}
	conn, err := e.credentialConnection(ctx, alias, env)
	if err != nil {
		return store.ConnectionRecord{}, err
	}
	var roles []string
	if req.GenerateClientSecret {
		roles = append(roles, store.KeyRoleInboundCallbackHMAC)
	}
	if req.GenerateOutboundRSA {
		roles = append(roles, store.KeyRoleOutboundRSA)
	}
	taken, err := e.store.CredentialConflict(ctx, conn.ID, env, req.GenerateClientKey, roles)
	if err != nil {
		return store.ConnectionRecord{}, err
	}
	if taken {
		return store.ConnectionRecord{}, ErrConflict
	}

	return conn, nil
}

// GenerateCredentials issues selected bank-facing credentials once.
//
// Purpose: Bootstrap a PJP before receiving outbound credentials from the bank.
// Inputs: Tenant context, alias, environment and explicitly requested roles.
// Outputs: Newly issued data only after atomic commit, or no material on error.
func (e *Engine) GenerateCredentials(ctx context.Context, alias, env string, req GenerateCredentialsRequest) (IssuedCredentials, error) {
	conn, err := e.CheckCredentialIssuance(ctx, alias, env, req)
	if err != nil {
		return IssuedCredentials{}, err
	}
	out := IssuedCredentials{Connection: conn.Alias, Environment: env}
	var keys []store.KeyVersionRecord
	if req.GenerateClientKey {
		if req.ClientKeyGenerator == nil {
			out.InboundClientKey = uuid.NewV4().String()
		} else {
			out.InboundClientKey, err = req.ClientKeyGenerator()
			if err != nil {
				return IssuedCredentials{}, err
			}
			if out.InboundClientKey == "" {
				return IssuedCredentials{}, ErrInvalidRequest
			}
		}
	}
	if req.GenerateClientSecret {
		profile, err := preset.ParseYAML([]byte(conn.ProfileYAMLSnapshot))
		if err != nil {
			return IssuedCredentials{}, err
		}
		secret, err := callbackSecret(profile.WireRules.SecretPolicy.AllowedByteLengths)
		if err != nil {
			return IssuedCredentials{}, err
		}
		key, err := e.prepareHMAC(ctx, conn, env, store.DirectionInbound, store.KeyRoleInboundCallbackHMAC, []byte(secret))
		if err != nil {
			return IssuedCredentials{}, err
		}
		keys = append(keys, key)
		out.InboundClientSecret = secret
		out.SecretShownOnce = true
	}
	if req.GenerateOutboundRSA {
		key, err := e.prepareRSA(ctx, conn, env, cmp.Or(req.RSABits, 2048))
		if err != nil {
			return IssuedCredentials{}, err
		}
		keys = append(keys, key)
		out.PublicKeyPEM = key.PublicPEM
		out.FingerprintSHA256 = key.FingerprintSHA256
	}
	if err = e.store.IssueCredentials(ctx, conn, env, out.InboundClientKey, keys); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return IssuedCredentials{}, ErrConflict
		}
		return IssuedCredentials{}, err
	}
	e.accel.invalidateAll()
	return out, nil
}

// CredentialMetadata retrieves only identifiers and public material.
//
// Purpose: Reconstruct the non-secret portion of a bank handoff.
// Inputs: Tenant context, alias and environment.
// Outputs: Available client identifier and active public key, or a lookup error.
func (e *Engine) CredentialMetadata(ctx context.Context, alias, env string) (PartnerCredentials, error) {
	conn, err := e.credentialConnection(ctx, alias, env)
	if err != nil {
		return PartnerCredentials{}, err
	}
	ep, err := e.store.GetPartnerEndpoint(ctx, conn.ID, env)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return PartnerCredentials{}, err
	}
	key, err := e.store.GetActiveKeyVersion(ctx, conn.ID, env, store.KeyRoleOutboundRSA)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return PartnerCredentials{}, err
	}
	if ep.InboundClientKey == "" && key.PublicPEM == "" {
		return PartnerCredentials{}, ErrNotAvailable
	}
	return PartnerCredentials{Connection: conn.Alias, Environment: env, InboundClientKey: ep.InboundClientKey, PublicKeyPEM: key.PublicPEM, FingerprintSHA256: key.FingerprintSHA256}, nil
}
