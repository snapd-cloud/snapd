package escrow

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"filippo.io/age"
)

// BundleFormat identifies version 1 of the locked export bundle.
//
// A bundle is a POSIX tar holding manifest.json, manifest.sig (Ed25519 over the exact manifest bytes) and one
// items/<path>.age entry per item. Every item is age-encrypted to the Recovery Key, so the manifest (file list,
// digests, omissions) is readable before the custodians open anything, while no value is.
const BundleFormat = "snapd.cloud/bundle/v1"

// Item paths inside a bundle. Paths are a closed set so a bundle can never write outside its directory.
const (
	PathOurPrivateKey   = "ours/private_key.pk8.pem"
	PathOurPublicKey    = "ours/public_key.pem"
	PathOurClientKey    = "ours/inbound_client_key.txt"
	PathOurPartnerID    = "ours/inbound_partner_id.txt"
	PathCallbackSecret  = "ours/callback_secret.txt"
	PathBankClientKey   = "bank/x_client_key.txt"
	PathBankPartnerID   = "bank/partner_id.txt"
	PathBankPartnerCode = "bank/partner_code.txt"
	PathClientSecret    = "bank/client_secret.txt"
	PathBankPublicKey   = "bank/bank_public_key.pem"
	PathConnections     = "connections.json"
)

// itemSecret maps every allowed path to whether it holds secret material that must arrive sealed-on-write.
var itemSecret = map[string]bool{
	PathOurPrivateKey:   true,
	PathCallbackSecret:  true,
	PathClientSecret:    true,
	PathOurPublicKey:    false,
	PathOurClientKey:    false,
	PathOurPartnerID:    false,
	PathBankClientKey:   false,
	PathBankPartnerID:   false,
	PathBankPartnerCode: false,
	PathBankPublicKey:   false,
	PathConnections:     false,
}

// Omission reasons recorded in the manifest for items that exist but are not in the bundle.
const (
	OmitNotExportable = "not_exportable"
	OmitNotSealed     = "not_sealed"
)

var (
	// ErrInvalidBundle reports BuildBundle input that breaks the bundle rules.
	ErrInvalidBundle = errors.New("escrow: invalid bundle contents")
	// ErrBundleSignature reports a manifest whose Ed25519 signature does not verify.
	ErrBundleSignature = errors.New("escrow: bundle signature invalid")
	// ErrBundleIntegrity reports a malformed bundle or an item whose digest does not match the manifest.
	ErrBundleIntegrity = errors.New("escrow: bundle integrity check failed")
)

// BundleItem is one file to include. Secret paths carry Sealed (inner-layer ciphertext from seal-on-write);
// public paths carry Plain, which BuildBundle encrypts to the recipient.
type BundleItem struct {
	Path   string
	Sealed []byte
	Plain  []byte
}

// Omission names an item left out of the bundle and why.
type Omission struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// BundleContents is everything needed to build one bundle for one credential version.
type BundleContents struct {
	BundleID    string
	TenantID    string
	Credential  string
	BankSlug    string
	Environment string
	Version     int
	Recipient   Recipient
	CreatedAt   time.Time
	Items       []BundleItem
	Omitted     []Omission
}

// ManifestItem describes one encrypted entry.
type ManifestItem struct {
	Path   string `json:"path"`
	Secret bool   `json:"secret"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// Manifest is the signed, plaintext table of contents of a bundle.
type Manifest struct {
	Format               string         `json:"format"`
	BundleID             string         `json:"bundleId"`
	TenantID             string         `json:"tenantId"`
	Credential           string         `json:"credential"`
	BankSlug             string         `json:"bankSlug"`
	Environment          string         `json:"environment"`
	Version              int            `json:"version"`
	Recipient            string         `json:"recipient"`
	RecipientFingerprint string         `json:"recipientFingerprint"`
	CreatedAt            time.Time      `json:"createdAt"`
	Items                []ManifestItem `json:"items"`
	Omitted              []Omission     `json:"omitted"`
}

// Opened is a fully decrypted bundle.
type Opened struct {
	Manifest Manifest
	Files    map[string][]byte
}

// BuildBundle encrypts public items, signs the manifest and writes the tar.
//
// Purpose: Export worker step; it never sees a secret in plaintext because secrets arrive already sealed.
// Inputs: ctx, c (contents; items sorted by path in the output), signer (Ed25519 bundle signer, local or KMS).
// Outputs: Bundle bytes, or ErrInvalidBundle / encryption / signing errors.
func BuildBundle(ctx context.Context, c BundleContents, signer Signer) ([]byte, error) {
	if err := validateContents(c); err != nil {
		return nil, err
	}
	items := slices.SortedFunc(slices.Values(c.Items), func(a, b BundleItem) int { return cmp.Compare(a.Path, b.Path) })
	m := Manifest{
		Format: BundleFormat, BundleID: c.BundleID, TenantID: c.TenantID, Credential: c.Credential,
		BankSlug: c.BankSlug, Environment: c.Environment, Version: c.Version,
		Recipient: c.Recipient.String(), RecipientFingerprint: c.Recipient.Fingerprint(),
		CreatedAt: c.CreatedAt.UTC(), Omitted: slices.Clone(c.Omitted), Items: make([]ManifestItem, 0, len(items)),
	}
	bodies := make([][]byte, 0, len(items))
	for _, it := range items {
		ct := it.Sealed
		if ct == nil {
			var err error
			if ct, err = Seal(c.Recipient, it.Plain); err != nil {
				return nil, err
			}
		}
		sum := sha256.Sum256(ct)
		m.Items = append(m.Items, ManifestItem{Path: it.Path, Secret: itemSecret[it.Path], SHA256: hex.EncodeToString(sum[:]), Size: len(ct)})
		bodies = append(bodies, ct)
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(ctx, manifest)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	entries := []struct {
		name string
		body []byte
	}{{"manifest.json", manifest}, {"manifest.sig", sig}}
	for i, it := range m.Items {
		entries = append(entries, struct {
			name string
			body []byte
		}{"items/" + it.Path + ".age", bodies[i]})
	}
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), ModTime: m.CreatedAt, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// validateContents enforces the closed path set and the sealed-versus-plain rule.
//
// Purpose: A secret must never reach BuildBundle in plaintext, and every path must be known and unique.
// Inputs: c (bundle contents).
// Outputs: nil, or ErrInvalidBundle naming the first violation.
func validateContents(c BundleContents) error {
	if c.Recipient.IsZero() || len(c.Items) == 0 {
		return fmt.Errorf("%w: recipient and at least one item are required", ErrInvalidBundle)
	}
	seen := map[string]bool{}
	for _, it := range c.Items {
		secret, known := itemSecret[it.Path]
		switch {
		case !known:
			return fmt.Errorf("%w: unknown path %q", ErrInvalidBundle, it.Path)
		case seen[it.Path]:
			return fmt.Errorf("%w: duplicate path %q", ErrInvalidBundle, it.Path)
		case (it.Sealed == nil) == (it.Plain == nil):
			return fmt.Errorf("%w: %q must be exactly one of sealed or plain", ErrInvalidBundle, it.Path)
		case secret && it.Sealed == nil:
			return fmt.Errorf("%w: secret %q must arrive sealed", ErrInvalidBundle, it.Path)
		}
		seen[it.Path] = true
	}
	return nil
}

// ReadManifest verifies the signature and returns the manifest without decrypting anything.
//
// Purpose: Lets the vault and the CLI list a bundle's contents before custodians unlock the Recovery Key.
// Inputs: r (bundle bytes), verifier (Ed25519 bundle signing public key).
// Outputs: Manifest, ErrBundleSignature, or ErrBundleIntegrity.
func ReadManifest(r io.Reader, verifier ed25519.PublicKey) (Manifest, error) {
	m, _, err := readBundle(r, verifier)
	return m, err
}

// OpenBundle verifies, checks every digest and decrypts every item with the Recovery Key.
//
// Purpose: The offline/CLI opening path; the browser vault implements the same steps.
// Inputs: r (bundle bytes), id (Recovery Key identity), verifier (Ed25519 public key).
// Outputs: Opened (manifest and files by path), or a signature, integrity or ErrWrongRecoveryKey error.
func OpenBundle(r io.Reader, id age.Identity, verifier ed25519.PublicKey) (Opened, error) {
	m, entries, err := readBundle(r, verifier)
	if err != nil {
		return Opened{}, err
	}
	files := make(map[string][]byte, len(m.Items))
	for _, it := range m.Items {
		pt, err := OpenItem(id, entries["items/"+it.Path+".age"])
		if err != nil {
			return Opened{}, err
		}
		files[it.Path] = pt
	}
	return Opened{Manifest: m, Files: files}, nil
}

// readBundle parses the tar, verifies the manifest signature and every item digest.
//
// Purpose: Shared fail-closed reader for ReadManifest and OpenBundle.
// Inputs: r (bundle bytes), verifier.
// Outputs: Manifest and raw entries by name, or ErrBundleSignature / ErrBundleIntegrity.
func readBundle(r io.Reader, verifier ed25519.PublicKey) (Manifest, map[string][]byte, error) {
	entries := map[string][]byte{}
	tr := tar.NewReader(io.LimitReader(r, 16<<20))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("%w: %w", ErrBundleIntegrity, err)
		}
		body, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("%w: %w", ErrBundleIntegrity, err)
		}
		entries[h.Name] = body
	}
	raw, sig := entries["manifest.json"], entries["manifest.sig"]
	if raw == nil || sig == nil {
		return Manifest{}, nil, fmt.Errorf("%w: manifest missing", ErrBundleIntegrity)
	}
	if len(verifier) != ed25519.PublicKeySize || !ed25519.Verify(verifier, raw, sig) {
		return Manifest{}, nil, ErrBundleSignature
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Format != BundleFormat {
		return Manifest{}, nil, fmt.Errorf("%w: unsupported manifest", ErrBundleIntegrity)
	}
	want := map[string]bool{"manifest.json": true, "manifest.sig": true}
	for _, it := range m.Items {
		name := "items/" + it.Path + ".age"
		sum := sha256.Sum256(entries[name])
		if _, known := itemSecret[it.Path]; !known || entries[name] == nil || hex.EncodeToString(sum[:]) != it.SHA256 {
			return Manifest{}, nil, fmt.Errorf("%w: %s", ErrBundleIntegrity, it.Path)
		}
		want[name] = true
	}
	if extra := slices.DeleteFunc(slices.Collect(maps.Keys(entries)), func(n string) bool { return want[n] }); len(extra) > 0 {
		return Manifest{}, nil, fmt.Errorf("%w: unexpected entries %v", ErrBundleIntegrity, extra)
	}
	return m, entries, nil
}
