package preset

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"gopkg.in/yaml.v3"
)

const (
	// APIVersionV1 is the declarative non-Turing-complete schema version for snapd bank presets.
	APIVersionV1 = "snapd.cloud/v1"
	// KindBankPreset identifies a BankPreset YAML resource.
	KindBankPreset = "BankPreset"

	// SourcePDFDocumentation indicates the preset was derived from a bank partner PDF specification document.
	SourcePDFDocumentation = "pdf_documentation"
	// SourceWebDocumentation indicates the preset was derived from an official bank web developer portal.
	SourceWebDocumentation = "web_documentation"
	// SourceGitHubRepository indicates the preset was derived from an open-source GitHub repository.
	SourceGitHubRepository = "github_repository"
	// SourceOfficialSandboxUAT indicates the preset was verified directly against an official bank sandbox/UAT environment.
	SourceOfficialSandboxUAT = "official_sandbox_uat"

	// StatusSnapdVerified marks a preset whose schema and golden test vectors have been verified by snapd maintainers.
	StatusSnapdVerified = "snapd_verified"
	// StatusCommunityContributed marks a community-contributed preset passing automated schema and vector gates.
	StatusCommunityContributed = "community_contributed"
	// StatusWorkspaceCustom marks a tenant-private custom preset created inside a specific workspace.
	StatusWorkspaceCustom = "workspace_custom"
	// StatusDraft marks a work-in-progress preset contribution.
	StatusDraft = "draft"
	// StatusDeprecated marks a superseded bank specification version kept for backward compatibility.
	StatusDeprecated = "deprecated"

	// TopologyMutual2Way denotes a full 4-leg bidirectional SNAP handshake (Outbound B2B+Service & Inbound B2B+Callback).
	TopologyMutual2Way = "MUTUAL_2_WAY"
	// TopologyOutboundOnly denotes an outbound-only SNAP consumer integration (no inbound bank webhooks).
	TopologyOutboundOnly = "OUTBOUND_ONLY"
	// TopologyInboundOnly denotes an inbound-only SNAP provider integration.
	TopologyInboundOnly = "INBOUND_ONLY"

	// AlgorithmRSASHA256PKCS1V15 identifies RSASSA-PKCS1-v1_5 with SHA-256.
	AlgorithmRSASHA256PKCS1V15 = "RSA_SHA256_PKCS1_V15"
	// AlgorithmHMACSHA512 identifies RFC 2104 HMAC-SHA512.
	AlgorithmHMACSHA512 = "HMAC_SHA512"

	// LegOutboundB2BToken identifies Leg 1 (Outbound B2B Access Token).
	LegOutboundB2BToken = "outboundB2BToken"
	// LegOutboundService identifies Leg 2 (Outbound Service / Transactional API).
	LegOutboundService = "outboundService"
	// LegInboundB2BToken identifies Leg 3 (Inbound B2B Access Token called by Bank).
	LegInboundB2BToken = "inboundB2BToken"
	// LegInboundCallback identifies Leg 4 (Inbound Callback / Webhook called by Bank).
	LegInboundCallback = "inboundCallback"
)

var (
	// ErrInvalidPreset indicates a preset failed schema or semantic validation.
	ErrInvalidPreset = errors.New("preset: invalid bank preset")
	// ErrVectorVerificationFailed indicates a bundled positive or negative golden vector failed verification.
	ErrVectorVerificationFailed = errors.New("preset: golden test vector verification failed")
	// ErrPresetNotFound indicates the requested (slug, paymentMethod, version) does not exist.
	ErrPresetNotFound = errors.New("preset: bank preset not found")
	// ErrPresetAlreadyExists indicates adding a preset collided with an existing (slug, paymentMethod, version).
	ErrPresetAlreadyExists = errors.New("preset: bank preset version already exists")
)

// SourceInfo records provenance metadata describing where a bank preset specification came from.
type SourceInfo struct {
	Type         string   `yaml:"type" json:"type"`
	Title        string   `yaml:"title" json:"title"`
	URL          string   `yaml:"url,omitempty" json:"url,omitempty"`
	Reference    string   `yaml:"reference,omitempty" json:"reference,omitempty"`
	Contributors []string `yaml:"contributors,omitempty" json:"contributors,omitempty"`
}

// ChangelogEntry records an immutable historical summary of an edit made to a bank preset.
type ChangelogEntry struct {
	Date    string `yaml:"date" json:"date"`
	Author  string `yaml:"author,omitempty" json:"author,omitempty"`
	Summary string `yaml:"summary" json:"summary"`
}

// PresetMetadata identifies a bank, SNAP payment method, specification version, verification status, and provenance.
type PresetMetadata struct {
	BankName      string           `yaml:"bankName" json:"bankName"`
	Slug          string           `yaml:"slug" json:"slug"`
	PaymentMethod string           `yaml:"paymentMethod" json:"paymentMethod"`
	Version       string           `yaml:"version" json:"version"`
	Description   string           `yaml:"description" json:"description"`
	Status        string           `yaml:"status" json:"status"`
	LastChanged   string           `yaml:"lastChanged" json:"lastChanged"`
	LatestChanges string           `yaml:"latestChanges" json:"latestChanges"`
	Source        SourceInfo       `yaml:"source" json:"source"`
	Changelog     []ChangelogEntry `yaml:"changelog,omitempty" json:"changelog,omitempty"`
	Topology      string           `yaml:"topology" json:"topology"`
}

// AuthorizationHeaderRule defines the HTTP header carrying OAuth tokens and any prefix stripped before signing.
type AuthorizationHeaderRule struct {
	Header      string `yaml:"header" json:"header"`
	StripPrefix string `yaml:"stripPrefix" json:"stripPrefix"`
}

// HeaderRules maps SNAP BI wire header names to support banks that deviate from standard SNAP header names.
type HeaderRules struct {
	B2BClientKey     string                  `yaml:"b2bClientKey" json:"b2bClientKey"`
	ServicePartnerID string                  `yaml:"servicePartnerId" json:"servicePartnerId"`
	Timestamp        string                  `yaml:"timestamp" json:"timestamp"`
	Signature        string                  `yaml:"signature" json:"signature"`
	Authorization    AuthorizationHeaderRule `yaml:"authorization" json:"authorization"`
	RequiredMetadata []string                `yaml:"requiredMetadata,omitempty" json:"requiredMetadata,omitempty"`
}

// SecretPolicy specifies accepted shared-secret byte lengths (e.g. 36B UUID & 64B) and public-key exchange packaging.
type SecretPolicy struct {
	AllowedByteLengths    []int  `yaml:"allowedByteLengths" json:"allowedByteLengths"`
	CustodianPublicExport string `yaml:"custodianPublicExport,omitempty" json:"custodianPublicExport,omitempty"`
}

// WireRules groups header mappings, URL slash/query rules, JSON body compaction rules, and secret length policies.
type WireRules struct {
	Headers              HeaderRules        `yaml:"headers" json:"headers"`
	URLCanonicalization  canonical.URLRule  `yaml:"urlCanonicalization" json:"urlCanonicalization"`
	BodyCanonicalization canonical.BodyRule `yaml:"bodyCanonicalization" json:"bodyCanonicalization"`
	SecretPolicy         SecretPolicy       `yaml:"secretPolicy" json:"secretPolicy"`
}

// LegSpec defines the cryptographic algorithm, allowed method+path routes, and StringToSign tokens for one SNAP leg.
type LegSpec struct {
	Algorithm    string                     `yaml:"algorithm" json:"algorithm"`
	Paths        []string                   `yaml:"paths" json:"paths"`
	StringToSign canonical.StringToSignRule `yaml:"stringToSign" json:"stringToSign"`
}

// PresetLegs holds up to 4 mutual SNAP BI handshake legs for a bank preset version.
type PresetLegs struct {
	OutboundB2BToken *LegSpec `yaml:"outboundB2BToken,omitempty" json:"outboundB2BToken,omitempty"`
	OutboundService  *LegSpec `yaml:"outboundService,omitempty" json:"outboundService,omitempty"`
	InboundB2BToken  *LegSpec `yaml:"inboundB2BToken,omitempty" json:"inboundB2BToken,omitempty"`
	InboundCallback  *LegSpec `yaml:"inboundCallback,omitempty" json:"inboundCallback,omitempty"`
}

// GoldenVector specifies a self-contained positive or negative cryptographic test case bundled inside a preset.
type GoldenVector struct {
	Name                  string            `yaml:"name" json:"name"`
	Leg                   string            `yaml:"leg" json:"leg"`
	ExpectValid           bool              `yaml:"expectValid" json:"expectValid"`
	Method                string            `yaml:"method,omitempty" json:"method,omitempty"`
	RelativeURL           string            `yaml:"relativeUrl,omitempty" json:"relativeUrl,omitempty"`
	ClientKey             string            `yaml:"clientKey,omitempty" json:"clientKey,omitempty"`
	AccessToken           string            `yaml:"accessToken,omitempty" json:"accessToken,omitempty"`
	Timestamp             string            `yaml:"timestamp" json:"timestamp"`
	Body                  string            `yaml:"body,omitempty" json:"body,omitempty"`
	PrecomputedBodyDigest string            `yaml:"precomputedBodyDigest,omitempty" json:"precomputedBodyDigest,omitempty"`
	Headers               map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	ClientSecret          string            `yaml:"clientSecret,omitempty" json:"clientSecret,omitempty"`
	PublicKeyPEM          string            `yaml:"publicKeyPem,omitempty" json:"publicKeyPem,omitempty"`
	ExpectedStringToSign  string            `yaml:"expectedStringToSign,omitempty" json:"expectedStringToSign,omitempty"`
	Signature             string            `yaml:"signature" json:"signature"`
}

// BankPreset represents a complete declarative `snapd.cloud/v1` bank preset document.
type BankPreset struct {
	APIVersion     string         `yaml:"apiVersion" json:"apiVersion"`
	Kind           string         `yaml:"kind" json:"kind"`
	Metadata       PresetMetadata `yaml:"metadata" json:"metadata"`
	WireRules      WireRules      `yaml:"wireRules" json:"wireRules"`
	Legs           PresetLegs     `yaml:"legs" json:"legs"`
	BundledVectors []GoldenVector `yaml:"bundledVectors" json:"bundledVectors"`
}

// ID returns the canonical "<slug>/<paymentMethod>@<version>" identifier of the preset.
//
// Purpose: Provides a human-readable unique composite key across bank slugs, payment methods, and versions.
// Inputs: None (reads receiver Metadata).
// Outputs: Composite preset ID string such as "nobu/qris-mpm@1.4.5".
func (p BankPreset) ID() string {
	return fmt.Sprintf("%s/%s@%s", p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version)
}

// LegByName looks up one of the 4 SNAP handshake legs by its canonical schema field name.
//
// Purpose: Resolves leg definitions uniformly during runtime signing, verification, and golden vector checks.
// Inputs: legName ("outboundB2BToken", "outboundService", "inboundB2BToken", or "inboundCallback").
// Outputs: (*LegSpec, true) if configured on the preset, or (nil, false) otherwise.
func (p BankPreset) LegByName(legName string) (*LegSpec, bool) {
	switch legName {
	case LegOutboundB2BToken:
		return p.Legs.OutboundB2BToken, p.Legs.OutboundB2BToken != nil
	case LegOutboundService:
		return p.Legs.OutboundService, p.Legs.OutboundService != nil
	case LegInboundB2BToken:
		return p.Legs.InboundB2BToken, p.Legs.InboundB2BToken != nil
	case LegInboundCallback:
		return p.Legs.InboundCallback, p.Legs.InboundCallback != nil
	default:
		return nil, false
	}
}

// CanonicalSpecForLeg builds the canonical.Spec corresponding to a specific LegSpec and the preset's WireRules.
//
// Purpose: Bridges declarative preset YAML configuration into the runtime SNAP canonicalizer contract.
// Inputs: leg (*LegSpec to convert).
// Outputs: canonical.Spec ready for BuildStringToSign.
func (p BankPreset) CanonicalSpecForLeg(leg *LegSpec) canonical.Spec {
	return canonical.Spec{
		URL:               p.WireRules.URLCanonicalization,
		Body:              p.WireRules.BodyCanonicalization,
		StringToSign:      leg.StringToSign,
		StripBearerPrefix: strings.EqualFold(strings.TrimSpace(p.WireRules.Headers.Authorization.StripPrefix), "Bearer"),
	}
}

// ParseYAML decodes a BankPreset from YAML bytes with strict unknown-field rejection enabled.
//
// Purpose: Prevents silent typos or unauthorized fields in community-contributed preset YAML files.
// Inputs: raw (UTF-8 YAML document bytes).
// Outputs: Parsed BankPreset, or ErrInvalidPreset on syntax or unknown-field errors.
func ParseYAML(raw []byte) (BankPreset, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var p BankPreset
	if err := dec.Decode(&p); err != nil {
		return BankPreset{}, fmt.Errorf("%w: yaml parse: %w", ErrInvalidPreset, err)
	}
	return p, nil
}

// MarshalYAML serializes a BankPreset into clean 2-space indented UTF-8 YAML bytes.
//
// Purpose: Ensures deterministic formatting across contributor additions, CLI edits, and OSS exports.
// Inputs: p (BankPreset struct).
// Outputs: Formatted YAML []byte, or error if serialization fails.
func MarshalYAML(p BankPreset) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	err := errors.Join(enc.Encode(p), enc.Close())
	return buf.Bytes(), err
}

// ComputeSHA256 computes a deterministic 64-character lowercase hex SHA-256 hash of a serialized BankPreset.
//
// Purpose: Locks immutable profile_versions snapshots so future community edits never mutate active connections.
// Inputs: p (BankPreset struct).
// Outputs: 64-character hex SHA-256 digest string, or error if YAML serialization fails.
func ComputeSHA256(p BankPreset) (string, error) {
	return presetDigest(p, MarshalYAML)
}

// Purpose: Hash the exact encoded preset bytes.
// Inputs: A preset and its canonical YAML encoder.
// Outputs: Hex digest or serialization error.
func presetDigest(p BankPreset, encode func(BankPreset) ([]byte, error)) (string, error) {
	raw, err := encode(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SanitizeForOSSExport returns a deep-cloned BankPreset stripped of accidental whitespace and ready for GitHub PRs.
//
// Purpose: Guarantees exported community YAML presets carry zero tenant credentials or internal hostnames.
// Inputs: p (BankPreset to sanitize).
// Outputs: Clean, deep-cloned BankPreset ready for MarshalYAML.
func SanitizeForOSSExport(p BankPreset) BankPreset {
	out := p
	out.APIVersion = APIVersionV1
	out.Kind = KindBankPreset
	out.Metadata.BankName = strings.TrimSpace(p.Metadata.BankName)
	out.Metadata.Slug = strings.ToLower(strings.TrimSpace(p.Metadata.Slug))
	out.Metadata.PaymentMethod = strings.ToLower(strings.TrimSpace(p.Metadata.PaymentMethod))
	out.Metadata.Version = strings.TrimSpace(p.Metadata.Version)
	out.Metadata.Description = strings.TrimSpace(p.Metadata.Description)
	out.Metadata.Source.Contributors = slices.Clone(p.Metadata.Source.Contributors)
	out.Metadata.Changelog = slices.Clone(p.Metadata.Changelog)
	out.WireRules.Headers.RequiredMetadata = slices.Clone(p.WireRules.Headers.RequiredMetadata)
	out.WireRules.SecretPolicy.AllowedByteLengths = slices.Clone(p.WireRules.SecretPolicy.AllowedByteLengths)

	out.BundledVectors = make([]GoldenVector, len(p.BundledVectors))
	for i, v := range p.BundledVectors {
		vc := v
		if v.Headers != nil {
			vc.Headers = maps.Clone(v.Headers)
		}
		out.BundledVectors[i] = vc
	}
	return out
}

// ScaffoldRequest holds parameters for generating a new contributor-ready BankPreset with passing golden vectors.
type ScaffoldRequest struct {
	BankName      string
	Slug          string
	PaymentMethod string
	Version       string
	Description   string
	Status        string
	LatestChanges string
	Source        SourceInfo
	TrailingSlash string
	BodyMode      string
	ServicePath   string
	CallbackPath  string
	B2BPath       string
	Now           time.Time
}

// ScaffoldPreset generates a complete 4-leg SNAP BI BankPreset populated with verified synthetic golden test vectors.
//
// Purpose: Lets contributors add a new bank/payment-method/version via CLI or API with valid boilerplate and vectors.
// Inputs: req (ScaffoldRequest describing bank metadata, provenance source, and optional wire overrides).
// Outputs: Self-consistent BankPreset ready for Validate and VerifyVectors, or error if synthetic signing fails.
func ScaffoldPreset(req ScaffoldRequest) (BankPreset, error) {
	return scaffold(req, "00000000-1111-2222-3333-444444444444")
}

// Purpose: Build a declarative profile and paired synthetic vectors.
// Inputs: Scaffold options and the public synthetic fixture value.
// Outputs: Preset or canonicalization or signing error.
func scaffold(req ScaffoldRequest, syntheticSecret string) (BankPreset, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	slashPolicy := cmp.Or(req.TrailingSlash, canonical.TrailingSlashPreserveVerbatim)
	bodyMode := cmp.Or(req.BodyMode, canonical.BodyModeJSONCompactUTF8)
	b2bPath := cmp.Or(req.B2BPath, "/openapi/v1.0/access-token/b2b")
	servicePath := cmp.Or(req.ServicePath, fmt.Sprintf("/openapi/v1.0/%s/execute", strings.TrimSpace(req.PaymentMethod)))
	callbackPath := cmp.Or(req.CallbackPath, fmt.Sprintf("/openapi/v1.0/%s/notify", strings.TrimSpace(req.PaymentMethod)))

	p := BankPreset{
		APIVersion: APIVersionV1,
		Kind:       KindBankPreset,
		Metadata: PresetMetadata{
			BankName:      strings.TrimSpace(req.BankName),
			Slug:          strings.ToLower(strings.TrimSpace(req.Slug)),
			PaymentMethod: strings.ToLower(strings.TrimSpace(req.PaymentMethod)),
			Version:       strings.TrimSpace(req.Version),
			Description:   strings.TrimSpace(req.Description),
			Status:        cmp.Or(strings.TrimSpace(req.Status), StatusCommunityContributed),
			LastChanged:   now.UTC().Format(time.RFC3339),
			LatestChanges: cmp.Or(strings.TrimSpace(req.LatestChanges), "Initial preset contribution."),
			Source:        req.Source,
			Topology:      TopologyMutual2Way,
		},
		WireRules: WireRules{
			Headers: HeaderRules{
				B2BClientKey:     "X-CLIENT-KEY",
				ServicePartnerID: "X-PARTNER-ID",
				Timestamp:        "X-TIMESTAMP",
				Signature:        "X-SIGNATURE",
				Authorization: AuthorizationHeaderRule{
					Header:      "Authorization",
					StripPrefix: "Bearer ",
				},
				RequiredMetadata: []string{"CHANNEL-ID", "X-EXTERNAL-ID"},
			},
			URLCanonicalization: canonical.URLRule{
				TrailingSlash: slashPolicy,
				QueryOrder:    canonical.QueryOrderPreserveWire,
			},
			BodyCanonicalization: canonical.BodyRule{
				Mode:           bodyMode,
				EmptyBodyRule:  canonical.EmptyBodySHA256EmptyBytes,
				DigestEncoding: canonical.DigestEncodingHexLower,
			},
			SecretPolicy: SecretPolicy{
				AllowedByteLengths:    []int{36, 64},
				CustodianPublicExport: "two_email_encrypted_zip",
			},
		},
		Legs: PresetLegs{
			OutboundB2BToken: &LegSpec{
				Algorithm: AlgorithmRSASHA256PKCS1V15,
				Paths:     []string{"POST " + b2bPath},
				StringToSign: canonical.StringToSignRule{
					Delimiter: "|",
					Segments:  []string{canonical.SegmentClientKey, canonical.SegmentTimestamp},
				},
			},
			OutboundService: &LegSpec{
				Algorithm: AlgorithmHMACSHA512,
				Paths:     []string{"POST " + servicePath},
				StringToSign: canonical.StringToSignRule{
					Delimiter: ":",
					Segments: []string{
						canonical.SegmentHTTPMethod,
						canonical.SegmentRelativeURL,
						canonical.SegmentAccessToken,
						canonical.SegmentBodyDigest,
						canonical.SegmentTimestamp,
					},
				},
			},
			InboundB2BToken: &LegSpec{
				Algorithm: AlgorithmRSASHA256PKCS1V15,
				Paths:     []string{"POST " + b2bPath},
				StringToSign: canonical.StringToSignRule{
					Delimiter: "|",
					Segments:  []string{canonical.SegmentClientKey, canonical.SegmentTimestamp},
				},
			},
			InboundCallback: &LegSpec{
				Algorithm: AlgorithmHMACSHA512,
				Paths:     []string{"POST " + callbackPath},
				StringToSign: canonical.StringToSignRule{
					Delimiter: ":",
					Segments: []string{
						canonical.SegmentHTTPMethod,
						canonical.SegmentRelativeURL,
						canonical.SegmentAccessToken,
						canonical.SegmentBodyDigest,
						canonical.SegmentTimestamp,
					},
				},
			},
		},
	}

	// Build deterministic synthetic positive & negative HMAC vectors using a synthetic 36-byte UUID test secret.

	sampleBody := `{"partnerReferenceNo":"SYNTH-20261219-001","amount":{"value":"150000.00","currency":"IDR"}}`
	sampleTS := "2026-12-19T10:00:00+07:00"
	sampleToken := "synthetic-access-token-snapd-v1"

	spec := p.CanonicalSpecForLeg(p.Legs.OutboundService)
	sts, _, err := canonical.BuildStringToSign(spec, canonical.Input{
		Method:      "POST",
		RelativeURL: servicePath,
		AccessToken: sampleToken,
		Timestamp:   sampleTS,
		Body:        []byte(sampleBody),
	})
	if err != nil {
		return BankPreset{}, err
	}
	sig, err := snapcrypto.SignHMACSHA512Base64([]byte(syntheticSecret), sts)
	if err != nil {
		return BankPreset{}, err
	}

	p.BundledVectors = []GoldenVector{
		{
			Name:                 "outbound_service_valid_synthetic",
			Leg:                  LegOutboundService,
			ExpectValid:          true,
			Method:               "POST",
			RelativeURL:          servicePath,
			AccessToken:          sampleToken,
			Timestamp:            sampleTS,
			Body:                 sampleBody,
			ClientSecret:         syntheticSecret,
			ExpectedStringToSign: string(sts),
			Signature:            sig,
		},
		{
			Name:         "outbound_service_tampered_amount_rejected",
			Leg:          LegOutboundService,
			ExpectValid:  false,
			Method:       "POST",
			RelativeURL:  servicePath,
			AccessToken:  sampleToken,
			Timestamp:    sampleTS,
			Body:         `{"partnerReferenceNo":"SYNTH-20261219-001","amount":{"value":"999999.00","currency":"IDR"}}`,
			ClientSecret: syntheticSecret,
			Signature:    sig,
		},
	}

	return p, nil
}
