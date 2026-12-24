package preset

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/snapd-cloud/snapd/pkg/canonical"
)

var (
	slugPattern    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z]+(?:[._-][0-9A-Za-z]+)*$`)

	validSourceTypes = []string{
		SourcePDFDocumentation,
		SourceWebDocumentation,
		SourceGitHubRepository,
		SourceOfficialSandboxUAT,
	}
	validStatuses = []string{
		StatusSnapdVerified,
		StatusCommunityContributed,
		StatusWorkspaceCustom,
		StatusDraft,
		StatusDeprecated,
	}
	validTopologies = []string{
		TopologyMutual2Way,
		TopologyOutboundOnly,
		TopologyInboundOnly,
	}
	validAlgorithms = []string{
		AlgorithmRSASHA256PKCS1V15,
		AlgorithmHMACSHA512,
	}
	validSlashPolicies = []string{
		canonical.TrailingSlashPreserveVerbatim,
		canonical.TrailingSlashRequire,
		canonical.TrailingSlashStrip,
	}
	validQueryPolicies = []string{
		canonical.QueryOrderPreserveWire,
		canonical.QueryOrderSortKeys,
	}
	validBodyModes = []string{
		canonical.BodyModeJSONCompactUTF8,
		canonical.BodyModeRawBytesUnminified,
		canonical.BodyModeJSONRFC8785JCS,
	}
	validEmptyRules = []string{
		canonical.EmptyBodyEmptyStringLiteral,
		canonical.EmptyBodySHA256EmptyBytes,
		canonical.EmptyBodySHA256EmptyObject,
	}
	validDigestEncodings = []string{
		canonical.DigestEncodingHexLower,
		canonical.DigestEncodingHexUpper,
	}
)

// Validate enforces strict schema, metadata, provenance, wire rule, leg, and vector invariants on a BankPreset.
//
// Purpose: Rejects incomplete, ambiguous, or unsafe bank preset contributions before persistence or runtime compilation.
// Inputs: p (BankPreset to validate).
// Outputs: nil if completely valid, or a descriptive wrapped ErrInvalidPreset error.
func Validate(p BankPreset) error {
	if p.APIVersion != APIVersionV1 {
		return fmt.Errorf("%w: apiVersion must be %q, got %q", ErrInvalidPreset, APIVersionV1, p.APIVersion)
	}
	if p.Kind != KindBankPreset {
		return fmt.Errorf("%w: kind must be %q, got %q", ErrInvalidPreset, KindBankPreset, p.Kind)
	}
	if err := validateMetadata(p.Metadata); err != nil {
		return err
	}
	if err := validateWireRules(p.WireRules); err != nil {
		return err
	}
	if err := validateLegs(p.Metadata.Topology, p.Legs); err != nil {
		return err
	}
	return validateVectorCoverage(p)
}

// validateMetadata checks bankName, slug, paymentMethod, version, description, status, timestamps, and source info.
//
// Purpose: Guarantees every contributed preset carries rich provenance (PDF/Web/GitHub/UAT) and version metadata.
// Inputs: m (PresetMetadata).
// Outputs: nil if valid, or wrapped ErrInvalidPreset.
func validateMetadata(m PresetMetadata) error {
	if strings.TrimSpace(m.BankName) == "" {
		return fmt.Errorf("%w: metadata.bankName is required", ErrInvalidPreset)
	}
	if !slugPattern.MatchString(m.Slug) {
		return fmt.Errorf("%w: metadata.slug %q must be lowercase kebab-case", ErrInvalidPreset, m.Slug)
	}
	if !slugPattern.MatchString(m.PaymentMethod) {
		return fmt.Errorf("%w: metadata.paymentMethod %q must be lowercase kebab-case", ErrInvalidPreset, m.PaymentMethod)
	}
	if !versionPattern.MatchString(m.Version) {
		return fmt.Errorf("%w: metadata.version %q is invalid", ErrInvalidPreset, m.Version)
	}
	if strings.TrimSpace(m.Description) == "" {
		return fmt.Errorf("%w: metadata.description is required", ErrInvalidPreset)
	}
	if !slices.Contains(validStatuses, m.Status) {
		return fmt.Errorf("%w: metadata.status %q must be one of %v", ErrInvalidPreset, m.Status, validStatuses)
	}
	if _, err := time.Parse(time.RFC3339, m.LastChanged); err != nil {
		return fmt.Errorf("%w: metadata.lastChanged %q must be RFC3339 UTC", ErrInvalidPreset, m.LastChanged)
	}
	if strings.TrimSpace(m.LatestChanges) == "" {
		return fmt.Errorf("%w: metadata.latestChanges is required", ErrInvalidPreset)
	}
	if !slices.Contains(validTopologies, m.Topology) {
		return fmt.Errorf("%w: metadata.topology %q must be one of %v", ErrInvalidPreset, m.Topology, validTopologies)
	}
	return validateSourceInfo(m.Source)
}

// validateSourceInfo verifies source provenance type and requires an https:// URL for web docs and GitHub repos.
//
// Purpose: Distinguishes PDF documentation, web developer portals, GitHub repos, and sandbox UAT cleanly.
// Inputs: src (SourceInfo).
// Outputs: nil if valid, or wrapped ErrInvalidPreset.
func validateSourceInfo(src SourceInfo) error {
	if !slices.Contains(validSourceTypes, src.Type) {
		return fmt.Errorf("%w: metadata.source.type %q must be one of %v", ErrInvalidPreset, src.Type, validSourceTypes)
	}
	if strings.TrimSpace(src.Title) == "" {
		return fmt.Errorf("%w: metadata.source.title is required", ErrInvalidPreset)
	}
	if src.Type == SourceWebDocumentation || src.Type == SourceGitHubRepository {
		parsed, err := url.Parse(strings.TrimSpace(src.URL))
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("%w: metadata.source.url must be a valid https:// URL when source.type is %q", ErrInvalidPreset, src.Type)
		}
	}
	return nil
}

// validateWireRules checks header names, URL slash/query canonicalization, body digest modes, and secret byte lengths.
//
// Purpose: Prevents unsafe or undefined canonicalization settings in preset definitions.
// Inputs: w (WireRules).
// Outputs: nil if valid, or wrapped ErrInvalidPreset.
func validateWireRules(w WireRules) error {
	if strings.TrimSpace(w.Headers.B2BClientKey) == "" ||
		strings.TrimSpace(w.Headers.ServicePartnerID) == "" ||
		strings.TrimSpace(w.Headers.Timestamp) == "" ||
		strings.TrimSpace(w.Headers.Signature) == "" {
		return fmt.Errorf("%w: wireRules.headers core header names must not be empty", ErrInvalidPreset)
	}
	if !slices.Contains(validSlashPolicies, w.URLCanonicalization.TrailingSlash) {
		return fmt.Errorf("%w: unsupported trailingSlash %q", ErrInvalidPreset, w.URLCanonicalization.TrailingSlash)
	}
	if !slices.Contains(validQueryPolicies, w.URLCanonicalization.QueryOrder) {
		return fmt.Errorf("%w: unsupported queryOrder %q", ErrInvalidPreset, w.URLCanonicalization.QueryOrder)
	}
	if !slices.Contains(validBodyModes, w.BodyCanonicalization.Mode) {
		return fmt.Errorf("%w: unsupported bodyCanonicalization.mode %q", ErrInvalidPreset, w.BodyCanonicalization.Mode)
	}
	if !slices.Contains(validEmptyRules, w.BodyCanonicalization.EmptyBodyRule) {
		return fmt.Errorf("%w: unsupported emptyBodyRule %q", ErrInvalidPreset, w.BodyCanonicalization.EmptyBodyRule)
	}
	if !slices.Contains(validDigestEncodings, w.BodyCanonicalization.DigestEncoding) {
		return fmt.Errorf("%w: unsupported digestEncoding %q", ErrInvalidPreset, w.BodyCanonicalization.DigestEncoding)
	}
	if len(w.SecretPolicy.AllowedByteLengths) == 0 {
		return fmt.Errorf("%w: secretPolicy.allowedByteLengths must not be empty", ErrInvalidPreset)
	}
	for _, n := range w.SecretPolicy.AllowedByteLengths {
		if n < 16 || n > 256 {
			return fmt.Errorf("%w: secret byte length %d outside [16, 256]", ErrInvalidPreset, n)
		}
	}
	return nil
}

// validateLegs checks that required handshake legs exist for the chosen topology and use allowlisted tokens/paths.
//
// Purpose: Ensures every configured SNAP leg uses approved algorithms, valid relative paths, and non-script segments.
// Inputs: topology (preset topology enum), legs (PresetLegs).
// Outputs: nil if valid, or wrapped ErrInvalidPreset.
func validateLegs(topology string, legs PresetLegs) error {
	if (topology == TopologyMutual2Way || topology == TopologyOutboundOnly) &&
		(legs.OutboundB2BToken == nil && legs.OutboundService == nil) {
		return fmt.Errorf("%w: topology %s requires at least one outbound leg", ErrInvalidPreset, topology)
	}
	if (topology == TopologyMutual2Way || topology == TopologyInboundOnly) &&
		(legs.InboundB2BToken == nil && legs.InboundCallback == nil) {
		return fmt.Errorf("%w: topology %s requires at least one inbound leg", ErrInvalidPreset, topology)
	}

	named := []struct {
		name string
		leg  *LegSpec
	}{
		{LegOutboundB2BToken, legs.OutboundB2BToken},
		{LegOutboundService, legs.OutboundService},
		{LegInboundB2BToken, legs.InboundB2BToken},
		{LegInboundCallback, legs.InboundCallback},
	}

	for _, entry := range named {
		if entry.leg == nil {
			continue
		}
		if err := validateSingleLeg(entry.name, entry.leg); err != nil {
			return err
		}
	}
	return nil
}

// validateSingleLeg validates a single LegSpec's algorithm, route list, and declarative StringToSign tokens.
//
// Purpose: Rejects arbitrary scripts or malformed routes inside a SNAP handshake leg.
// Inputs: name (leg identifier), leg (*LegSpec).
// Outputs: nil if valid, or wrapped ErrInvalidPreset.
func validateSingleLeg(name string, leg *LegSpec) error {
	if !slices.Contains(validAlgorithms, leg.Algorithm) {
		return fmt.Errorf("%w: leg %s has unsupported algorithm %q", ErrInvalidPreset, name, leg.Algorithm)
	}
	if len(leg.Paths) == 0 {
		return fmt.Errorf("%w: leg %s must declare at least one allowlisted path", ErrInvalidPreset, name)
	}
	for _, route := range leg.Paths {
		method, path, ok := strings.Cut(strings.TrimSpace(route), " ")
		if !ok || method == "" || !strings.HasPrefix(path, "/") {
			return fmt.Errorf("%w: leg %s route %q must have format 'METHOD /relative/path'", ErrInvalidPreset, name, route)
		}
		// A pasted "https://host/path" or a path with a space matches no request, so signing would always be refused.
		if strings.Contains(path, "//") || strings.ContainsFunc(path, unicode.IsSpace) || slices.Contains(strings.Split(path, "/"), "..") {
			return fmt.Errorf("%w: leg %s route %q must be a path without a host, spaces, '//' or '..'", ErrInvalidPreset, name, route)
		}
	}
	if len(leg.StringToSign.Segments) == 0 {
		return fmt.Errorf("%w: leg %s stringToSign.segments must not be empty", ErrInvalidPreset, name)
	}
	allowedTokens := []string{
		canonical.SegmentClientKey,
		canonical.SegmentTimestamp,
		canonical.SegmentHTTPMethod,
		canonical.SegmentRelativeURL,
		canonical.SegmentAccessToken,
		canonical.SegmentBodyDigest,
	}
	for _, tok := range leg.StringToSign.Segments {
		if slices.Contains(allowedTokens, tok) {
			continue
		}
		if headerName, ok := strings.CutPrefix(tok, "HEADER:"); ok && headerName != "" {
			continue
		}
		return fmt.Errorf("%w: leg %s has disallowed stringToSign segment %q", ErrInvalidPreset, name, tok)
	}
	return nil
}

// validateVectorCoverage verifies that a preset bundles at least one positive and one negative golden test vector.
//
// Purpose: Enforces FR-23 so every community contribution is automatically regression-tested in CI.
// Inputs: p (BankPreset).
// Outputs: nil if >=1 positive and >=1 negative vectors are valid, or wrapped ErrInvalidPreset.
func validateVectorCoverage(p BankPreset) error {
	var hasPos, hasNeg bool
	for _, v := range p.BundledVectors {
		if strings.TrimSpace(v.Name) == "" || strings.TrimSpace(v.Signature) == "" {
			return fmt.Errorf("%w: bundled vector must have non-empty name and signature", ErrInvalidPreset)
		}
		if _, ok := p.LegByName(v.Leg); !ok {
			return fmt.Errorf("%w: vector %q references unconfigured leg %q", ErrInvalidPreset, v.Name, v.Leg)
		}
		if v.ExpectValid {
			hasPos = true
		} else {
			hasNeg = true
		}
	}
	if !hasPos || !hasNeg {
		return fmt.Errorf("%w: preset must include at least 1 positive and 1 negative bundledVectors", ErrInvalidPreset)
	}
	return nil
}
