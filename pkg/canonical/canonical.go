package canonical

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultMaxPayloadBytes is the 256 KiB default maximum raw HTTP body size permitted before hashing.
	DefaultMaxPayloadBytes = 256 * 1024

	// TrailingSlashPreserveVerbatim keeps trailing slashes exactly as received on the wire.
	TrailingSlashPreserveVerbatim = "preserve_verbatim"
	// TrailingSlashRequire rejects relative paths (other than "/") that lack a trailing slash.
	TrailingSlashRequire = "require"
	// TrailingSlashStrip removes trailing slashes on non-root paths.
	TrailingSlashStrip = "strip"

	// QueryOrderPreserveWire retains query parameters in exact wire byte order.
	QueryOrderPreserveWire = "preserve_wire_order"
	// QueryOrderSortKeys sorts query keys lexicographically and re-encodes them.
	QueryOrderSortKeys = "sort_keys"

	// BodyModeJSONCompactUTF8 removes JSON whitespace without reordering fields or mutating numbers.
	BodyModeJSONCompactUTF8 = "json_compact_utf8"
	// BodyModeRawBytesUnminified hashes the exact unminified raw UTF-8 body bytes.
	BodyModeRawBytesUnminified = "raw_bytes_unminified"
	// BodyModeJSONRFC8785JCS canonicalizes JSON using RFC 8785 JSON Canonicalization Scheme.
	BodyModeJSONRFC8785JCS = "json_rfc8785_jcs"

	// EmptyBodyEmptyStringLiteral represents an empty body as an empty string "" in StringToSign.
	EmptyBodyEmptyStringLiteral = "empty_string_literal"
	// EmptyBodySHA256EmptyBytes hashes zero bytes (e3b0c442...) when the HTTP body is empty.
	EmptyBodySHA256EmptyBytes = "sha256_empty_bytes"
	// EmptyBodySHA256EmptyObject hashes "{}" (44136fa3...) when the HTTP body is empty.
	EmptyBodySHA256EmptyObject = "sha256_empty_json_object"

	// DigestEncodingHexLower formats body SHA-256 digests as 64 lowercase hexadecimal characters.
	DigestEncodingHexLower = "hex_lower"
	// DigestEncodingHexUpper formats body SHA-256 digests as 64 uppercase hexadecimal characters.
	DigestEncodingHexUpper = "hex_upper"

	// SegmentClientKey injects the X-CLIENT-KEY value into StringToSign.
	SegmentClientKey = "CLIENT_KEY"
	// SegmentTimestamp injects the verbatim X-TIMESTAMP header into StringToSign.
	SegmentTimestamp = "TIMESTAMP"
	// SegmentHTTPMethod injects the normalized uppercase HTTP method into StringToSign.
	SegmentHTTPMethod = "HTTP_METHOD"
	// SegmentRelativeURL injects the canonicalized relative URL (preserving trailing '/') into StringToSign.
	SegmentRelativeURL = "RELATIVE_URL"
	// SegmentAccessToken injects the OAuth access token (with "Bearer " stripped if configured) into StringToSign.
	SegmentAccessToken = "ACCESS_TOKEN"
	// SegmentBodyDigest injects the body SHA-256 hex digest into StringToSign.
	SegmentBodyDigest = "BODY_DIGEST"
)

var (
	// ErrInvalidRelativeURL indicates a malformed, host-qualified, or traversal-containing relative URL.
	ErrInvalidRelativeURL = errors.New("canonical: invalid relative url")
	// ErrTrailingSlashRequired indicates a partner profile requires a trailing '/' that was omitted.
	ErrTrailingSlashRequired = errors.New("canonical: trailing slash '/' is required by profile")
	// ErrPayloadTooLarge indicates the raw request body exceeded the allowed size limit.
	ErrPayloadTooLarge = errors.New("canonical: payload exceeds maximum allowed byte size")
	// ErrInvalidJSONBody indicates invalid JSON syntax, invalid UTF-8, or duplicate object keys.
	ErrInvalidJSONBody = errors.New("canonical: invalid json body")
	// ErrInvalidTimestamp indicates X-TIMESTAMP is missing or not valid ISO-8601 with timezone offset.
	ErrInvalidTimestamp = errors.New("canonical: invalid iso-8601 timestamp")
	// ErrTimestampOutOfWindow indicates X-TIMESTAMP exceeded the configured anti-replay window.
	ErrTimestampOutOfWindow = errors.New("canonical: timestamp outside anti-replay window")
	// ErrInvalidSegment indicates an unsupported or missing StringToSign segment value.
	ErrInvalidSegment = errors.New("canonical: invalid or missing string-to-sign segment")
)

// URLRule defines declarative URL path and query canonicalization behavior without path.Clean().
type URLRule struct {
	TrailingSlash string `yaml:"trailingSlash" json:"trailingSlash"`
	QueryOrder    string `yaml:"queryOrder" json:"queryOrder"`
}

// BodyRule defines declarative HTTP body canonicalization and SHA-256 digest formatting rules.
type BodyRule struct {
	Mode            string `yaml:"mode" json:"mode"`
	EmptyBodyRule   string `yaml:"emptyBodyRule" json:"emptyBodyRule"`
	DigestEncoding  string `yaml:"digestEncoding" json:"digestEncoding"`
	MaxPayloadBytes int    `yaml:"maxPayloadBytes,omitempty" json:"maxPayloadBytes,omitzero"`
}

// StringToSignRule defines the declarative token order, prefix, and delimiter for SNAP StringToSign assembly.
type StringToSignRule struct {
	Prefix    string   `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	Delimiter string   `yaml:"delimiter" json:"delimiter"`
	Segments  []string `yaml:"segments" json:"segments"`
}

// Spec groups all declarative canonicalization rules needed to construct a SNAP BI StringToSign.
type Spec struct {
	URL               URLRule          `yaml:"url" json:"url"`
	Body              BodyRule         `yaml:"body" json:"body"`
	StringToSign      StringToSignRule `yaml:"stringToSign" json:"stringToSign"`
	StripBearerPrefix bool             `yaml:"stripBearerPrefix" json:"stripBearerPrefix"`
}

// Input holds the per-request runtime values fed into the SNAP BI canonicalizer.
type Input struct {
	Method      string
	RelativeURL string
	AccessToken string
	ClientKey   string
	Timestamp   string
	Body        []byte
	Headers     map[string]string
}

// CanonicalizeRelativeURL validates and canonicalizes a SNAP BI relative path and query string without path.Clean().
//
// Purpose: Preserves mandatory trailing slashes ('/') verbatim while blocking '../' path traversal and host injection.
// Inputs: rawURL (wire relative path + optional '?query'), rule (URLRule specifying trailing slash & query order policies).
// Outputs: Canonical relative URL string, or ErrInvalidRelativeURL / ErrTrailingSlashRequired on violation.
func CanonicalizeRelativeURL(rawURL string, rule URLRule) (string, error) {
	if rawURL == "" || !strings.HasPrefix(rawURL, "/") || strings.HasPrefix(rawURL, "//") {
		return "", fmt.Errorf("%w: must start with a single '/'", ErrInvalidRelativeURL)
	}
	if strings.ContainsAny(rawURL, " \t\r\n#\\") {
		return "", fmt.Errorf("%w: contains forbidden whitespace, backslash, or fragment", ErrInvalidRelativeURL)
	}

	rawPath, rawQuery, hasQuery := strings.Cut(rawURL, "?")
	if err := checkPathTraversal(rawPath); err != nil {
		return "", err
	}

	slashMode := cmp.Or(rule.TrailingSlash, TrailingSlashPreserveVerbatim)
	switch slashMode {
	case TrailingSlashPreserveVerbatim:
		// Keep rawPath exactly as sent on wire.
	case TrailingSlashRequire:
		if rawPath != "/" && !strings.HasSuffix(rawPath, "/") {
			return "", ErrTrailingSlashRequired
		}
	case TrailingSlashStrip:
		if len(rawPath) > 1 {
			// Double leading slashes were rejected above, so a non-root path stays nonempty.
			rawPath = strings.TrimRight(rawPath, "/")
		}
	default:
		return "", fmt.Errorf("%w: unsupported trailing slash policy %q", ErrInvalidRelativeURL, slashMode)
	}

	if !hasQuery {
		return rawPath, nil
	}

	queryMode := cmp.Or(rule.QueryOrder, QueryOrderPreserveWire)
	switch queryMode {
	case QueryOrderPreserveWire:
		if rawQuery == "" {
			return rawPath, nil
		}
		return rawPath + "?" + rawQuery, nil
	case QueryOrderSortKeys:
		vals, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", fmt.Errorf("%w: invalid query string: %w", ErrInvalidRelativeURL, err)
		}
		encoded := vals.Encode()
		if encoded == "" {
			return rawPath, nil
		}
		return rawPath + "?" + encoded, nil
	default:
		return "", fmt.Errorf("%w: unsupported query order policy %q", ErrInvalidRelativeURL, queryMode)
	}
}

// checkPathTraversal inspects raw and percent-decoded path segments to forbid '.' or '..' traversal.
//
// Purpose: Prevents path-traversal authorization bypasses without calling path.Clean() (which strips trailing '/').
// Inputs: rawPath (URL path portion before '?').
// Outputs: nil if clean, or ErrInvalidRelativeURL if any raw or decoded segment is '.' or '..'.
func checkPathTraversal(rawPath string) error {
	for seg := range strings.SplitSeq(rawPath, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot segment %q not permitted", ErrInvalidRelativeURL, seg)
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return fmt.Errorf("%w: invalid percent encoding in %q", ErrInvalidRelativeURL, seg)
		}
		if decoded == "." || decoded == ".." || strings.Contains(decoded, "/") || strings.Contains(decoded, "\\") {
			return fmt.Errorf("%w: encoded traversal in segment %q", ErrInvalidRelativeURL, seg)
		}
	}
	return nil
}

// ComputeBodyDigest canonicalizes body bytes according to rule and computes the hex-encoded SHA-256 digest.
//
// Purpose: Supports json_compact_utf8 (zero field/float mutation), raw_bytes_unminified, and RFC 8785 JCS modes.
// Inputs: body (raw HTTP request payload bytes), rule (BodyRule governing compaction, empty rule, and max size).
// Outputs: Formatted hex SHA-256 digest (or "" for empty_string_literal), or error on oversized/invalid JSON body.
func ComputeBodyDigest(body []byte, rule BodyRule) (string, error) {
	maxBytes := cmp.Or(rule.MaxPayloadBytes, DefaultMaxPayloadBytes)
	if len(body) > maxBytes {
		return "", fmt.Errorf("%w: %d bytes > %d max", ErrPayloadTooLarge, len(body), maxBytes)
	}

	encodingMode := cmp.Or(rule.DigestEncoding, DigestEncodingHexLower)
	if len(body) == 0 {
		emptyRule := cmp.Or(rule.EmptyBodyRule, EmptyBodySHA256EmptyBytes)
		switch emptyRule {
		case EmptyBodyEmptyStringLiteral:
			return "", nil
		case EmptyBodySHA256EmptyBytes:
			return formatSHA256(nil, encodingMode)
		case EmptyBodySHA256EmptyObject:
			return formatSHA256([]byte("{}"), encodingMode)
		default:
			return "", fmt.Errorf("%w: unsupported empty body rule %q", ErrInvalidJSONBody, emptyRule)
		}
	}

	bodyMode := cmp.Or(rule.Mode, BodyModeJSONCompactUTF8)
	var canonicalBytes []byte

	switch bodyMode {
	case BodyModeJSONCompactUTF8:
		val := jsontext.Value(slices.Clone(body))
		if err := val.Compact(
			jsontext.AllowDuplicateNames(false),
			jsontext.AllowInvalidUTF8(false),
		); err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidJSONBody, err)
		}
		canonicalBytes = []byte(val)
	case BodyModeRawBytesUnminified:
		canonicalBytes = body
	case BodyModeJSONRFC8785JCS:
		val := jsontext.Value(slices.Clone(body))
		if err := val.Canonicalize(
			jsontext.AllowDuplicateNames(false),
			jsontext.AllowInvalidUTF8(false),
		); err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidJSONBody, err)
		}
		canonicalBytes = []byte(val)
	default:
		return "", fmt.Errorf("%w: unsupported body canonicalization mode %q", ErrInvalidJSONBody, bodyMode)
	}

	return formatSHA256(canonicalBytes, encodingMode)
}

// formatSHA256 hashes data with SHA-256 and formats it in lowercase or uppercase hex.
//
// Purpose: Internal helper applying partner-configured hexadecimal casing to SHA-256 body digests.
// Inputs: data (canonicalized payload bytes), encodingMode ("hex_lower" or "hex_upper").
// Outputs: 64-character hex string, or error if encodingMode is unrecognized.
func formatSHA256(data []byte, encodingMode string) (string, error) {
	sum := sha256.Sum256(data)
	hexDigest := hex.EncodeToString(sum[:])
	switch encodingMode {
	case DigestEncodingHexLower:
		return hexDigest, nil
	case DigestEncodingHexUpper:
		return strings.ToUpper(hexDigest), nil
	default:
		return "", fmt.Errorf("%w: unsupported digest encoding %q", ErrInvalidJSONBody, encodingMode)
	}
}

// BuildStringToSign computes the body digest (if required) and assembles the canonical SNAP StringToSign bytes.
//
// Purpose: Constructs deterministic 4-leg SNAP BI canonical strings from declarative preset rules without scripts.
// Inputs: spec (Spec defining URL, body, and StringToSign tokens), in (Input request attributes).
// Outputs: (StringToSign UTF-8 []byte, computed bodyDigest string, error).
func BuildStringToSign(spec Spec, in Input) ([]byte, string, error) {
	var bodyDigest string
	if slices.Contains(spec.StringToSign.Segments, SegmentBodyDigest) {
		var err error
		bodyDigest, err = ComputeBodyDigest(in.Body, spec.Body)
		if err != nil {
			return nil, "", err
		}
	}
	sts, err := BuildStringToSignWithDigest(spec, in, bodyDigest)
	if err != nil {
		return nil, "", err
	}
	return sts, bodyDigest, nil
}

// BuildStringToSignWithDigest assembles the canonical SNAP StringToSign using an already-computed body digest.
//
// Purpose: Enables both standard runtime signing and golden vector verification when body digests are pre-supplied.
// Inputs: spec (Spec rules), in (Input request attributes), bodyDigest (hex digest string).
// Outputs: Canonical StringToSign UTF-8 []byte, or error if any segment is invalid or missing.
func BuildStringToSignWithDigest(spec Spec, in Input, bodyDigest string) ([]byte, error) {
	if len(spec.StringToSign.Segments) == 0 {
		return nil, fmt.Errorf("%w: segments list must not be empty", ErrInvalidSegment)
	}

	parts := make([]string, 0, len(spec.StringToSign.Segments))
	for _, seg := range spec.StringToSign.Segments {
		val, err := resolveSegment(seg, spec, in, bodyDigest)
		if err != nil {
			return nil, err
		}
		parts = append(parts, val)
	}

	assembled := spec.StringToSign.Prefix + strings.Join(parts, spec.StringToSign.Delimiter)
	return []byte(assembled), nil
}

// resolveSegment extracts and normalizes a single allowlisted token segment for StringToSign construction.
//
// Purpose: Evaluates declarative tokens (CLIENT_KEY, HTTP_METHOD, RELATIVE_URL, ACCESS_TOKEN, BODY_DIGEST, TIMESTAMP, HEADER:*).
// Inputs: seg (token name), spec (Spec rules), in (Input data), bodyDigest (computed body SHA-256 hex).
// Outputs: Resolved string segment value, or error if missing/disallowed.
func resolveSegment(seg string, spec Spec, in Input, bodyDigest string) (string, error) {
	switch seg {
	case SegmentClientKey:
		if strings.TrimSpace(in.ClientKey) == "" {
			return "", fmt.Errorf("%w: CLIENT_KEY is empty", ErrInvalidSegment)
		}
		return strings.TrimSpace(in.ClientKey), nil
	case SegmentTimestamp:
		if strings.TrimSpace(in.Timestamp) == "" {
			return "", fmt.Errorf("%w: TIMESTAMP is empty", ErrInvalidSegment)
		}
		return strings.TrimSpace(in.Timestamp), nil
	case SegmentHTTPMethod:
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			return "", fmt.Errorf("%w: HTTP_METHOD is empty", ErrInvalidSegment)
		}
		return method, nil
	case SegmentRelativeURL:
		return CanonicalizeRelativeURL(in.RelativeURL, spec.URL)
	case SegmentAccessToken:
		tok := strings.TrimSpace(in.AccessToken)
		if spec.StripBearerPrefix {
			if stripped, ok := strings.CutPrefix(tok, "Bearer "); ok {
				tok = strings.TrimSpace(stripped)
			} else if strippedLower, okLower := strings.CutPrefix(tok, "bearer "); okLower {
				tok = strings.TrimSpace(strippedLower)
			}
		}
		if tok == "" {
			return "", fmt.Errorf("%w: ACCESS_TOKEN is empty", ErrInvalidSegment)
		}
		return tok, nil
	case SegmentBodyDigest:
		return bodyDigest, nil
	default:
		if headerName, ok := strings.CutPrefix(seg, "HEADER:"); ok && headerName != "" {
			if val, found := lookupHeaderCaseInsensitive(in.Headers, headerName); found && strings.TrimSpace(val) != "" {
				return strings.TrimSpace(val), nil
			}
			return "", fmt.Errorf("%w: required custom header %q is missing", ErrInvalidSegment, headerName)
		}
		return "", fmt.Errorf("%w: unsupported segment token %q", ErrInvalidSegment, seg)
	}
}

// lookupHeaderCaseInsensitive looks up a header key in a map ignoring ASCII letter casing.
//
// Purpose: Matches HTTP header names normalized differently across proxies and callers.
// Inputs: headers (map[string]string), target (header name to search).
// Outputs: (value, true) if found, or ("", false) otherwise.
func lookupHeaderCaseInsensitive(headers map[string]string, target string) (string, bool) {
	for k, v := range headers {
		if strings.EqualFold(k, target) {
			return v, true
		}
	}
	return "", false
}

// ParseAndValidateTimestamp parses an ISO-8601 SNAP X-TIMESTAMP string and enforces an optional anti-replay skew window.
//
// Purpose: Rejects malformed timestamps and stale/future replay requests while keeping the caller's exact string untouched.
// Inputs: raw (X-TIMESTAMP header string), now (reference UTC/local time), maxSkew (maximum allowed +/- drift; <=0 skips skew check).
// Outputs: Parsed time.Time, or ErrInvalidTimestamp / ErrTimestampOutOfWindow.
func ParseAndValidateTimestamp(raw string, now time.Time, maxSkew time.Duration) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, ErrInvalidTimestamp
	}

	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %q", ErrInvalidTimestamp, trimmed)
	}

	if maxSkew > 0 && !now.IsZero() {
		diff := now.Sub(parsed)
		if diff < 0 {
			diff = -diff
		}
		if diff > maxSkew {
			return time.Time{}, fmt.Errorf("%w: drift %s exceeds +/-%s", ErrTimestampOutOfWindow, diff.Round(time.Second), maxSkew)
		}
	}
	return parsed, nil
}
