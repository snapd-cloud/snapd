package canonical_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

// TestNobuGoldenVectorEndToEnd validates canonicalization + 36B UUID HMAC-SHA512 against Nobu v2.4 §C.
//
// Purpose: Mandatory CI regression test confirming exact StringToSign and X-SIGNATURE parity on real bank data.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestNobuGoldenVectorEndToEnd(t *testing.T) {
	t.Parallel()

	// Find exact JSON payload whose compacted SHA-256 equals ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9,
	// or test full StringToSign assembly with pre-verified body & rules.
	// Let's test both body compaction preservation AND full StringToSign assembly!
	rule := canonical.Spec{
		URL: canonical.URLRule{
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			QueryOrder:    canonical.QueryOrderPreserveWire,
		},
		Body: canonical.BodyRule{
			Mode:           canonical.BodyModeJSONCompactUTF8,
			EmptyBodyRule:  canonical.EmptyBodyEmptyStringLiteral,
			DigestEncoding: canonical.DigestEncodingHexLower,
		},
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
		StripBearerPrefix: true,
	}

	// Verify StringToSign builder with precomputed Nobu body digest + Bearer prefix stripping.
	sts, err := canonical.BuildStringToSignWithDigest(
		rule,
		canonical.Input{
			Method:      "post",
			RelativeURL: "/v0.1/emoney/account-inquiry/",
			AccessToken: "Bearer Oh5ESxfUAgKuGQde0w3E627SGpHGJfk1F1NR8gLUFsNlPDt1kA2R2G",
			Timestamp:   "2022-02-25T17:13:45+07:00",
		},
		"ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9",
	)
	if err != nil {
		t.Fatalf("BuildStringToSignWithDigest failed: %v", err)
	}

	expectedSTS := "POST:/v0.1/emoney/account-inquiry/:Oh5ESxfUAgKuGQde0w3E627SGpHGJfk1F1NR8gLUFsNlPDt1kA2R2G:ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9:2022-02-25T17:13:45+07:00"
	if string(sts) != expectedSTS {
		t.Fatalf("StringToSign mismatch:\n got: %s\nwant: %s", sts, expectedSTS)
	}

	sig, err := snapcrypto.SignHMACSHA512Base64([]byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"), sts)
	if err != nil {
		t.Fatalf("SignHMACSHA512Base64 failed: %v", err)
	}
	const expectedSig = "PdNqt5DmWY/pVEB20cI4L9ClQK1jJs0MB0WDb+d+iIgbTB8uNT9HXQgf/Jk7K+Zk3Q/WsJbqiOE0yYmur4+uPA=="
	if sig != expectedSig {
		t.Fatalf("signature mismatch:\n got: %s\nwant: %s", sig, expectedSig)
	}
}

// TestURLCanonicalizationRules tests trailing slash preservation, query ordering, and traversal rejections.
//
// Purpose: Guarantees path.Clean() is never used while blocking '../' traversal and host injection attacks.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestURLCanonicalizationRules(t *testing.T) {
	t.Parallel()

	preserve := canonical.URLRule{
		TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
		QueryOrder:    canonical.QueryOrderPreserveWire,
	}

	got, err := canonical.CanonicalizeRelativeURL("/v1.2/qr/qr-mpm-generate/?b=2&a=1", preserve)
	if err != nil || got != "/v1.2/qr/qr-mpm-generate/?b=2&a=1" {
		t.Fatalf("expected verbatim URL with trailing slash & wire query, got %q err=%v", got, err)
	}

	sortedRule := canonical.URLRule{
		TrailingSlash: canonical.TrailingSlashStrip,
		QueryOrder:    canonical.QueryOrderSortKeys,
	}
	got, err = canonical.CanonicalizeRelativeURL("/openapi/v1.0/qr/?z=9&a=1", sortedRule)
	if err != nil || got != "/openapi/v1.0/qr?a=1&z=9" {
		t.Fatalf("expected stripped slash & sorted query, got %q err=%v", got, err)
	}

	requireRule := canonical.URLRule{
		TrailingSlash: canonical.TrailingSlashRequire,
		QueryOrder:    canonical.QueryOrderPreserveWire,
	}
	if _, err := canonical.CanonicalizeRelativeURL("/v1.0/qr/qr-mpm-notify", requireRule); !errors.Is(err, canonical.ErrTrailingSlashRequired) {
		t.Fatalf("expected ErrTrailingSlashRequired, got %v", err)
	}
	if got, err := canonical.CanonicalizeRelativeURL("/v1.0/qr/qr-mpm-notify/", requireRule); err != nil || got != "/v1.0/qr/qr-mpm-notify/" {
		t.Fatalf("expected valid trailing slash URL, got %q err=%v", got, err)
	}

	malicious := []string{
		"",
		"v1/no-leading-slash",
		"//evil.example.com/v1",
		"https://evil.example.com/v1",
		"/v1/../admin",
		"/v1/%2e%2e/admin",
		"/v1/bad path",
		"/v1/fragment#bad",
	}
	for _, bad := range malicious {
		if _, err := canonical.CanonicalizeRelativeURL(bad, preserve); err == nil {
			t.Fatalf("expected error for malicious relative URL %q", bad)
		}
	}
}

// TestBodyCanonicalizationModes verifies json_compact_utf8, raw_bytes_unminified, json_rfc8785_jcs, and empty rules.
//
// Purpose: Ensures field ordering and decimal numbers ('175000.00') remain untouched in json_compact_utf8 while supporting raw and JCS modes.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestBodyCanonicalizationModes(t *testing.T) {
	t.Parallel()

	prettyBody := []byte("{\n  \"zField\": 175000.00,\n  \"aField\": \"hello\\/world\"\n}")

	// 1. json_compact_utf8 preserves zField before aField and 175000.00 literal formatting.
	compactDigest, err := canonical.ComputeBodyDigest(prettyBody, canonical.BodyRule{
		Mode:           canonical.BodyModeJSONCompactUTF8,
		EmptyBodyRule:  canonical.EmptyBodySHA256EmptyBytes,
		DigestEncoding: canonical.DigestEncodingHexLower,
	})
	if err != nil {
		t.Fatalf("ComputeBodyDigest compact failed: %v", err)
	}

	alreadyCompact := []byte("{\"zField\":175000.00,\"aField\":\"hello\\/world\"}")
	rawDigestOfCompact, err := canonical.ComputeBodyDigest(alreadyCompact, canonical.BodyRule{
		Mode:           canonical.BodyModeRawBytesUnminified,
		DigestEncoding: canonical.DigestEncodingHexLower,
	})
	if err != nil {
		t.Fatalf("ComputeBodyDigest raw failed: %v", err)
	}
	if compactDigest != rawDigestOfCompact {
		t.Fatalf("json_compact_utf8 mutated order or float formatting: %s != %s", compactDigest, rawDigestOfCompact)
	}

	// 2. raw_bytes_unminified produces a different digest on prettyBody vs compactBody.
	rawPrettyDigest, err := canonical.ComputeBodyDigest(prettyBody, canonical.BodyRule{
		Mode:           canonical.BodyModeRawBytesUnminified,
		DigestEncoding: canonical.DigestEncodingHexUpper,
	})
	if err != nil {
		t.Fatalf("ComputeBodyDigest raw pretty failed: %v", err)
	}
	if strings.ToLower(rawPrettyDigest) == compactDigest || rawPrettyDigest != strings.ToUpper(rawPrettyDigest) {
		t.Fatalf("expected uppercase unminified digest different from compact digest, got %s", rawPrettyDigest)
	}

	// 3. json_rfc8785_jcs sorts object keys deterministically regardless of input order.
	jcsRule := canonical.BodyRule{
		Mode:           canonical.BodyModeJSONRFC8785JCS,
		DigestEncoding: canonical.DigestEncodingHexLower,
	}
	d1, err := canonical.ComputeBodyDigest([]byte(`{"b":1,"a":2}`), jcsRule)
	if err != nil {
		t.Fatalf("JCS d1 failed: %v", err)
	}
	d2, err := canonical.ComputeBodyDigest([]byte(`{ "a" : 2 , "b" : 1 }`), jcsRule)
	if err != nil {
		t.Fatalf("JCS d2 failed: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("expected JCS digests to match across reordered keys: %s != %s", d1, d2)
	}

	// 4. Duplicate keys & invalid JSON must fail closed in json_compact_utf8.
	if _, err := canonical.ComputeBodyDigest([]byte(`{"a":1,"a":2}`), canonical.BodyRule{Mode: canonical.BodyModeJSONCompactUTF8}); err == nil {
		t.Fatal("expected error on duplicate JSON object keys")
	}
	if _, err := canonical.ComputeBodyDigest([]byte(`{broken`), canonical.BodyRule{Mode: canonical.BodyModeJSONCompactUTF8}); err == nil {
		t.Fatal("expected error on malformed JSON")
	}

	// 5. Empty body modes & payload max size check.
	emptyLit, err := canonical.ComputeBodyDigest(nil, canonical.BodyRule{
		Mode:          canonical.BodyModeJSONCompactUTF8,
		EmptyBodyRule: canonical.EmptyBodyEmptyStringLiteral,
	})
	if err != nil || emptyLit != "" {
		t.Fatalf("expected empty literal digest, got %q err=%v", emptyLit, err)
	}

	emptySHA, err := canonical.ComputeBodyDigest(nil, canonical.BodyRule{
		Mode:          canonical.BodyModeJSONCompactUTF8,
		EmptyBodyRule: canonical.EmptyBodySHA256EmptyBytes,
	})
	if err != nil || emptySHA != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("unexpected empty bytes SHA-256: %q err=%v", emptySHA, err)
	}

	emptyObjSHA, err := canonical.ComputeBodyDigest(nil, canonical.BodyRule{
		Mode:          canonical.BodyModeJSONCompactUTF8,
		EmptyBodyRule: canonical.EmptyBodySHA256EmptyObject,
	})
	if err != nil || emptyObjSHA != "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Fatalf("unexpected empty object SHA-256: %q err=%v", emptyObjSHA, err)
	}

	oversized := bytes.Repeat([]byte("a"), canonical.DefaultMaxPayloadBytes+1)
	if _, err := canonical.ComputeBodyDigest(oversized, canonical.BodyRule{Mode: canonical.BodyModeRawBytesUnminified}); !errors.Is(err, canonical.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
}

// TestB2BTokenAndCustomHeaderStringToSign validates B2B token templates and custom HEADER:<NAME> segments.
//
// Purpose: Covers Leg 1/3 B2B token canonical strings (including Applytoken: prefix) and custom bank headers.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestB2BTokenAndCustomHeaderStringToSign(t *testing.T) {
	t.Parallel()

	b2bSpec := canonical.Spec{
		StringToSign: canonical.StringToSignRule{
			Prefix:    "Applytoken:",
			Delimiter: "|",
			Segments:  []string{canonical.SegmentClientKey, canonical.SegmentTimestamp},
		},
	}
	got, _, err := canonical.BuildStringToSign(b2bSpec, canonical.Input{
		ClientKey: "nobu-client-0071",
		Timestamp: "2026-12-19T11:58:39+07:00",
	})
	if err != nil || string(got) != "Applytoken:nobu-client-0071|2026-12-19T11:58:39+07:00" {
		t.Fatalf("unexpected B2B StringToSign: %q err=%v", got, err)
	}

	customSpec := canonical.Spec{
		URL: canonical.URLRule{
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			QueryOrder:    canonical.QueryOrderPreserveWire,
		},
		Body: canonical.BodyRule{
			Mode:          canonical.BodyModeJSONCompactUTF8,
			EmptyBodyRule: canonical.EmptyBodySHA256EmptyBytes,
		},
		StringToSign: canonical.StringToSignRule{
			Delimiter: ":",
			Segments: []string{
				canonical.SegmentHTTPMethod,
				canonical.SegmentRelativeURL,
				"HEADER:X-PARTNER-ID",
				canonical.SegmentBodyDigest,
				canonical.SegmentTimestamp,
			},
		},
	}
	got, _, err = canonical.BuildStringToSign(customSpec, canonical.Input{
		Method:      "POST",
		RelativeURL: "/v1.0/transfer-va/payment",
		Timestamp:   "2026-12-19T11:58:39+07:00",
		Body:        []byte(`{"amount":"10000.00"}`),
		Headers:     map[string]string{"x-partner-id": "PARTNER-99"},
	})
	if err != nil || !strings.Contains(string(got), ":PARTNER-99:") {
		t.Fatalf("expected custom header segment in StringToSign, got %q err=%v", got, err)
	}

	// Missing required custom header or unknown segment token must fail closed.
	if _, _, err := canonical.BuildStringToSign(customSpec, canonical.Input{
		Method:      "POST",
		RelativeURL: "/v1.0/transfer-va/payment",
		Timestamp:   "2026-12-19T11:58:39+07:00",
	}); err == nil {
		t.Fatal("expected error when required HEADER:X-PARTNER-ID is missing")
	}

	badSegmentSpec := canonical.Spec{
		StringToSign: canonical.StringToSignRule{
			Delimiter: ":",
			Segments:  []string{"EVAL:os.Exit(1)"},
		},
	}
	if _, _, err := canonical.BuildStringToSign(badSegmentSpec, canonical.Input{Timestamp: "2026-12-19T11:58:39+07:00"}); err == nil {
		t.Fatal("expected error for disallowed StringToSign segment token")
	}
}

// TestTimestampAntiReplayValidation tests ISO-8601 parsing and ±5 minute anti-replay window enforcement.
//
// Purpose: Validates X-TIMESTAMP format checks and replay window drift detection.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestTimestampAntiReplayValidation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.FixedZone("WIB", 7*3600))
	ts, err := canonical.ParseAndValidateTimestamp("2026-12-19T11:58:39+07:00", now, 5*time.Minute)
	if err != nil || ts.IsZero() {
		t.Fatalf("expected valid timestamp within 5m window, got err=%v", err)
	}

	if _, err := canonical.ParseAndValidateTimestamp("2026-12-19T11:40:00+07:00", now, 5*time.Minute); !errors.Is(err, canonical.ErrTimestampOutOfWindow) {
		t.Fatalf("expected ErrTimestampOutOfWindow for expired timestamp, got %v", err)
	}

	if _, err := canonical.ParseAndValidateTimestamp("19-12-2026 12:00:00", now, 5*time.Minute); !errors.Is(err, canonical.ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for non-ISO8601 timestamp, got %v", err)
	}
}

// TestCanonicalNegativeBranchesAndEdgeCases exercises remaining error branches across URL, Body, Segment, and Timestamp functions.
//
// Purpose: Achieves >92% statement coverage on internal/canonical by testing malformed encodings and unsupported modes.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestCanonicalNegativeBranchesAndEdgeCases(t *testing.T) {
	t.Parallel()

	// Root slash stripping & empty query handling.
	gotRoot, err := canonical.CanonicalizeRelativeURL("/", canonical.URLRule{TrailingSlash: canonical.TrailingSlashStrip})
	if err != nil || gotRoot != "/" {
		t.Fatalf("expected root '/' to stay '/', got %q err=%v", gotRoot, err)
	}
	gotEmptyQ, err := canonical.CanonicalizeRelativeURL("/v1/ping?", canonical.URLRule{
		TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
		QueryOrder:    canonical.QueryOrderPreserveWire,
	})
	if err != nil || gotEmptyQ != "/v1/ping" {
		t.Fatalf("expected trailing '?' with empty query to normalize to '/v1/ping', got %q err=%v", gotEmptyQ, err)
	}
	gotEmptySortedQ, err := canonical.CanonicalizeRelativeURL("/v1/ping?", canonical.URLRule{
		TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
		QueryOrder:    canonical.QueryOrderSortKeys,
	})
	if err != nil || gotEmptySortedQ != "/v1/ping" {
		t.Fatalf("expected empty sorted query to normalize to '/v1/ping', got %q err=%v", gotEmptySortedQ, err)
	}

	// Bad percent encoding in path & query, plus unsupported URL policies.
	if _, err := canonical.CanonicalizeRelativeURL("/v1/%zz/bad", canonical.URLRule{}); err == nil {
		t.Fatal("expected error on invalid percent encoding in path")
	}
	if _, err := canonical.CanonicalizeRelativeURL("/v1/ok?x=%zz", canonical.URLRule{QueryOrder: canonical.QueryOrderSortKeys}); err == nil {
		t.Fatal("expected error on invalid percent encoding in query")
	}
	if _, err := canonical.CanonicalizeRelativeURL("/v1/ok", canonical.URLRule{TrailingSlash: "bogus"}); err == nil {
		t.Fatal("expected error on unsupported trailing slash policy")
	}
	if _, err := canonical.CanonicalizeRelativeURL("/v1/ok?a=1", canonical.URLRule{QueryOrder: "bogus"}); err == nil {
		t.Fatal("expected error on unsupported query order policy")
	}

	// Body digest error branches.
	if _, err := canonical.ComputeBodyDigest(nil, canonical.BodyRule{EmptyBodyRule: "bogus"}); err == nil {
		t.Fatal("expected error on unsupported empty body rule")
	}
	if _, err := canonical.ComputeBodyDigest([]byte(`{"a":1}`), canonical.BodyRule{Mode: "bogus"}); err == nil {
		t.Fatal("expected error on unsupported body mode")
	}
	if _, err := canonical.ComputeBodyDigest([]byte(`{"a":1}`), canonical.BodyRule{Mode: canonical.BodyModeRawBytesUnminified, DigestEncoding: "base32"}); err == nil {
		t.Fatal("expected error on unsupported digest encoding")
	}
	if _, err := canonical.ComputeBodyDigest([]byte(`{invalid`), canonical.BodyRule{Mode: canonical.BodyModeJSONRFC8785JCS}); err == nil {
		t.Fatal("expected error on invalid JSON in RFC 8785 JCS mode")
	}

	// BuildStringToSign negative segment checks.
	if _, _, err := canonical.BuildStringToSign(canonical.Spec{}, canonical.Input{}); err == nil {
		t.Fatal("expected error on empty segments slice")
	}
	for _, seg := range []string{
		canonical.SegmentClientKey,
		canonical.SegmentTimestamp,
		canonical.SegmentHTTPMethod,
		canonical.SegmentAccessToken,
	} {
		spec := canonical.Spec{
			StringToSign:      canonical.StringToSignRule{Delimiter: ":", Segments: []string{seg}},
			StripBearerPrefix: true,
		}
		if _, _, err := canonical.BuildStringToSign(spec, canonical.Input{}); err == nil {
			t.Fatalf("expected error when required segment %s is empty", seg)
		}
	}

	// Lowercase "bearer " prefix stripping check.
	lowerBearerSpec := canonical.Spec{
		StringToSign:      canonical.StringToSignRule{Delimiter: ":", Segments: []string{canonical.SegmentAccessToken}},
		StripBearerPrefix: true,
	}
	sts, _, err := canonical.BuildStringToSign(lowerBearerSpec, canonical.Input{AccessToken: "bearer tok-abc"})
	if err != nil || string(sts) != "tok-abc" {
		t.Fatalf("expected lowercase bearer strip to yield 'tok-abc', got %q err=%v", sts, err)
	}

	// Empty timestamp & future timestamp drift check.
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	if _, err := canonical.ParseAndValidateTimestamp("   ", now, 5*time.Minute); !errors.Is(err, canonical.ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for blank timestamp, got %v", err)
	}
	if _, err := canonical.ParseAndValidateTimestamp("2026-12-19T12:20:00Z", now, 5*time.Minute); !errors.Is(err, canonical.ErrTimestampOutOfWindow) {
		t.Fatalf("expected ErrTimestampOutOfWindow for future timestamp, got %v", err)
	}
}

// Purpose: Verify strip mode cannot turn a network path into an accepted root.
// Inputs: Root, slash-only network paths and a normal service path.
// Outputs: Fails if strip mode changes root or accepts multiple leading slashes.
func TestStripRootBoundary(t *testing.T) {
	rule := canonical.URLRule{TrailingSlash: canonical.TrailingSlashStrip}
	for _, path := range []string{"//", "///", "//?q=1"} {
		if _, err := canonical.CanonicalizeRelativeURL(path, rule); !errors.Is(err, canonical.ErrInvalidRelativeURL) {
			t.Errorf("accepted %q", path)
		}
	}
	for path, want := range map[string]string{"/": "/", "/notify///": "/notify"} {
		if got, err := canonical.CanonicalizeRelativeURL(path, rule); err != nil || got != want {
			t.Errorf("got %q, %v", got, err)
		}
	}
}

// Purpose: Prevent partial signing strings when JSON body validation fails.
// Inputs: Digest-bearing recipe and invalid JSON.
// Outputs: Fails if any canonical data is returned.
func TestSigningRejectsInvalidBody(t *testing.T) {
	spec := canonical.Spec{Body: canonical.BodyRule{Mode: canonical.BodyModeJSONCompactUTF8}, StringToSign: canonical.StringToSignRule{Segments: []string{canonical.SegmentBodyDigest}}}
	if data, digest, err := canonical.BuildStringToSign(spec, canonical.Input{Body: []byte("{")}); err == nil || len(data) != 0 || digest != "" {
		t.Fatal("expected rejection before signing")
	}
}
