package diagnosis_test

import (
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	"github.com/snapd-cloud/snapd/pkg/diagnosis"
)

// TestDiagnoseValidationError verifies human-readable hints for pre-crypto validation failures.
//
// Purpose: Ensures timestamp, trailing-slash, payload size, and Base64 errors emit safe actionable hints with zero secrets.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestDiagnoseValidationError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		wantCode string
		wantSub  string
	}{
		{
			name:     "expired timestamp",
			err:      canonical.ErrTimestampOutOfWindow,
			wantCode: diagnosis.ReasonTimestampOutOfWindow,
			wantSub:  "X-TIMESTAMP melewati batas anti-replay (+/- 300 detik dari waktu server)",
		},
		{
			name:     "invalid timestamp format",
			err:      canonical.ErrInvalidTimestamp,
			wantCode: diagnosis.ReasonInvalidTimestamp,
			wantSub:  "ISO-8601",
		},
		{
			name:     "missing trailing slash",
			err:      canonical.ErrTrailingSlashRequired,
			wantCode: diagnosis.ReasonTrailingSlashMissing,
			wantSub:  "trailing \"/\"",
		},
		{
			name:     "payload too large",
			err:      canonical.ErrPayloadTooLarge,
			wantCode: diagnosis.ReasonPayloadTooLarge,
			wantSub:  "batas ukuran",
		},
		{
			name:     "invalid json",
			err:      canonical.ErrInvalidJSONBody,
			wantCode: diagnosis.ReasonInvalidJSONBody,
			wantSub:  "JSON",
		},
		{
			name:     "invalid url",
			err:      canonical.ErrInvalidRelativeURL,
			wantCode: diagnosis.ReasonInvalidURL,
			wantSub:  "Relative URL",
		},
		{
			name:     "missing segment",
			err:      canonical.ErrInvalidSegment,
			wantCode: diagnosis.ReasonMissingRequiredField,
			wantSub:  "Header atau komponen",
		},
	}

	for _, tc := range cases {
		res := diagnosis.FromValidationError(tc.err, 5*time.Minute)
		if res.Code != tc.wantCode {
			t.Fatalf("%s: got code %q, want %q", tc.name, res.Code, tc.wantCode)
		}
		if !strings.Contains(res.Hint, tc.wantSub) {
			t.Fatalf("%s: hint %q missing substring %q", tc.name, res.Hint, tc.wantSub)
		}
	}
}

// TestDiagnosePathAllowlistMismatch checks missing/extra trailing slash detection against allowlisted preset paths.
//
// Purpose: Detects the #1 Indonesian SNAP BI webhook bug (missing trailing '/' on callback path) without leaking secrets.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestDiagnosePathAllowlistMismatch(t *testing.T) {
	t.Parallel()

	allowed := []string{"POST /v1.0/qr/qr-mpm-notify/"}
	res := diagnosis.DiagnosePathMismatch("POST", "/v1.0/qr/qr-mpm-notify", allowed)
	if res.Code != diagnosis.ReasonTrailingSlashMissing {
		t.Fatalf("expected ReasonTrailingSlashMissing, got %q", res.Code)
	}
	if !strings.Contains(res.Hint, "/v1.0/qr/qr-mpm-notify/") {
		t.Fatalf("expected hint to suggest /v1.0/qr/qr-mpm-notify/, got %q", res.Hint)
	}

	allowedNoSlash := []string{"POST /openapi/v1.0/qr/notify"}
	resExtra := diagnosis.DiagnosePathMismatch("POST", "/openapi/v1.0/qr/notify/", allowedNoSlash)
	if resExtra.Code != diagnosis.ReasonTrailingSlashUnexpected {
		t.Fatalf("expected ReasonTrailingSlashUnexpected, got %q", resExtra.Code)
	}

	resGeneric := diagnosis.DiagnosePathMismatch("GET", "/v9/unknown", allowed)
	if resGeneric.Code != diagnosis.ReasonPathNotAllowed {
		t.Fatalf("expected ReasonPathNotAllowed, got %q", resGeneric.Code)
	}
}

// TestDiagnoseSignatureMismatchProbes verifies safe root-cause probing on cryptographic signature mismatches.
//
// Purpose: Confirms unminified-body or trailing-slash differences are diagnosed while never including secret values.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestDiagnoseSignatureMismatchProbes(t *testing.T) {
	t.Parallel()

	secretCanary := "SUPER-SECRET-TOKEN-9999"

	// Case 1: Alternate trailing slash probe succeeds.
	resSlash := diagnosis.DiagnoseSignatureMismatch("/v1.0/qr/qr-mpm-notify", canonical.BodyModeJSONCompactUTF8, func(altPath, altBodyMode string) bool {
		return altPath == "/v1.0/qr/qr-mpm-notify/"
	})
	if !strings.Contains(resSlash.Hint, "trailing \"/\"") {
		t.Fatalf("expected trailing slash diagnosis hint, got %q", resSlash.Hint)
	}

	// Case 2: Alternate unminified body mode probe succeeds.
	resRaw := diagnosis.DiagnoseSignatureMismatch("/v1.0/qr/qr-mpm-notify/", canonical.BodyModeJSONCompactUTF8, func(altPath, altBodyMode string) bool {
		return altBodyMode == canonical.BodyModeRawBytesUnminified
	})
	if !strings.Contains(resRaw.Hint, "raw_bytes_unminified") {
		t.Fatalf("expected raw_bytes_unminified diagnosis hint, got %q", resRaw.Hint)
	}

	// Case 3: Alternate compact body mode probe succeeds when preset was raw_bytes_unminified.
	resCompact := diagnosis.DiagnoseSignatureMismatch("/v1.0/qr/qr-mpm-notify/", canonical.BodyModeRawBytesUnminified, func(altPath, altBodyMode string) bool {
		return altBodyMode == canonical.BodyModeJSONCompactUTF8
	})
	if !strings.Contains(resCompact.Hint, "json_compact_utf8") {
		t.Fatalf("expected json_compact_utf8 diagnosis hint, got %q", resCompact.Hint)
	}

	// Case 4: Generic key/secret mismatch fallback contains zero secret leakage.
	resFallback := diagnosis.DiagnoseSignatureMismatch("/v1.0/qr/qr-mpm-notify/", canonical.BodyModeJSONCompactUTF8, func(string, string) bool {
		return false
	})
	if resFallback.Code != diagnosis.ReasonInvalidSignature || strings.Contains(resFallback.Hint, secretCanary) || strings.Contains(resFallback.Hint, "VERIFY_ONLY") {
		t.Fatalf("unexpected fallback diagnosis: %+v", resFallback)
	}
}

// Purpose: Preserve query order for verification without exposing values in audit hints.
// Inputs: A mismatched slash and synthetic query canary.
// Outputs: Fails if the probe mutates the query or diagnosis exposes it.
func TestQueryInSlashDiagnosis(t *testing.T) {
	result := diagnosis.DiagnoseSignatureMismatch("/notify?z=canary&a=1", "", func(path, mode string) bool {
		return path == "/notify/?z=canary&a=1"
	})
	if !strings.Contains(result.Hint, "/notify/") || strings.Contains(result.Hint, "canary") {
		t.Fatal("expected slash diagnosis with query redacted")
	}
}
