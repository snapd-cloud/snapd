package diagnosis

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
)

const (
	// ReasonOK indicates verification succeeded.
	ReasonOK = "OK"
	// ReasonInvalidSignature indicates cryptographic signature verification failed.
	ReasonInvalidSignature = "INVALID_SIGNATURE"
	// ReasonMalformedSignature indicates X-SIGNATURE could not be Base64-decoded.
	ReasonMalformedSignature = "MALFORMED_SIGNATURE"
	// ReasonInvalidTimestamp indicates X-TIMESTAMP is missing or not valid ISO-8601.
	ReasonInvalidTimestamp = "INVALID_TIMESTAMP"
	// ReasonTimestampOutOfWindow indicates X-TIMESTAMP exceeded the anti-replay window.
	ReasonTimestampOutOfWindow = "TIMESTAMP_OUT_OF_WINDOW"
	// ReasonTrailingSlashMissing indicates the request path lacked a mandatory trailing '/'.
	ReasonTrailingSlashMissing = "TRAILING_SLASH_MISSING"
	// ReasonTrailingSlashUnexpected indicates the request path included an unexpected trailing '/'.
	ReasonTrailingSlashUnexpected = "TRAILING_SLASH_UNEXPECTED"
	// ReasonPathNotAllowed indicates method + path is not permitted by the bank preset leg.
	ReasonPathNotAllowed = "PATH_NOT_ALLOWED"
	// ReasonPayloadTooLarge indicates the request body exceeded maximum byte bounds.
	ReasonPayloadTooLarge = "PAYLOAD_TOO_LARGE"
	// ReasonInvalidJSONBody indicates malformed JSON or duplicate object keys.
	ReasonInvalidJSONBody = "INVALID_JSON_BODY"
	// ReasonInvalidURL indicates malformed or traversal-containing relative URL.
	ReasonInvalidURL = "INVALID_RELATIVE_URL"
	// ReasonMissingRequiredField indicates a required SNAP header or segment was absent.
	ReasonMissingRequiredField = "MISSING_REQUIRED_FIELD"
)

// Result holds a secret-free reason code and a human-readable Indonesian diagnosis hint.
type Result struct {
	Code string `json:"code"`
	Hint string `json:"hint"`
}

// FromValidationError translates a canonicalization error into a safe human-readable Result (0 SECRET LOGGED).
//
// Purpose: Explains pre-cryptographic SNAP request rejections without logging payloads, tokens, or secrets.
// Inputs: err (error returned by canonical package), antiReplayWindow (configured max timestamp skew).
// Outputs: Result containing structured ReasonCode and human-readable Hint.
func FromValidationError(err error, antiReplayWindow time.Duration) Result {
	switch {
	case errors.Is(err, canonical.ErrTimestampOutOfWindow):
		return Result{
			Code: ReasonTimestampOutOfWindow,
			Hint: fmt.Sprintf("X-TIMESTAMP melewati batas anti-replay (+/- %d detik dari waktu server). Periksa jam server pengirim.", int(antiReplayWindow.Seconds())),
		}
	case errors.Is(err, canonical.ErrInvalidTimestamp):
		return Result{
			Code: ReasonInvalidTimestamp,
			Hint: "X-TIMESTAMP kosong atau tidak berformat ISO-8601 dengan zona waktu (contoh: 2026-12-19T11:58:39+07:00).",
		}
	case errors.Is(err, canonical.ErrTrailingSlashRequired):
		return Result{
			Code: ReasonTrailingSlashMissing,
			Hint: "Path yang diterima tidak punya trailing \"/\", padahal preset mewajibkannya.",
		}
	case errors.Is(err, canonical.ErrPayloadTooLarge):
		return Result{
			Code: ReasonPayloadTooLarge,
			Hint: "Body request melebihi batas ukuran yang diizinkan preset.",
		}
	case errors.Is(err, canonical.ErrInvalidJSONBody):
		return Result{
			Code: ReasonInvalidJSONBody,
			Hint: "Body bukan JSON UTF-8 yang valid, atau ada key yang muncul dua kali.",
		}
	case errors.Is(err, canonical.ErrInvalidRelativeURL):
		return Result{
			Code: ReasonInvalidURL,
			Hint: "Relative URL tidak valid. Path harus diawali satu '/', tanpa host dan tanpa '../'.",
		}
	default:
		return Result{
			Code: ReasonMissingRequiredField,
			Hint: "Header atau komponen wajib SNAP belum lengkap. Periksa X-CLIENT-KEY, Authorization, dan header khusus dari preset.",
		}
	}
}

// DiagnosePathMismatch inspects why an incoming method and path missed a leg's allowlisted routes.
//
// Purpose: Pinpoints missing or extra trailing slashes '/' when comparing incoming webhook paths against preset paths.
// Inputs: method (HTTP method), rawPath (incoming relative URL), allowedRoutes (slice like "POST /v1.0/qr/qr-mpm-notify/").
// Outputs: Result with a specific trailing-slash or route-allowlist diagnosis hint.
func DiagnosePathMismatch(method, rawPath string, allowedRoutes []string) Result {
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	pathOnly, _, _ := strings.Cut(rawPath, "?")

	for _, entry := range allowedRoutes {
		allowMethod, allowPath, ok := strings.Cut(strings.TrimSpace(entry), " ")
		if !ok || !strings.EqualFold(allowMethod, normMethod) {
			continue
		}
		if pathOnly+"/" == allowPath {
			return Result{
				Code: ReasonTrailingSlashMissing,
				Hint: fmt.Sprintf("Path yang diterima tidak punya trailing \"/\" (diterima %q, seharusnya %q).", pathOnly, allowPath),
			}
		}
		if strings.TrimSuffix(pathOnly, "/") == allowPath && strings.HasSuffix(pathOnly, "/") {
			return Result{
				Code: ReasonTrailingSlashUnexpected,
				Hint: fmt.Sprintf("Path yang diterima kelebihan trailing \"/\" (diterima %q, seharusnya %q).", pathOnly, allowPath),
			}
		}
	}

	return Result{
		Code: ReasonPathNotAllowed,
		Hint: fmt.Sprintf("Method dan path %q tidak terdaftar di preset.", normMethod+" "+pathOnly),
	}
}

// ProbeFunc tests whether an alternate path or body canonicalization mode would satisfy signature verification.
type ProbeFunc func(altPath, altBodyMode string) bool

// DiagnoseSignatureMismatch runs safe counterfactual canonicalization probes to explain why X-SIGNATURE failed.
//
// Purpose: Identifies trailing-slash or minified-vs-raw body mismatches on failed signatures with zero secret logging.
// Inputs: rawPath (request relative URL), configuredBodyMode (active BodyRule mode), probe (optional ProbeFunc).
// Outputs: Result with ReasonInvalidSignature and a concrete human-readable remediation hint.
func DiagnoseSignatureMismatch(rawPath string, configuredBodyMode string, probe ProbeFunc) Result {
	if probe != nil {
		pathOnly, query, hasQuery := strings.Cut(rawPath, "?")
		var toggledPath string
		if strings.HasSuffix(pathOnly, "/") && pathOnly != "/" {
			toggledPath = strings.TrimSuffix(pathOnly, "/")
		} else {
			toggledPath = pathOnly + "/"
		}
		probePath := toggledPath
		if hasQuery && query != "" {
			probePath += "?" + query
		}

		if probe(probePath, configuredBodyMode) {
			return Result{
				Code: ReasonInvalidSignature,
				Hint: fmt.Sprintf("X-SIGNATURE cocok jika path-nya %q. Periksa trailing \"/\" di gateway dan di sisi pengirim.", toggledPath),
			}
		}

		if configuredBodyMode == canonical.BodyModeJSONCompactUTF8 && probe(rawPath, canonical.BodyModeRawBytesUnminified) {
			return Result{
				Code: ReasonInvalidSignature,
				Hint: "Pengirim menghitung hash dari body mentah tanpa meringkas JSON. Pertimbangkan bodyCanonicalization: raw_bytes_unminified.",
			}
		}

		if configuredBodyMode == canonical.BodyModeRawBytesUnminified && probe(rawPath, canonical.BodyModeJSONCompactUTF8) {
			return Result{
				Code: ReasonInvalidSignature,
				Hint: "Pengirim meringkas JSON sebelum menghitung SHA-256. Pertimbangkan bodyCanonicalization: json_compact_utf8.",
			}
		}
	}

	return Result{
		Code: ReasonInvalidSignature,
		Hint: "X-SIGNATURE tidak cocok dengan kunci aktif maupun kunci lama yang masih dalam masa transisi. Periksa pasangan kunci, access token, dan urutan StringToSign untuk environment ini.",
	}
}
