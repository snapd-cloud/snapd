package preset

import (
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
)

// DefaultCommunityPresets builds the reference multi-version and multi-payment-method Indonesian bank presets.
//
// Purpose: Provides verified baseline presets (Nobu, BCA, Mandiri, BRI) for seeding new catalogs and regression tests.
// Inputs: None.
// Outputs: ([]BankPreset slice covering multiple banks, SNAP payment methods, versions, and provenance types, error).
func DefaultCommunityPresets() ([]BankPreset, error) {
	refDate := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

	specs := []ScaffoldRequest{
		{
			BankName:      "PT Bank Nationalnobu Tbk",
			Slug:          "nobu",
			PaymentMethod: "qris-mpm",
			Version:       "1.3.9",
			Description:   "Nobu SNAP BI QRIS MPM Acquiring v1.3.9 bidirectional specification with 36-byte UUID client secret and trailing slash preservation.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Verified v1.3.9 QRIS MPM baseline paths and 36-byte UUID secret rules.",
			Source: SourceInfo{
				Type:         SourcePDFDocumentation,
				Title:        "Nobu Open API QRIS MPM Specification v1.3.9",
				Reference:    "QRIS MPM Acquiring v1.3.9",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/v2.0/access-token/b2b/",
			ServicePath:   "/v1.1/qr/qr-mpm-generate/",
			CallbackPath:  "/v1.0/qr/qr-mpm-notify/",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Nationalnobu Tbk",
			Slug:          "nobu",
			PaymentMethod: "qris-mpm",
			Version:       "1.4.5",
			Description:   "Nobu SNAP BI QRIS MPM Acquiring v1.4.5 mixing /v2.0/ B2B token, /v1.2/ QR generate & query, and /v1.0/ callback notify with mandatory trailing slashes.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Added /v1.2/qr/qr-mpm-query/ allowlisted path and verified mutual 4-leg rules.",
			Source: SourceInfo{
				Type:         SourcePDFDocumentation,
				Title:        "Nobu Open API QRIS MPM Specification v1.4.5 & Signature Guidance v2.4",
				Reference:    "Sections 2.2, 4, 7 & Signature Guidance v2.4",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/v2.0/access-token/b2b/",
			ServicePath:   "/v1.2/qr/qr-mpm-generate/",
			CallbackPath:  "/v1.0/qr/qr-mpm-notify/",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Central Asia Tbk",
			Slug:          "bca",
			PaymentMethod: "qris-mpm",
			Version:       "1.0.0",
			Description:   "BCA SNAP BI QRIS MPM v1.0.0 baseline integration using standard /openapi/v1.0/ paths without trailing slashes.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Initial BCA SNAP QRIS MPM v1.0.0 verified preset.",
			Source: SourceInfo{
				Type:         SourceWebDocumentation,
				Title:        "BCA Developer Portal — SNAP QRIS MPM v1.0",
				URL:          "https://developer.bca.co.id/documentation",
				Reference:    "SNAP QRIS MPM v1.0",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/openapi/v1.0/access-token/b2b",
			ServicePath:   "/openapi/v1.0/qr/qr-mpm-generate",
			CallbackPath:  "/openapi/v1.0/qr/qr-mpm-notify",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Central Asia Tbk",
			Slug:          "bca",
			PaymentMethod: "qris-mpm",
			Version:       "1.1.0",
			Description:   "BCA SNAP BI QRIS MPM v1.1.0 specification adding status inquiry route support.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Updated QRIS MPM endpoints for BCA v1.1.0 release.",
			Source: SourceInfo{
				Type:         SourceWebDocumentation,
				Title:        "BCA Developer Portal — SNAP QRIS MPM v1.1",
				URL:          "https://developer.bca.co.id/documentation",
				Reference:    "SNAP QRIS MPM v1.1",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/openapi/v1.0/access-token/b2b",
			ServicePath:   "/openapi/v1.1/qr/qr-mpm-generate",
			CallbackPath:  "/openapi/v1.1/qr/qr-mpm-notify",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Central Asia Tbk",
			Slug:          "bca",
			PaymentMethod: "qris-mpm",
			Version:       "2.0.0",
			Description:   "BCA SNAP BI QRIS MPM v2.0.0 specification for next-generation merchant acquiring and notification callbacks.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Verified BCA SNAP QRIS MPM v2.0.0 path matrix.",
			Source: SourceInfo{
				Type:         SourceWebDocumentation,
				Title:        "BCA Developer Portal — SNAP QRIS MPM v2.0",
				URL:          "https://developer.bca.co.id/documentation",
				Reference:    "SNAP QRIS MPM v2.0",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/openapi/v1.0/access-token/b2b",
			ServicePath:   "/openapi/v2.0/qr/qr-mpm-generate",
			CallbackPath:  "/openapi/v2.0/qr/qr-mpm-notify",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Central Asia Tbk",
			Slug:          "bca",
			PaymentMethod: "virtual-account",
			Version:       "1.0.0",
			Description:   "BCA SNAP BI Transfer Virtual Account v1.0.0 bidirectional inquiry, payment callback, and status check.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Added BCA Virtual Account payment method preset independent of QRIS MPM versions.",
			Source: SourceInfo{
				Type:         SourceWebDocumentation,
				Title:        "BCA Developer Portal — SNAP Virtual Account",
				URL:          "https://developer.bca.co.id/documentation",
				Reference:    "Transfer VA SNAP v1.0",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/openapi/v1.0/access-token/b2b",
			ServicePath:   "/openapi/v1.0/transfer-va/create-va",
			CallbackPath:  "/openapi/v1.0/transfer-va/payment",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Mandiri (Persero) Tbk",
			Slug:          "mandiri",
			PaymentMethod: "virtual-account",
			Version:       "1.0.2",
			Description:   "Bank Mandiri SNAP BI Virtual Account v1.0.2 aligned with ASPI Standar Teknis dan Keamanan SNAP v1.0.2.",
			Status:        StatusSnapdVerified,
			LatestChanges: "Verified Mandiri Virtual Account v1.0.2 header and canonical body rules.",
			Source: SourceInfo{
				Type:         SourceWebDocumentation,
				Title:        "Mandiri Developer Portal — SNAP BI Virtual Account",
				URL:          "https://developers.bankmandiri.co.id",
				Reference:    "ASPI SNAP v1.0.2 Baseline",
				Contributors: []string{"@snapd-maintainers"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeJSONCompactUTF8,
			B2BPath:       "/openapi/v1.0/access-token/b2b",
			ServicePath:   "/openapi/v1.0/transfer-va/inquiry-status",
			CallbackPath:  "/openapi/v1.0/transfer-va/payment",
			Now:           refDate,
		},
		{
			BankName:      "PT Bank Rakyat Indonesia (Persero) Tbk",
			Slug:          "bri",
			PaymentMethod: "disbursement",
			Version:       "1.1.0",
			Description:   "BRI SNAP BI Interbank & Intrabank Disbursement v1.1.0 contributed from community integration reference using raw_bytes_unminified hashing.",
			Status:        StatusCommunityContributed,
			LatestChanges: "Contributed BRI Disbursement v1.1.0 preset with raw_bytes_unminified body mode.",
			Source: SourceInfo{
				Type:         SourceGitHubRepository,
				Title:        "Community SNAP BI Bank Integration Reference",
				URL:          "https://github.com/snapd-cloud/snapd",
				Reference:    "presets/bri-disbursement-v1.1.0",
				Contributors: []string{"@community-contributor"},
			},
			TrailingSlash: canonical.TrailingSlashPreserveVerbatim,
			BodyMode:      canonical.BodyModeRawBytesUnminified,
			B2BPath:       "/snap/v1.0/access-token/b2b",
			ServicePath:   "/snap/v1.1/transfer-interbank",
			CallbackPath:  "/snap/v1.1/transfer-interbank/notify",
			Now:           refDate,
		},
	}

	return buildCommunityPresets(specs)
}

// Purpose: Construct all bank templates as one validated set.
// Inputs: Ordered scaffold specifications.
// Outputs: Complete list or first generation failure.
func buildCommunityPresets(specs []ScaffoldRequest) ([]BankPreset, error) {
	out := make([]BankPreset, 0, len(specs))
	for _, req := range specs {
		p, err := ScaffoldPreset(req)
		if err != nil {
			return nil, err
		}
		if req.Slug == "nobu" && req.PaymentMethod == "qris-mpm" && req.Version == "1.4.5" {
			p.Legs.OutboundService.Paths = []string{
				"POST /v1.2/qr/qr-mpm-generate/",
				"POST /v1.2/qr/qr-mpm-query/",
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// SeedDefaultPresets populates a Catalog with DefaultCommunityPresets, skipping any version that already exists.
//
// Purpose: Bootstraps a preset directory with verified multi-version bank YAML files idempotently.
// Inputs: cat (*Catalog destination).
// Outputs: Count of newly written preset files, or error on failure.
func SeedDefaultPresets(cat *Catalog) (int, error) {
	return seedCatalog(cat, DefaultCommunityPresets)
}

// Purpose: Publish only missing catalog entries.
// Inputs: Destination and preset source.
// Outputs: Number added and first source or write failure.
func seedCatalog(cat *Catalog, load func() ([]BankPreset, error)) (int, error) {
	defaults, err := load()
	if err != nil {
		return 0, err
	}
	added := 0
	for _, p := range defaults {
		if _, err := cat.Get(p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version); err == nil {
			continue
		}
		if _, err := cat.Add(p); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}
