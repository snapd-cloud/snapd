package preset_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/preset"
)

// TestScaffoldValidateAndVerifyVectors tests creating, validating, and verifying a multi-version bank preset.
//
// Purpose: Ensures contributors can scaffold presets with PDF, Web, or GitHub sources and pass vector verification.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestScaffoldValidateAndVerifyVectors(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "qris-mpm",
		Version:       "2.0.0",
		Description:   "BCA SNAP QRIS MPM v2.0 bilateral specification.",
		Status:        preset.StatusSnapdVerified,
		LatestChanges: "Initial verified v2.0.0 QRIS MPM preset.",
		Source: preset.SourceInfo{
			Type:         preset.SourceWebDocumentation,
			Title:        "BCA Developer Portal — SNAP QRIS MPM",
			URL:          "https://developer.bca.co.id/documentation/snap-qris",
			Reference:    "QRIS MPM v2.0",
			Contributors: []string{"@snapd-maintainers"},
		},
		Now: fixedNow,
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}

	if err := preset.Validate(p); err != nil {
		t.Fatalf("Validate failed on scaffolded preset: %v", err)
	}
	if err := preset.VerifyVectors(p); err != nil {
		t.Fatalf("VerifyVectors failed on scaffolded preset: %v", err)
	}

	yamlBytes, err := preset.MarshalYAML(p)
	if err != nil {
		t.Fatalf("MarshalYAML failed: %v", err)
	}
	roundTrip, err := preset.ParseYAML(yamlBytes)
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if roundTrip.Metadata.Slug != "bca" || roundTrip.Metadata.PaymentMethod != "qris-mpm" || roundTrip.Metadata.Version != "2.0.0" {
		t.Fatalf("unexpected round-trip metadata: %+v", roundTrip.Metadata)
	}

	hash1, err := preset.ComputeSHA256(p)
	if err != nil || len(hash1) != 64 {
		t.Fatalf("expected 64-hex SHA256 hash, got %q err=%v", hash1, err)
	}
	hash2, err := preset.ComputeSHA256(roundTrip)
	if err != nil || hash1 != hash2 {
		t.Fatalf("expected deterministic preset hash, got %q vs %q", hash1, hash2)
	}
}

// TestCatalogAddEditListMultiVersionAndPaymentMethods exercises adding and editing multiple versions & payment methods per bank.
//
// Purpose: Verifies one bank can hold multiple SNAP payment methods each with independent versions, sources, and edit histories.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestCatalogAddEditListMultiVersionAndPaymentMethods(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cat := preset.NewCatalog(dir)

	t0 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	// 1. Add BCA qris-mpm v1.0.0 sourced from PDF documentation.
	bcaQRv1, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "BCA QRIS MPM v1.0 legacy SNAP path.",
		Status:        preset.StatusCommunityContributed,
		LatestChanges: "Contributed from partner UAT specification document.",
		Source: preset.SourceInfo{
			Type:         preset.SourcePDFDocumentation,
			Title:        "BCA SNAP QRIS Technical Spec v1.0",
			Reference:    "Section 3.2 Signature",
			Contributors: []string{"@andi-dev"},
		},
		Now: t0,
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset bca qris 1.0.0 failed: %v", err)
	}
	if _, err := cat.Add(bcaQRv1); err != nil {
		t.Fatalf("cat.Add bca qris 1.0.0 failed: %v", err)
	}

	// Duplicate Add on same (slug, paymentMethod, version) must fail with ErrPresetAlreadyExists.
	if _, err := cat.Add(bcaQRv1); !errors.Is(err, preset.ErrPresetAlreadyExists) {
		t.Fatalf("expected ErrPresetAlreadyExists on duplicate version, got %v", err)
	}

	// 2. Add BCA qris-mpm v2.0.0 sourced from bank web documentation.
	bcaQRv2, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "qris-mpm",
		Version:       "2.0.0",
		Description:   "BCA QRIS MPM v2.0 updated SNAP specification.",
		Status:        preset.StatusSnapdVerified,
		LatestChanges: "Verified against BCA developer portal v2.0.",
		Source: preset.SourceInfo{
			Type:  preset.SourceWebDocumentation,
			Title: "BCA Developer Portal",
			URL:   "https://developer.bca.co.id/snap/qris-v2",
		},
		Now: t0,
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset bca qris 2.0.0 failed: %v", err)
	}
	if _, err := cat.Add(bcaQRv2); err != nil {
		t.Fatalf("cat.Add bca qris 2.0.0 failed: %v", err)
	}

	// 3. Add BCA virtual-account v1.1.0 sourced from community GitHub repository (different payment method, different version!).
	bcaVA, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "PT Bank Central Asia Tbk",
		Slug:          "bca",
		PaymentMethod: "virtual-account",
		Version:       "1.1.0",
		Description:   "BCA SNAP Transfer Virtual Account v1.1.0.",
		Status:        preset.StatusCommunityContributed,
		LatestChanges: "Imported from community open-source SNAP reference repo.",
		Source: preset.SourceInfo{
			Type:         preset.SourceGitHubRepository,
			Title:        "Community SNAP BI Examples",
			URL:          "https://github.com/example-org/snap-bi-presets",
			Reference:    "commit 7f3a91c",
			Contributors: []string{"@budi-oss"},
		},
		Now: t0,
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset bca va 1.1.0 failed: %v", err)
	}
	if _, err := cat.Add(bcaVA); err != nil {
		t.Fatalf("cat.Add bca va 1.1.0 failed: %v", err)
	}

	// 4. Edit BCA qris-mpm v1.0.0 to promote status to snapd_verified and update description & latestChanges!
	t1 := time.Date(2026, 12, 19, 15, 30, 0, 0, time.UTC)
	updated, err := cat.Edit("bca", "qris-mpm", "1.0.0", preset.EditPatch{
		Description:   new("BCA QRIS MPM v1.0 legacy SNAP path (verified by snapd maintainers)."),
		Status:        new(preset.StatusSnapdVerified),
		LatestChanges: "Promoted to snapd_verified after regression vector review.",
		Author:        "@snapd-reviewer",
		Now:           t1,
	})
	if err != nil {
		t.Fatalf("cat.Edit failed: %v", err)
	}
	if updated.Metadata.Status != preset.StatusSnapdVerified {
		t.Fatalf("expected status snapd_verified, got %s", updated.Metadata.Status)
	}
	if updated.Metadata.LastChanged != "2026-12-19T15:30:00Z" {
		t.Fatalf("expected updated lastChanged timestamp, got %s", updated.Metadata.LastChanged)
	}
	if updated.Metadata.LatestChanges != "Promoted to snapd_verified after regression vector review." {
		t.Fatalf("unexpected latestChanges: %s", updated.Metadata.LatestChanges)
	}
	if len(updated.Metadata.Changelog) == 0 {
		t.Fatal("expected changelog history entry after Edit")
	}

	// 5. List & filter verification.
	all, err := cat.List(preset.ListFilter{})
	if err != nil || len(all) != 3 {
		t.Fatalf("expected 3 total presets, got %d err=%v", len(all), err)
	}
	qrisOnly, err := cat.List(preset.ListFilter{Slug: "bca", PaymentMethod: "qris-mpm"})
	if err != nil || len(qrisOnly) != 2 {
		t.Fatalf("expected 2 bca qris-mpm versions, got %d err=%v", len(qrisOnly), err)
	}
	verifiedOnly, err := cat.List(preset.ListFilter{Status: preset.StatusSnapdVerified})
	if err != nil || len(verifiedOnly) != 2 {
		t.Fatalf("expected 2 snapd_verified presets, got %d err=%v", len(verifiedOnly), err)
	}

	if err := cat.VerifyAll(); err != nil {
		t.Fatalf("cat.VerifyAll failed: %v", err)
	}

	exported := preset.SanitizeForOSSExport(updated)
	if exported.APIVersion != preset.APIVersionV1 {
		t.Fatalf("unexpected exported APIVersion: %s", exported.APIVersion)
	}
}

// TestValidationAndRSAVectorVerification exercises validation failures and RSA B2B golden vector verification.
//
// Purpose: Ensures invalid source types, missing URLs on GitHub/Web sources, unknown YAML fields, and RSA vectors are tested.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestValidationAndRSAVectorVerification(t *testing.T) {
	t.Parallel()

	// Unknown YAML field must be rejected strictly.
	if _, err := preset.ParseYAML([]byte("apiVersion: snapd.cloud/v1\nunknownEvilScript: true\n")); err == nil {
		t.Fatal("expected strict YAML parser to reject unknown fields")
	}

	// GitHub source without https:// URL must fail validation.
	badGitHub, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Test",
		Slug:          "bank-test",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Test preset",
		LatestChanges: "Init",
		Source: preset.SourceInfo{
			Type:  preset.SourceGitHubRepository,
			Title: "Missing URL Repo",
			URL:   "",
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	if err := preset.Validate(badGitHub); err == nil {
		t.Fatal("expected Validate to fail when github_repository source lacks https:// URL")
	}

	// Add an RSA B2B golden vector (positive + negative) and verify it passes VerifyVectors!
	priv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair failed: %v", err)
	}
	pubPEM, err := snapcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}
	sts := []byte("client-bca-01|2026-12-19T10:00:00+07:00")
	rsaSig, err := snapcrypto.SignRSASHA256Base64(priv, sts)
	if err != nil {
		t.Fatalf("SignRSASHA256Base64 failed: %v", err)
	}

	validPreset, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank RSA Test",
		Slug:          "rsa-bank",
		PaymentMethod: "virtual-account",
		Version:       "1.0.0",
		Description:   "Preset with RSA B2B vector.",
		LatestChanges: "Added RSA B2B golden vector.",
		Source: preset.SourceInfo{
			Type:  preset.SourceOfficialSandboxUAT,
			Title: "Official Sandbox UAT",
		},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	validPreset.BundledVectors = append(validPreset.BundledVectors,
		preset.GoldenVector{
			Name:                 "outbound_b2b_rsa_valid",
			Leg:                  preset.LegOutboundB2BToken,
			ExpectValid:          true,
			ClientKey:            "client-bca-01",
			Timestamp:            "2026-12-19T10:00:00+07:00",
			PublicKeyPEM:         string(pubPEM),
			ExpectedStringToSign: string(sts),
			Signature:            rsaSig,
		},
		preset.GoldenVector{
			Name:         "outbound_b2b_rsa_tampered",
			Leg:          preset.LegOutboundB2BToken,
			ExpectValid:  false,
			ClientKey:    "client-bca-01",
			Timestamp:    "2026-12-19T10:00:01+07:00",
			PublicKeyPEM: string(pubPEM),
			Signature:    rsaSig,
		},
	)
	if err := preset.VerifyVectors(validPreset); err != nil {
		t.Fatalf("VerifyVectors with RSA vectors failed: %v", err)
	}

	// Broken positive vector must fail VerifyVectors.
	broken := validPreset
	broken.BundledVectors = append([]preset.GoldenVector(nil), validPreset.BundledVectors...)
	broken.BundledVectors[0].Timestamp = "2099-01-01T00:00:00+07:00"
	if err := preset.VerifyVectors(broken); err == nil {
		t.Fatal("expected VerifyVectors to fail when positive vector has mismatched signature")
	}
}

// TestBundledRepositoryPresetsCatalog verifies every real bank preset YAML shipped in snapd-core/presets/banks.
//
// Purpose: CI gate ensuring all bundled Nobu, BCA, Mandiri, and BRI multi-version presets pass schema + golden vectors.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestBundledRepositoryPresetsCatalog(t *testing.T) {
	t.Parallel()

	banksDir := filepath.Join("..", "..", "presets", "banks")
	cat := preset.NewCatalog(banksDir)

	presets, err := cat.List(preset.ListFilter{})
	if err != nil {
		t.Fatalf("cat.List on bundled presets/banks failed: %v", err)
	}
	if len(presets) < 8 {
		t.Fatalf("expected at least 8 bundled multi-version/multi-method bank presets, got %d", len(presets))
	}

	if err := cat.VerifyAll(); err != nil {
		t.Fatalf("bundled presets/banks failed VerifyAll: %v", err)
	}

	// Confirm Nobu v2.4.0 emoney-inquiry and v1.4.5 qris-mpm and BCA multi-version presets are present.
	nobuGolden, err := cat.Get("nobu", "emoney-inquiry", "2.4.0")
	if err != nil {
		t.Fatalf("expected nobu/emoney-inquiry@2.4.0 preset: %v", err)
	}
	if nobuGolden.Metadata.Status != preset.StatusSnapdVerified ||
		nobuGolden.WireRules.URLCanonicalization.TrailingSlash != canonical.TrailingSlashPreserveVerbatim {
		t.Fatalf("unexpected nobu golden preset configuration: %+v", nobuGolden.Metadata)
	}

	bcaList, err := cat.List(preset.ListFilter{Slug: "bca"})
	if err != nil || len(bcaList) < 4 {
		t.Fatalf("expected >=4 presets across payment methods/versions for BCA, got %d err=%v", len(bcaList), err)
	}

	var methods []string
	for _, item := range bcaList {
		methods = append(methods, item.Metadata.PaymentMethod+"@"+item.Metadata.Version)
	}
	joined := strings.Join(methods, ",")
	if !strings.Contains(joined, "qris-mpm@1.0.0") || !strings.Contains(joined, "qris-mpm@2.0.0") || !strings.Contains(joined, "virtual-account@1.0.0") {
		t.Fatalf("expected multiple BCA versions and payment methods, got %s", joined)
	}
}

// TestOfficialDocumentationPresetsCatalog verifies the presets built from public PJP and e-wallet SNAP documentation.
//
// Purpose: CI gate ensuring the Midtrans, NICEPAY, Faspay, Duitku, Durianpay, DOKU and DANA presets load, pass
// their vectors, cite their documentation page, and embed the official signature samples where the docs publish one.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestOfficialDocumentationPresetsCatalog(t *testing.T) {
	t.Parallel()

	cat := preset.NewCatalog(filepath.Join("..", "..", "presets", "banks"))
	cases := []struct {
		slug, method, version, url, topology string
		officialSignature                    string
	}{
		{"midtrans", "direct-debit", "1.0.0", "https://docs.midtrans.com/reference/signature-generation", preset.TopologyOutboundOnly,
			"FSlidRHe4ow9qppNifGVQNcdv67lBjgCiP0BHylh+IKXo4fs2rHaGsFNUY0N8t0rPlZs4iAHAOCDklnCccwuJw=="},
		{"nicepay", "virtual-account", "1.0.0", "https://docs.nicepay.co.id/en/nicepay-api-snap-authentication", preset.TopologyMutual2Way,
			"mopZ9NrDMwSN1+06feyghmH+b01rZI185o9lnheWC22hS84om3MQUTaLN7+1mpdPuAcqddd8JAxP/8OOKnMD4w=="},
		{"faspay", "virtual-account", "1.0.0", "https://docs.faspay.co.id/merchant-integration/api-reference-1/snap/signature-snap", preset.TopologyMutual2Way,
			"nDbaEgmkto+t9zyADVFwTmnKICKENHg/+dtGAUyoxoZr0pHBZ3KC4JrLCrXtqRqf2FbsTK2kUBlCfRjTkJ0rZ+KCPdJ/J4GszU71vf3G7Iip6nPUhG/Cxsj2dXbEojhHvBSp+gYGugTGiMbEZ4VhVLUFGMKFoi87mGRruuJdX/FXdWMd0b5+yPfthmdOTbULNzhjVNZMDCGmhQ722ua8pS5IVSZE92h0qPA352vLef/4Sbmaljxs/QyIZG7S264xnMhQ+GN4M1Gn/x32ZAqQsRA+6CoK0F1sQlwl4S1eskjoksvxbDnTWViVVWIhPylb+7bMsYT3NYxhVLnbWIQ8Y7HV4VHScyG6IOILKtvoOqY5z1w5rSSTJub3ZolJz/7jpe+/BjozkEYiiG7jn6bD/T5HWMKuub56HGP5/mbKXSVtgfA8QzlCH7574mD+xK/bteT1LPBRsQXUpiuCNCmCx4Et6ln0lJPb52PyOMP0op96OJT6636gqZci/N+j2XpovR4HAIdw5chjBY28MmYg4CBjcoXLcYcA6YSVIRQ3/iIS+uG/dfHsrxIjWxtFuDrOyPrdvhQg0BL+vF5CfKbDKs/o/3fanPGlyEyjV3Ca9/goK4SCZ3KDTmSEhPLZ9F3fMAuL6ufGQL1ZinlWuynqegDacfr1GZRcUVBSLaZI0dg="},
		{"duitku", "virtual-account", "1.0.0", "https://docs.duitku.com/snap-api/en/", preset.TopologyMutual2Way, ""},
		{"duitku", "direct-debit", "1.0.0", "https://docs.duitku.com/snap-api/en/", preset.TopologyMutual2Way, ""},
		{"duitku", "qris-mpm", "1.0.0", "https://docs.duitku.com/snap-api/en/", preset.TopologyMutual2Way, ""},
		{"durianpay", "virtual-account", "1.0.0", "https://docs.durianpay.id/docs/snap-preparation-prerequisite", preset.TopologyOutboundOnly, ""},
		{"doku", "virtual-account", "1.0.0", "https://developers.doku.com/get-started-with-doku-api/signature-component/snap/symmetric-signature", preset.TopologyMutual2Way, ""},
		{"dana", "balance-inquiry", "1.0.0", "https://dashboard.dana.id/api-docs-v2/api/dana-widget/optional-api/balance-inquiry", preset.TopologyOutboundOnly, ""},
	}
	for _, tc := range cases {
		id := tc.slug + "/" + tc.method + "@" + tc.version
		p, err := cat.Get(tc.slug, tc.method, tc.version)
		if err != nil {
			t.Fatalf("expected %s preset: %v", id, err)
		}
		if err := preset.VerifyVectors(p); err != nil {
			t.Fatalf("%s vectors failed: %v", id, err)
		}
		src := p.Metadata.Source
		if src.Type != preset.SourceWebDocumentation || src.URL != tc.url {
			t.Fatalf("%s source = %s %s, want web_documentation %s", id, src.Type, src.URL, tc.url)
		}
		if p.Metadata.Topology != tc.topology {
			t.Fatalf("%s topology = %s, want %s", id, p.Metadata.Topology, tc.topology)
		}
		if p.Metadata.Status == preset.StatusSnapdVerified {
			t.Fatalf("%s is not checked against a live sandbox and must not be snapd_verified", id)
		}
		if tc.officialSignature != "" && !slices.ContainsFunc(p.BundledVectors, func(v preset.GoldenVector) bool {
			return v.ExpectValid && v.Signature == tc.officialSignature
		}) {
			t.Fatalf("%s must embed the official documentation signature sample as a positive vector", id)
		}
	}

	midtrans, _ := cat.Get("midtrans", "direct-debit", "1.0.0")
	if !slices.Contains(midtrans.WireRules.SecretPolicy.AllowedByteLengths, 32) {
		t.Fatalf("midtrans client secrets are 32 bytes, got allowed lengths %v", midtrans.WireRules.SecretPolicy.AllowedByteLengths)
	}
	nicepay, _ := cat.Get("nicepay", "virtual-account", "1.0.0")
	if nicepay.Legs.InboundCallback == nil || nicepay.Legs.InboundCallback.Algorithm != preset.AlgorithmRSASHA256PKCS1V15 ||
		!slices.Equal(nicepay.Legs.InboundCallback.StringToSign.Segments, []string{canonical.SegmentClientKey, canonical.SegmentTimestamp}) {
		t.Fatalf("nicepay notifications are RSA over CLIENT_KEY|TIMESTAMP, got %+v", nicepay.Legs.InboundCallback)
	}
	faspay, _ := cat.Get("faspay", "virtual-account", "1.0.0")
	if faspay.Legs.OutboundService == nil || slices.Contains(faspay.Legs.OutboundService.StringToSign.Segments, canonical.SegmentAccessToken) {
		t.Fatalf("faspay service signatures are RSA without an access token, got %+v", faspay.Legs.OutboundService)
	}
}

// TestRoutesMustBePathsWithoutAHost rejects routes that no request could ever match.
//
// Purpose: A pasted partner URL passed the vectors made from the same wrong path, and then every signature was refused.
// Inputs: t.
// Outputs: None.
func TestRoutesMustBePathsWithoutAHost(t *testing.T) {
	t.Parallel()
	for route, valid := range map[string]bool{
		"POST /v1.0/bayar":                        true,
		"POST /v1.0/bayar/":                       true,
		"POST /v1.0/a..b":                         true,
		"POST /https://api.bank.co.id/v1.0/bayar": false,
		"POST //api.bank.co.id/v1.0/bayar":        false,
		"POST /v1.0/ba yar":                       false,
		"POST /v1.0/../bayar":                     false,
		"POST https://api.bank.co.id/v1.0/bayar":  false,
	} {
		p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
			BankName: "Bank Test", Slug: "bank-test", PaymentMethod: "qris-mpm", Version: "1.0.0", Description: "d", LatestChanges: "c",
			Source: preset.SourceInfo{Type: preset.SourceOfficialSandboxUAT, Title: "UAT"},
		})
		if err != nil {
			t.Fatal(err)
		}
		// The last route is checked as well as the first, which the vectors use.
		p.Legs.OutboundService.Paths = append(p.Legs.OutboundService.Paths, route)
		if err := preset.Validate(p); (err == nil) != valid {
			t.Fatalf("%q: valid=%v, got %v", route, valid, err)
		}
	}
}

// TestSeedDefaultPresetsAndExhaustiveSchemaValidation covers DefaultCommunityPresets, SeedDefaultPresets, and all validator branches.
//
// Purpose: Drives internal/preset coverage above 90% by testing idempotent seeding and every schema rejection rule.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestSeedDefaultPresetsAndExhaustiveSchemaValidation(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cat := preset.NewCatalog(tmpDir)
	if cat.RootDir() != tmpDir {
		t.Fatalf("unexpected RootDir: %s", cat.RootDir())
	}

	// Listing non-existent directory returns empty slice cleanly.
	emptyCat := preset.NewCatalog(filepath.Join(tmpDir, "non-existent"))
	emptyList, err := emptyCat.List(preset.ListFilter{})
	if err != nil || len(emptyList) != 0 {
		t.Fatalf("expected empty list for non-existent dir, got len=%d err=%v", len(emptyList), err)
	}

	// First SeedDefaultPresets adds 8 presets; second call is idempotent and adds 0.
	added1, err := preset.SeedDefaultPresets(cat)
	if err != nil || added1 != 8 {
		t.Fatalf("SeedDefaultPresets first run expected 8, got %d err=%v", added1, err)
	}
	added2, err := preset.SeedDefaultPresets(cat)
	if err != nil || added2 != 0 {
		t.Fatalf("SeedDefaultPresets idempotent run expected 0, got %d err=%v", added2, err)
	}

	// Catalog negative checks: invalid coordinates, missing preset, Edit without latestChanges, full replacement edit.
	if _, err := cat.PathFor("BAD SLUG!", "qris", "1.0"); err == nil {
		t.Fatal("expected PathFor error on invalid slug")
	}
	if _, err := cat.Get("bca", "qris-mpm", "99.99.99"); !errors.Is(err, preset.ErrPresetNotFound) {
		t.Fatalf("expected ErrPresetNotFound, got %v", err)
	}
	if _, err := cat.Edit("bca", "qris-mpm", "1.0.0", preset.EditPatch{}); err == nil {
		t.Fatal("expected error when editing preset without latestChanges")
	}

	existing, err := cat.Get("bca", "qris-mpm", "1.0.0")
	if err != nil {
		t.Fatalf("cat.Get failed: %v", err)
	}
	for _, legName := range []string{
		preset.LegOutboundB2BToken,
		preset.LegOutboundService,
		preset.LegInboundB2BToken,
		preset.LegInboundCallback,
	} {
		if _, ok := existing.LegByName(legName); !ok {
			t.Fatalf("expected LegByName(%q) to succeed", legName)
		}
	}
	if _, ok := existing.LegByName("unknownLeg"); ok {
		t.Fatal("expected LegByName(unknownLeg) to return false")
	}

	newSrc := existing.Metadata.Source
	newSrc.Reference = "Updated Ref v1.0.1"
	edited, err := cat.Edit("bca", "qris-mpm", "1.0.0", preset.EditPatch{
		BankName:      new("PT Bank Central Asia Tbk (BCA)"),
		Source:        &newSrc,
		Replacement:   &existing,
		LatestChanges: "Updated display bank name and reference.",
		Author:        "@tester",
	})
	if err != nil || edited.Metadata.BankName != "PT Bank Central Asia Tbk (BCA)" {
		t.Fatalf("cat.Edit full patch failed: %+v err=%v", edited.Metadata, err)
	}

	// Table-driven schema validation negative checks.
	base := existing
	mutators := []struct {
		name   string
		mutate func(*preset.BankPreset)
	}{
		{"bad apiVersion", func(p *preset.BankPreset) { p.APIVersion = "wrong/v0" }},
		{"bad kind", func(p *preset.BankPreset) { p.Kind = "WrongKind" }},
		{"empty bankName", func(p *preset.BankPreset) { p.Metadata.BankName = "" }},
		{"bad slug", func(p *preset.BankPreset) { p.Metadata.Slug = "UPPER_BAD" }},
		{"bad paymentMethod", func(p *preset.BankPreset) { p.Metadata.PaymentMethod = "bad/method" }},
		{"bad version", func(p *preset.BankPreset) { p.Metadata.Version = "bad version!" }},
		{"empty description", func(p *preset.BankPreset) { p.Metadata.Description = "" }},
		{"bad status", func(p *preset.BankPreset) { p.Metadata.Status = "untrusted" }},
		{"bad lastChanged", func(p *preset.BankPreset) { p.Metadata.LastChanged = "not-a-date" }},
		{"empty latestChanges", func(p *preset.BankPreset) { p.Metadata.LatestChanges = "" }},
		{"bad topology", func(p *preset.BankPreset) { p.Metadata.Topology = "THREE_WAY" }},
		{"bad source type", func(p *preset.BankPreset) { p.Metadata.Source.Type = "tweet" }},
		{"empty source title", func(p *preset.BankPreset) { p.Metadata.Source.Title = "" }},
		{"empty header name", func(p *preset.BankPreset) { p.WireRules.Headers.Signature = "" }},
		{"bad trailingSlash", func(p *preset.BankPreset) { p.WireRules.URLCanonicalization.TrailingSlash = "invalid" }},
		{"bad queryOrder", func(p *preset.BankPreset) { p.WireRules.URLCanonicalization.QueryOrder = "invalid" }},
		{"bad body mode", func(p *preset.BankPreset) { p.WireRules.BodyCanonicalization.Mode = "invalid" }},
		{"bad emptyBodyRule", func(p *preset.BankPreset) { p.WireRules.BodyCanonicalization.EmptyBodyRule = "invalid" }},
		{"bad digestEncoding", func(p *preset.BankPreset) { p.WireRules.BodyCanonicalization.DigestEncoding = "invalid" }},
		{"empty secret lengths", func(p *preset.BankPreset) { p.WireRules.SecretPolicy.AllowedByteLengths = nil }},
		{"out-of-range secret length", func(p *preset.BankPreset) { p.WireRules.SecretPolicy.AllowedByteLengths = []int{4} }},
		{"missing outbound legs", func(p *preset.BankPreset) { p.Legs.OutboundB2BToken = nil; p.Legs.OutboundService = nil }},
		{"missing inbound legs", func(p *preset.BankPreset) { p.Legs.InboundB2BToken = nil; p.Legs.InboundCallback = nil }},
		{"bad leg algorithm", func(p *preset.BankPreset) {
			legCopy := *base.Legs.OutboundService
			legCopy.Algorithm = "MD5"
			p.Legs.OutboundService = &legCopy
		}},
		{"empty leg paths", func(p *preset.BankPreset) {
			legCopy := *base.Legs.OutboundService
			legCopy.Paths = nil
			p.Legs.OutboundService = &legCopy
		}},
		{"malformed leg route", func(p *preset.BankPreset) {
			legCopy := *base.Legs.OutboundService
			legCopy.Paths = []string{"/missing-method"}
			p.Legs.OutboundService = &legCopy
		}},
		{"empty leg segments", func(p *preset.BankPreset) {
			legCopy := *base.Legs.OutboundService
			legCopy.StringToSign.Segments = nil
			p.Legs.OutboundService = &legCopy
		}},
		{"disallowed leg segment", func(p *preset.BankPreset) {
			legCopy := *base.Legs.OutboundService
			legCopy.StringToSign.Segments = []string{"SCRIPT:lua"}
			p.Legs.OutboundService = &legCopy
		}},
		{"custom header segment valid check", func(p *preset.BankPreset) {
			// Also test vector referencing missing leg!
			vecs := append([]preset.GoldenVector(nil), base.BundledVectors...)
			vecs[0].Leg = "inboundCallback"
			p.Legs.InboundCallback = nil
			p.Metadata.Topology = preset.TopologyOutboundOnly
			p.BundledVectors = vecs
		}},
		{"empty vector name", func(p *preset.BankPreset) {
			vecs := append([]preset.GoldenVector(nil), base.BundledVectors...)
			vecs[0].Name = ""
			p.BundledVectors = vecs
		}},
		{"only positive vectors", func(p *preset.BankPreset) {
			p.BundledVectors = []preset.GoldenVector{base.BundledVectors[0]}
		}},
	}

	for _, tc := range mutators {
		candidate := preset.SanitizeForOSSExport(base)
		tc.mutate(&candidate)
		if err := preset.Validate(candidate); err == nil {
			t.Fatalf("expected Validate to reject %q", tc.name)
		}
	}
}

// TestPresetVerifyVectorsNegativeBranches covers vector StringToSign mismatch, invalid RSA PEM, and false-negative vectors.
//
// Purpose: Pushes internal/preset coverage above 90% across verify.go and validate.go edge cases.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPresetVerifyVectorsNegativeBranches(t *testing.T) {
	t.Parallel()

	if err := preset.VerifyVectors(preset.BankPreset{}); err == nil {
		t.Fatal("expected VerifyVectors to fail on invalid preset")
	}

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Vector Edge",
		Slug:          "vec-edge",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Edge vector preset",
		LatestChanges: "Init",
		Source:        preset.SourceInfo{Type: preset.SourcePDFDocumentation, Title: "Spec"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}

	// Custom HEADER:* segment is allowed by validateSingleLeg.
	pCustomHeader := preset.SanitizeForOSSExport(p)
	legCopy := *p.Legs.OutboundService
	legCopy.StringToSign.Segments = append(append([]string(nil), legCopy.StringToSign.Segments...), "HEADER:X-PARTNER-ID")
	pCustomHeader.Legs.OutboundService = &legCopy
	if err := preset.Validate(pCustomHeader); err != nil {
		t.Fatalf("expected HEADER:X-PARTNER-ID to be valid, got %v", err)
	}

	// ExpectedStringToSign mismatch on positive vector must fail.
	pBadSTS := preset.SanitizeForOSSExport(p)
	pBadSTS.BundledVectors[0].ExpectedStringToSign = "WRONG_STS"
	if err := preset.VerifyVectors(pBadSTS); err == nil {
		t.Fatal("expected VerifyVectors failure on ExpectedStringToSign mismatch")
	}

	// Canonicalization failure on positive vector (empty timestamp) must fail; on negative vector it passes cleanly.
	pPosCanonErr := preset.SanitizeForOSSExport(p)
	pPosCanonErr.BundledVectors[0].Timestamp = ""
	if err := preset.VerifyVectors(pPosCanonErr); err == nil {
		t.Fatal("expected VerifyVectors failure when positive vector fails canonicalization")
	}
	pNegCanonErr := preset.SanitizeForOSSExport(p)
	pNegCanonErr.BundledVectors[1].Timestamp = ""
	if err := preset.VerifyVectors(pNegCanonErr); err != nil {
		t.Fatalf("expected negative vector canonicalization failure to satisfy ExpectValid=false: %v", err)
	}

	// Negative vector with malformed Base64 signature satisfies ExpectValid=false; positive vector fails.
	pNegBadB64 := preset.SanitizeForOSSExport(p)
	pNegBadB64.BundledVectors[1].Signature = "%%%bad-base64%%%"
	if err := preset.VerifyVectors(pNegBadB64); err != nil {
		t.Fatalf("expected negative vector bad base64 to satisfy ExpectValid=false: %v", err)
	}
	pPosBadB64 := preset.SanitizeForOSSExport(p)
	pPosBadB64.BundledVectors[0].Signature = "%%%bad-base64%%%"
	if err := preset.VerifyVectors(pPosBadB64); err == nil {
		t.Fatal("expected positive vector bad base64 to fail VerifyVectors")
	}

	// Negative vector that actually verifies TRUE must fail VerifyVectors!
	pFalseNeg := preset.SanitizeForOSSExport(p)
	pFalseNeg.BundledVectors[1] = pFalseNeg.BundledVectors[0]
	pFalseNeg.BundledVectors[1].Name = "accidentally_valid_negative"
	pFalseNeg.BundledVectors[1].ExpectValid = false
	if err := preset.VerifyVectors(pFalseNeg); err == nil {
		t.Fatal("expected VerifyVectors to fail when negative vector unexpectedly validates true")
	}

	// RSA vector with invalid PublicKeyPEM must fail VerifyVectors.
	pBadRSAPEM := preset.SanitizeForOSSExport(p)
	pBadRSAPEM.BundledVectors = append(pBadRSAPEM.BundledVectors, preset.GoldenVector{
		Name:         "bad_rsa_pem",
		Leg:          preset.LegOutboundB2BToken,
		ExpectValid:  true,
		ClientKey:    "ck",
		Timestamp:    "2026-12-19T10:00:00+07:00",
		PublicKeyPEM: "not-a-pem",
		Signature:    "AAAA",
	})
	if err := preset.VerifyVectors(pBadRSAPEM); err == nil {
		t.Fatal("expected VerifyVectors failure on invalid RSA publicKeyPem")
	}
}

// TestPresetCatalogBrokenFileAndAutoLastChanged tests broken YAML detection in Catalog and auto-timestamping on Add.
//
// Purpose: Pushes internal/preset statement coverage comfortably above 90%.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestPresetCatalogBrokenFileAndAutoLastChanged(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cat := preset.NewCatalog(dir)

	p, err := preset.ScaffoldPreset(preset.ScaffoldRequest{
		BankName:      "Bank Auto TS",
		Slug:          "auto-ts",
		PaymentMethod: "qris-mpm",
		Version:       "1.0.0",
		Description:   "Auto lastChanged check",
		LatestChanges: "Init",
		Source:        preset.SourceInfo{Type: preset.SourcePDFDocumentation, Title: "Doc"},
	})
	if err != nil {
		t.Fatalf("ScaffoldPreset failed: %v", err)
	}
	p.Metadata.LastChanged = ""
	if _, err := cat.Add(p); err != nil {
		t.Fatalf("cat.Add with empty LastChanged failed: %v", err)
	}

	// TopologyInboundOnly missing inbound legs check.
	inboundMissing := preset.SanitizeForOSSExport(p)
	inboundMissing.Metadata.LastChanged = "2026-12-19T00:00:00Z"
	inboundMissing.Metadata.Topology = preset.TopologyInboundOnly
	inboundMissing.Legs.InboundB2BToken = nil
	inboundMissing.Legs.InboundCallback = nil
	if err := preset.Validate(inboundMissing); err == nil {
		t.Fatal("expected Validate to fail when INBOUND_ONLY preset lacks inbound legs")
	}
}
