package preset

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ListFilter specifies optional criteria when enumerating bank presets from a Catalog.
type ListFilter struct {
	Slug          string
	PaymentMethod string
	Status        string
}

// EditPatch defines contributor edits to apply to an existing (slug, paymentMethod, version) BankPreset.
type EditPatch struct {
	BankName      *string
	Description   *string
	Status        *string
	Source        *SourceInfo
	Replacement   *BankPreset
	LatestChanges string
	Author        string
	Now           time.Time
}

// Catalog manages filesystem-backed bank preset YAML contributions organized under <root>/<slug>/<paymentMethod>/<version>.yaml.
type Catalog struct {
	rootDir string
}

// NewCatalog creates a Catalog rooted at rootDir (typically "presets/banks").
//
// Purpose: Initializes a filesystem contribution manager for multi-version, multi-payment-method SNAP bank presets.
// Inputs: rootDir (filesystem directory containing bank slug folders).
// Outputs: *Catalog instance.
func NewCatalog(rootDir string) *Catalog {
	return &Catalog{rootDir: rootDir}
}

// RootDir returns the base directory managed by the Catalog.
//
// Purpose: Exposes the catalog root path for CLI diagnostics and sync jobs.
// Inputs: None.
// Outputs: Filesystem root directory path string.
func (c *Catalog) RootDir() string {
	return c.rootDir
}

// PathFor computes the canonical YAML file path `<root>/<slug>/<paymentMethod>/<version>.yaml`.
//
// Purpose: Maps (slug, paymentMethod, version) deterministically to a safe path inside the catalog directory.
// Inputs: slug (bank slug), paymentMethod (SNAP payment method slug), version (spec version string).
// Outputs: Clean filesystem path string, or ErrInvalidPreset if identifiers are malformed.
func (c *Catalog) PathFor(slug, paymentMethod, version string) (string, error) {
	normSlug := strings.ToLower(strings.TrimSpace(slug))
	normMethod := strings.ToLower(strings.TrimSpace(paymentMethod))
	normVer := strings.TrimSpace(version)
	if !slugPattern.MatchString(normSlug) || !slugPattern.MatchString(normMethod) || !versionPattern.MatchString(normVer) {
		return "", fmt.Errorf("%w: invalid slug/paymentMethod/version coordinates (%q, %q, %q)", ErrInvalidPreset, slug, paymentMethod, version)
	}
	return filepath.Join(c.rootDir, normSlug, normMethod, normVer+".yaml"), nil
}

// Get loads, parses, and validates a specific bank preset version from the Catalog.
//
// Purpose: Retrieves a single (slug, paymentMethod, version) preset definition from disk.
// Inputs: slug (bank slug), paymentMethod (payment method slug), version (spec version).
// Outputs: Validated BankPreset, or ErrPresetNotFound / ErrInvalidPreset.
func (c *Catalog) Get(slug, paymentMethod, version string) (BankPreset, error) {
	filePath, err := c.PathFor(slug, paymentMethod, version)
	if err != nil {
		return BankPreset{}, err
	}
	return readPresetFile(filePath, slug, paymentMethod, version)
}

// Purpose: Load a preset at an already validated catalog path.
// Inputs: Resolved filename and original coordinates for missing-file errors.
// Outputs: Parsed and validated preset or an I/O or schema error.
func readPresetFile(filePath, slug, paymentMethod, version string) (BankPreset, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BankPreset{}, fmt.Errorf("%w: %s/%s@%s", ErrPresetNotFound, slug, paymentMethod, version)
		}
		return BankPreset{}, fmt.Errorf("preset: read %s: %w", filePath, err)
	}
	p, err := ParseYAML(raw)
	if err != nil {
		return BankPreset{}, fmt.Errorf("%s: %w", filePath, err)
	}
	if err := Validate(p); err != nil {
		return BankPreset{}, fmt.Errorf("%s: %w", filePath, err)
	}
	return p, nil
}

// Add validates, vector-verifies, and atomically writes a new BankPreset contribution into the Catalog.
//
// Purpose: Enables open-source contributors to register a new bank, payment method, or spec version safely.
// Inputs: p (BankPreset to add).
// Outputs: Written YAML file path string, or ErrPresetAlreadyExists / validation / vector error.
func (c *Catalog) Add(p BankPreset) (string, error) {
	if strings.TrimSpace(p.Metadata.LastChanged) == "" {
		p.Metadata.LastChanged = time.Now().UTC().Format(time.RFC3339)
	}
	targetPath, err := c.PathFor(p.Metadata.Slug, p.Metadata.PaymentMethod, p.Metadata.Version)
	if err != nil {
		return "", err
	}
	if err := VerifyVectors(p); err != nil {
		return "", err
	}

	if _, statErr := os.Stat(targetPath); statErr == nil {
		return "", fmt.Errorf("%w: %s", ErrPresetAlreadyExists, p.ID())
	}

	if err := writePresetAtomically(targetPath, p); err != nil {
		return "", err
	}
	return targetPath, nil
}

// Edit updates an existing BankPreset contribution, bumps lastChanged, appends changelog history, and re-verifies vectors.
//
// Purpose: Allows contributors and maintainers to refine presets or promote status to snapd_verified safely.
// Inputs: slug, paymentMethod, version (target coordinates), patch (EditPatch with changes and LatestChanges summary).
// Outputs: Updated and persisted BankPreset, or error if not found or invalid after patching.
func (c *Catalog) Edit(slug, paymentMethod, version string, patch EditPatch) (BankPreset, error) {
	return c.edit(slug, paymentMethod, version, patch, writePresetAtomically)
}

// Purpose: Validate edits before passing the replacement to the atomic writer.
// Inputs: Catalog coordinates, patch and destination writer.
// Outputs: Committed preset or validation or filesystem error.
func (c *Catalog) edit(slug, paymentMethod, version string, patch EditPatch, write func(string, BankPreset) error) (BankPreset, error) {
	targetPath, err := c.PathFor(slug, paymentMethod, version)
	if err != nil {
		return BankPreset{}, err
	}
	existing, err := readPresetFile(targetPath, slug, paymentMethod, version)
	if err != nil {
		return BankPreset{}, err
	}
	if strings.TrimSpace(patch.LatestChanges) == "" {
		return BankPreset{}, fmt.Errorf("%w: latestChanges summary is required when editing a preset", ErrInvalidPreset)
	}

	next := existing
	if patch.Replacement != nil {
		next = *patch.Replacement
		next.Metadata.Slug = existing.Metadata.Slug
		next.Metadata.PaymentMethod = existing.Metadata.PaymentMethod
		next.Metadata.Version = existing.Metadata.Version
		if len(next.Metadata.Changelog) == 0 {
			next.Metadata.Changelog = slices.Clone(existing.Metadata.Changelog)
		}
	}
	if patch.BankName != nil {
		next.Metadata.BankName = strings.TrimSpace(*patch.BankName)
	}
	if patch.Description != nil {
		next.Metadata.Description = strings.TrimSpace(*patch.Description)
	}
	if patch.Status != nil {
		next.Metadata.Status = strings.TrimSpace(*patch.Status)
	}
	if patch.Source != nil {
		next.Metadata.Source = *patch.Source
	}

	now := patch.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339)
	next.Metadata.LastChanged = ts
	next.Metadata.LatestChanges = strings.TrimSpace(patch.LatestChanges)
	next.Metadata.Changelog = append(slices.Clone(next.Metadata.Changelog), ChangelogEntry{
		Date:    ts,
		Author:  strings.TrimSpace(patch.Author),
		Summary: next.Metadata.LatestChanges,
	})

	if err := VerifyVectors(next); err != nil {
		return BankPreset{}, err
	}

	if err := write(targetPath, next); err != nil {
		return BankPreset{}, err
	}
	return next, nil
}

// List walks the catalog directory, parses all `.yaml` presets, applies filter, and returns them deterministically sorted.
//
// Purpose: Enumerates available bank presets across multiple banks, payment methods, versions, and verification statuses.
// Inputs: filter (ListFilter with optional Slug, PaymentMethod, and Status criteria).
// Outputs: Sorted []BankPreset slice, or error if any preset YAML in the directory is malformed.
func (c *Catalog) List(filter ListFilter) ([]BankPreset, error) {
	if _, err := os.Stat(c.rootDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	var out []BankPreset
	err := filepath.WalkDir(c.rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || (!strings.HasSuffix(d.Name(), ".yaml") && !strings.HasSuffix(d.Name(), ".yml")) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("preset: read %s: %w", path, err)
		}
		p, err := ParseYAML(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := Validate(p); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}

		if filter.Slug != "" && !strings.EqualFold(p.Metadata.Slug, filter.Slug) {
			return nil
		}
		if filter.PaymentMethod != "" && !strings.EqualFold(p.Metadata.PaymentMethod, filter.PaymentMethod) {
			return nil
		}
		if filter.Status != "" && !strings.EqualFold(p.Metadata.Status, filter.Status) {
			return nil
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(out, func(a, b BankPreset) int {
		return cmp.Or(
			cmp.Compare(a.Metadata.Slug, b.Metadata.Slug),
			cmp.Compare(a.Metadata.PaymentMethod, b.Metadata.PaymentMethod),
			cmp.Compare(a.Metadata.Version, b.Metadata.Version),
		)
	})
	return out, nil
}

// VerifyAll loads every preset in the Catalog and executes all schema checks and golden test vectors.
//
// Purpose: Serves as the CI gate (`snapd-cli preset verify`) for community pull requests to presets/banks/.
// Inputs: None.
// Outputs: nil if every YAML file in the catalog passes schema + vector verification, or first error encountered.
func (c *Catalog) VerifyAll() error {
	all, err := c.List(ListFilter{})
	if err != nil {
		return err
	}
	for _, p := range all {
		if err := VerifyVectors(p); err != nil {
			return err
		}
	}
	return nil
}

// writePresetAtomically serializes a sanitized BankPreset to a temporary sibling file and renames it into place.
//
// Purpose: Prevents truncated or partially written YAML files during concurrent reads or interrupted CLI edits.
// Inputs: targetPath (destination .yaml path), p (BankPreset to persist).
// Outputs: nil on success, or filesystem/serialization error.
func writePresetAtomically(targetPath string, p BankPreset) error {
	return writeCatalogFile(targetPath, p, MarshalYAML, os.CreateTemp)
}

// Purpose: Stage a serialized preset in its destination directory before atomic publication.
// Inputs: Path, preset, YAML encoder and temporary file factory.
// Outputs: A committed file or a serialization or filesystem error.
func writeCatalogFile(targetPath string, p BankPreset, encode func(BankPreset) ([]byte, error), create func(string, string) (*os.File, error)) error {
	raw, err := encode(SanitizeForOSSExport(p))
	if err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("preset: mkdir %s: %w", dir, err)
	}
	tmp, err := create(dir, ".preset-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("preset: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	_, writeErr := tmp.Write(raw)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return fmt.Errorf("preset: persist temp file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("preset: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("preset: atomic rename to %s: %w", targetPath, err)
	}
	return nil
}
