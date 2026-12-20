package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/snapd-cloud/snapd/pkg/preset"
)

// Purpose: Check setup and serialization failures preserve the original error.
// Inputs: Pool factory and preset encoder returning a known failure.
// Outputs: Fails when errors disappear or partially serialized values escape.
func TestSetupAndEncodingFailures(t *testing.T) {
	failure := errors.New("unavailable")
	if mapDBError(nil) != nil {
		t.Fatal("nil error changed")
	}
	_, err := openPostgres(t.Context(), "postgres://localhost/test", func(context.Context, *pgxpool.Config) (*pgxpool.Pool, error) { return nil, failure })
	if !errors.Is(err, failure) {
		t.Errorf("pool setup: %v", err)
	}
	presets, err := preset.DefaultCommunityPresets()
	if err != nil {
		t.Fatal(err)
	}
	raw, hash, _, _, err := preparePresetColumns(presets[0], func(preset.BankPreset) ([]byte, error) { return nil, failure })
	if !errors.Is(err, failure) || raw != "" || hash != "" {
		t.Fatal("encoding failure not propagated")
	}
	invalid := presets[0]
	invalid.Metadata.LastChanged = "yesterday"
	if _, _, _, _, err := preparePresetColumns(invalid, preset.MarshalYAML); !errors.Is(err, preset.ErrInvalidPreset) {
		t.Fatalf("bad timestamp: %v", err)
	}
}
