package app

import (
	"testing"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestGraceDefaultsFromEnv checks parsing and fallback of the per-environment rotation grace defaults.
//
// Purpose: Self-hosted operators set Sandbox and Production grace windows at deploy time; bad values fail at boot.
// Inputs: t.
// Outputs: None.
func TestGraceDefaultsFromEnv(t *testing.T) {
	env := map[string]string{"SNAP_ROTATION_GRACE_HOURS_PRODUCTION": " 168 "}
	get := func(k string) string { return env[k] }
	sbx, err := graceHoursFromEnv(get, "SNAP_ROTATION_GRACE_HOURS_SANDBOX")
	if err != nil || sbx != nil {
		t.Fatalf("unset sandbox: %v %v", sbx, err)
	}
	prod, err := graceHoursFromEnv(get, "SNAP_ROTATION_GRACE_HOURS_PRODUCTION")
	if err != nil || *prod != 168 {
		t.Fatalf("production: %v %v", prod, err)
	}
	fn := graceDefault(EnvConfig{ProductionGraceHours: prod})
	if fn(t.Context(), store.EnvSandbox) != 24 || fn(t.Context(), store.EnvProduction) != 168 {
		t.Fatal("grace default fallback")
	}
	for _, bad := range []string{"-1", "721", "1d"} {
		env["SNAP_ROTATION_GRACE_HOURS_SANDBOX"] = bad
		if _, err := graceHoursFromEnv(get, "SNAP_ROTATION_GRACE_HOURS_SANDBOX"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
		if _, err := ConfigFromLookup(func(k string) string {
			if k == "SNAP_DATABASE_URL" {
				return "postgres://x"
			}
			return env[k]
		}); err == nil {
			t.Fatalf("ConfigFromLookup accepted %q", bad)
		}
	}
	env["SNAP_ROTATION_GRACE_HOURS_SANDBOX"] = "0"
	env["SNAP_ROTATION_GRACE_HOURS_PRODUCTION"] = "x"
	if _, err := ConfigFromLookup(func(k string) string {
		if k == "SNAP_DATABASE_URL" {
			return "postgres://x"
		}
		return env[k]
	}); err == nil {
		t.Fatal("bad production value accepted")
	}
}
