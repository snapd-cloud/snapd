package app_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/internal/app"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var appPGConnString string

// TestMain starts a PostgreSQL 17 Testcontainer for daemon bootstrap and lifecycle tests.
//
// Purpose: Validates full `snapd` daemon startup, preset sync, HTTP serving, and graceful shutdown on real Postgres.
// Inputs: m (*testing.M) Go test runner.
// Outputs: Terminates container and exits with suite code.
func TestMain(m *testing.M) {
	ctx := context.Background()
	pgContainer, err := tcpostgres.Run(
		ctx,
		"postgres:17-alpine",
		tcpostgres.WithDatabase("snapd_app_test"),
		tcpostgres.WithUsername("snapd"),
		tcpostgres.WithPassword("snapd_secret"),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		panic("failed to start postgres testcontainer: " + err.Error())
	}
	connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = pgContainer.Terminate(ctx)
		panic("failed to get postgres connection string: " + err.Error())
	}
	appPGConnString = connStr

	code := m.Run()
	_ = pgContainer.Terminate(ctx)
	os.Exit(code)
}

// TestConfigFromLookupAndDaemonRun tests immutable env parsing, live listener startup, `/healthz`, and graceful shutdown.
//
// Purpose: Verifies `app.ConfigFromLookup` fail-closed checks and `app.Run` clean lifecycle management.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestConfigFromLookupAndDaemonRun(t *testing.T) {
	if _, err := app.ConfigFromLookup(func(string) string { return "" }); err == nil {
		t.Fatal("expected error when SNAP_DATABASE_URL is missing")
	}
	if _, err := app.ConfigFromLookup(func(k string) string {
		if k == "SNAP_DATABASE_URL" {
			return appPGConnString
		}
		return ""
	}); err == nil {
		t.Fatal("expected error when SNAP_KMS_MASTER_KEY is missing")
	}

	kekHex := hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32))
	envMap := map[string]string{
		"SNAP_DATABASE_URL":       appPGConnString,
		"SNAP_KMS_MASTER_KEY":     kekHex,
		"SNAP_PRESETS_DIR":        filepath.Join("..", "..", "presets", "banks"),
		"SNAP_HTTP_ADDR":          "127.0.0.1:0",
		"SNAP_ADMIN_TOKEN":        "adm_boot_tok",
		"SNAP_ESCROW_KEK":         hex.EncodeToString(bytes.Repeat([]byte{0x45}, 32)),
		"SNAP_BUNDLE_SIGNING_KEY": hex.EncodeToString(bytes.Repeat([]byte{0x46}, 32)),
	}
	cfg, err := app.ConfigFromLookup(func(k string) string { return envMap[k] })
	if err != nil || cfg.Escrow == nil || cfg.BundleSigner == nil {
		t.Fatalf("ConfigFromLookup failed: %v", err)
	}

	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- app.Run(runCtx, cfg, readyCh)
	}()

	var boundAddr string
	select {
	case boundAddr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("app.Run exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for app.Run listener")
	}

	resp, err := http.Get("http://" + boundAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil error on graceful shutdown, got %v", err)
	}
}

// TestAppRunStartupErrorBranches verifies fail-closed startup errors when DB, KMS, presets dir, or bind address is invalid.
//
// Purpose: Pushes internal/app coverage above 90% by testing every startup failure guard.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestAppRunStartupErrorBranches(t *testing.T) {
	ctx := t.Context()
	validKEK := hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	if err := app.Run(ctx, app.EnvConfig{
		DatabaseURL:  "postgres://bad:bad@127.0.0.1:1/bad?connect_timeout=1",
		KMSMasterKey: validKEK,
	}, nil); err == nil {
		t.Fatal("expected error for unreachable database in app.Run")
	}

	if err := app.Run(ctx, app.EnvConfig{
		DatabaseURL:  appPGConnString,
		KMSProvider:  "local-vault",
		KMSMasterKey: "invalid-short-key",
	}, nil); err == nil {
		t.Fatal("expected error for invalid KMS master key in app.Run")
	}

	brokenPresetsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenPresetsDir, "broken.yaml"), []byte("invalid: [yaml"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := app.Run(ctx, app.EnvConfig{
		DatabaseURL:  appPGConnString,
		KMSProvider:  "local-vault",
		KMSMasterKey: validKEK,
		PresetsDir:   brokenPresetsDir,
	}, nil); err == nil {
		t.Fatal("expected error when preset catalog contains malformed YAML")
	}

	if err := app.Run(ctx, app.EnvConfig{
		DatabaseURL:  appPGConnString,
		KMSProvider:  "local-vault",
		KMSMasterKey: validKEK,
		HTTPAddr:     "127.0.0.1:99999",
	}, nil); err == nil {
		t.Fatal("expected error on invalid TCP port 99999")
	}
}

// Purpose: Verify startup rejects migration and KMS configuration errors.
// Inputs: Read-only database or invalid AWS endpoint.
// Outputs: Fails if the daemon accepts either configuration.
func TestBootstrapFailures(t *testing.T) {
	t.Setenv("SNAP_AWS_KMS_ENDPOINT", "://invalid")
	for _, suffix := range []string{"&default_transaction_read_only=on", ""} {
		cfg := app.EnvConfig{DatabaseURL: appPGConnString + suffix, KMSProvider: "aws-kms", HTTPAddr: "127.0.0.1:99999"}
		if err := app.Run(t.Context(), cfg, nil); err == nil || strings.Contains(err.Error(), "listen") {
			t.Fatalf("unexpected startup result: %v", err)
		}
	}
}

// TestEscrowKMSConfiguration covers SNAP_ESCROW_KMS_KEY_ID parsing and the startup probe.
//
// Purpose: A KMS escrow key must differ from the runtime key, conflicting settings are refused, and a daemon whose
// escrow KMS key cannot wrap refuses to start instead of failing later on credential saves.
// Inputs: t (*testing.T).
// Outputs: None.
func TestEscrowKMSConfiguration(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"__type":"AccessDeniedException"}`))
	}))
	defer denied.Close()
	base := map[string]string{
		"SNAP_DATABASE_URL":       appPGConnString,
		"SNAP_KMS_MASTER_KEY":     hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32)),
		"SNAP_KMS_KEY_ID":         "snapd-kek-v1",
		"SNAP_BUNDLE_SIGNING_KEY": hex.EncodeToString(bytes.Repeat([]byte{0x46}, 32)),
		"SNAP_ESCROW_KMS_KEY_ID":  "alias/snapd-escrow",
		"SNAP_AWS_KMS_ENDPOINT":   denied.URL,
		"SNAP_HTTP_ADDR":          "127.0.0.1:0",
	}
	lookup := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return base[k]
		}
	}
	cfg, err := app.ConfigFromLookup(lookup(nil))
	if err != nil || cfg.Escrow == nil {
		t.Fatalf("kms escrow config: %v", err)
	}
	for name, over := range map[string]map[string]string{
		"same key as runtime":  {"SNAP_ESCROW_KMS_KEY_ID": "snapd-kek-v1"},
		"both key sources":     {"SNAP_ESCROW_KEK": hex.EncodeToString(bytes.Repeat([]byte{0x45}, 32))},
		"no signing key":       {"SNAP_BUNDLE_SIGNING_KEY": ""},
		"bad kms endpoint":     {"SNAP_AWS_KMS_ENDPOINT": "://nope"},
		"bad signing endpoint": {"SNAP_BUNDLE_SIGNING_KEY": "", "SNAP_BUNDLE_SIGNING_KMS_KEY_ID": "alias/sign", "SNAP_AWS_KMS_ENDPOINT": "://nope"},
	} {
		if _, err := app.ConfigFromLookup(lookup(over)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	kmsSigned, err := app.ConfigFromLookup(lookup(map[string]string{"SNAP_BUNDLE_SIGNING_KEY": "", "SNAP_BUNDLE_SIGNING_KMS_KEY_ID": "alias/sign"}))
	if err != nil || kmsSigned.BundleSigner == nil {
		t.Fatalf("kms signing config: %v", err)
	}
	if err := app.Run(t.Context(), cfg, nil); err == nil || !strings.Contains(err.Error(), "escrow: probe") {
		t.Fatalf("daemon started with an escrow key it cannot use: %v", err)
	}
}
