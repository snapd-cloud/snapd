package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/escrow"
	"github.com/snapd-cloud/snapd/pkg/httpapi"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// EnvConfig holds immutable startup configuration read from environment variables (`SNAP_*`).
type EnvConfig struct {
	DatabaseURL  string
	KMSProvider  string
	KMSKeyID     string
	KMSMasterKey string
	PresetsDir   string
	HTTPAddr     string
	AdminToken   string
	// Default rotation grace windows (hours) for credentials without an override; nil means 24.
	SandboxGraceHours    *int
	ProductionGraceHours *int
	// Escrow and BundleSigner come from SNAP_ESCROW_KEK or SNAP_ESCROW_KMS_KEY_ID, plus SNAP_BUNDLE_SIGNING_KEY;
	// nil disables escrow. Run probes the escrow layer before serving.
	Escrow       escrow.Wrapper
	BundleSigner escrow.Signer
}

// ConfigFromLookup parses immutable `SNAP_*` daemon settings using the provided environment lookup function.
//
// Purpose: Enforces Rule #8 (immutable KMS bootstrap from Docker/Helm environment variables rather than mutable DB rows).
// Inputs: getenv (func(string) string such as os.Getenv).
// Outputs: Validated EnvConfig, or error if required SNAP_DATABASE_URL or SNAP_KMS_MASTER_KEY is missing.
func ConfigFromLookup(getenv func(string) string) (EnvConfig, error) {
	cfg := EnvConfig{
		DatabaseURL:  strings.TrimSpace(getenv("SNAP_DATABASE_URL")),
		KMSProvider:  cmp.Or(strings.TrimSpace(getenv("SNAP_KMS_PROVIDER")), provider.ProviderLocalVault),
		KMSKeyID:     cmp.Or(strings.TrimSpace(getenv("SNAP_KMS_KEY_ID")), "snapd-kek-v1"),
		KMSMasterKey: strings.TrimSpace(getenv("SNAP_KMS_MASTER_KEY")),
		PresetsDir:   cmp.Or(strings.TrimSpace(getenv("SNAP_PRESETS_DIR")), "presets/banks"),
		HTTPAddr:     cmp.Or(strings.TrimSpace(getenv("SNAP_HTTP_ADDR")), ":8080"),
		AdminToken:   strings.TrimSpace(getenv("SNAP_ADMIN_TOKEN")),
	}
	if cfg.DatabaseURL == "" {
		return EnvConfig{}, errors.New("app: SNAP_DATABASE_URL is required")
	}
	var err error
	if cfg.SandboxGraceHours, err = graceHoursFromEnv(getenv, "SNAP_ROTATION_GRACE_HOURS_SANDBOX"); err != nil {
		return EnvConfig{}, err
	}
	if cfg.ProductionGraceHours, err = graceHoursFromEnv(getenv, "SNAP_ROTATION_GRACE_HOURS_PRODUCTION"); err != nil {
		return EnvConfig{}, err
	}
	if cfg.KMSProvider != provider.ProviderAWSKMS && cfg.KMSMasterKey == "" {
		return EnvConfig{}, errors.New("app: SNAP_KMS_MASTER_KEY is required (64-char hex or base64 32-byte key)")
	}
	cfg.Escrow, cfg.BundleSigner, err = escrow.FromEnv(escrow.EnvConfig{
		KEK:             getenv("SNAP_ESCROW_KEK"),
		KMSKeyID:        getenv("SNAP_ESCROW_KMS_KEY_ID"),
		SigningKey:      getenv("SNAP_BUNDLE_SIGNING_KEY"),
		SigningKMSKeyID: getenv("SNAP_BUNDLE_SIGNING_KMS_KEY_ID"),
		RuntimeKMSKeyID: cfg.KMSKeyID,
	}, &escrow.KMS{
		Wrapper: func(keyID string) (escrow.Wrapper, error) { return provider.NewKMSEscrowWrapperFromEnv(getenv, keyID) },
		Signer:  func(keyID string) (escrow.Signer, error) { return provider.NewKMSBundleSignerFromEnv(getenv, keyID) },
	})
	if err != nil {
		return EnvConfig{}, err
	}
	return cfg, nil
}

// graceHoursFromEnv reads a default rotation grace window in hours (0..720, default 24).
//
// Purpose: Lets self-hosted operators choose Sandbox and Production grace defaults at deploy time.
// Inputs: getenv, key (environment variable name).
// Outputs: Hours (nil when unset), or an error naming the variable when the value is not an integer in range.
func graceHoursFromEnv(getenv func(string) string, key string) (*int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil, nil
	}
	hours, err := strconv.Atoi(raw)
	if err != nil || hours < 0 || hours > store.MaxGraceHours {
		return nil, fmt.Errorf("app: %s must be an integer between 0 and %d", key, store.MaxGraceHours)
	}
	return &hours, nil
}

// graceDefault returns the engine GraceDefault for the configured per-environment defaults.
//
// Purpose: Falls back to 24 hours for an environment without an explicit default.
// Inputs: cfg.
// Outputs: Function mapping an environment to hours.
func graceDefault(cfg EnvConfig) func(context.Context, string) int {
	return func(_ context.Context, environment string) int {
		hours := cfg.SandboxGraceHours
		if environment == store.EnvProduction {
			hours = cfg.ProductionGraceHours
		}
		if hours == nil {
			return 24
		}
		return *hours
	}
}

// Run boots PostgreSQL migrations, KMS LocalVault, preset catalog sync, and the HTTP server until ctx is canceled.
//
// Purpose: Manages the full headless `snapd` daemon lifecycle with graceful shutdown and optional readyAddrCh notification.
// Inputs: ctx (process lifetime context), cfg (EnvConfig), readyAddrCh (optional chan<- string receiving bound listener addr).
// Outputs: nil on clean context-driven shutdown, or startup/listener error.
func Run(ctx context.Context, cfg EnvConfig, readyAddrCh chan<- string) error {
	st, err := store.NewPostgresStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		return err
	}

	var vault provider.EnvelopeProvider
	if cfg.KMSProvider == provider.ProviderAWSKMS {
		vault, err = provider.NewAWSKMSVaultFromEnv()
	} else {
		vault, err = provider.NewLocalVaultFromEnv(cfg.KMSProvider, cfg.KMSKeyID, cfg.KMSMasterKey)
	}
	if err != nil {
		return err
	}

	if cfg.Escrow != nil {
		if err := escrow.Probe(ctx, cfg.Escrow, cfg.BundleSigner); err != nil {
			return err
		}
	}

	var cat *preset.Catalog
	if cfg.PresetsDir != "" {
		cat = preset.NewCatalog(cfg.PresetsDir)
	}

	eng, err := startEngine(ctx, engine.Config{
		Store:        st,
		Vault:        vault,
		Catalog:      cat,
		GraceDefault: graceDefault(cfg),
		Escrow:       cfg.Escrow,
		BundleSigner: cfg.BundleSigner,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cmp.Or(cfg.HTTPAddr, ":8080"))
	if err != nil {
		return fmt.Errorf("app: listen %s: %w", cfg.HTTPAddr, err)
	}
	if readyAddrCh != nil {
		readyAddrCh <- ln.Addr().String()
	}

	httpSrv := &http.Server{
		Handler:           httpapi.NewServer(eng, cfg.AdminToken),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	context.AfterFunc(ctx, func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	})

	return serveHTTP(httpSrv, ln)
}

// Purpose: Distinguish graceful HTTP shutdown from listener failure.
// Inputs: Configured daemon and bound listener.
// Outputs: Unexpected serving error or nil on shutdown.
func serveHTTP(httpSrv *http.Server, ln net.Listener) error {
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Purpose: Require a valid engine and catalog before opening a listener.
// Inputs: Startup context and engine dependencies.
// Outputs: Initialized engine or construction or sync failure.
func startEngine(ctx context.Context, cfg engine.Config) (*engine.Engine, error) {
	eng, err := engine.New(cfg)
	if err != nil {
		return nil, err
	}
	if _, err = eng.SyncCatalogToStore(ctx); err != nil {
		return nil, fmt.Errorf("app: sync preset catalog: %w", err)
	}
	return eng, nil
}
