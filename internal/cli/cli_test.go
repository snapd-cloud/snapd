package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/internal/cli"
)

// runCLI invokes cli.Run and captures stdout, stderr, and the exit code for assertions.
//
// Purpose: Reusable test helper exercising `snapd-cli` subcommands in memory without spawning child processes.
// Inputs: args (...string CLI tokens).
// Outputs: (exitCode int, stdout string, stderr string).
func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cli.Run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// TestSnapctlPresetLifecycle exercises version, help, seed, add, edit, get, list, verify, and export subcommands.
//
// Purpose: Guarantees >90% TDD coverage on `snapd` contributor workflows including negative usage and error paths.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestSnapctlPresetLifecycle(t *testing.T) {
	t.Parallel()

	if code, _, _ := runCLI(); code != 2 {
		t.Fatalf("expected usage code 2 for empty args, got %d", code)
	}
	if code, out, _ := runCLI("version"); code != 0 || !strings.Contains(out, "snapd") {
		t.Fatalf("unexpected version output: code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("help"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("unexpected help output: code=%d out=%q", code, out)
	}
	if code, _, _ := runCLI("unknown-cmd"); code != 2 {
		t.Fatalf("expected code 2 on unknown command, got %d", code)
	}
	if code, _, _ := runCLI("preset"); code != 2 {
		t.Fatalf("expected code 2 on bare preset, got %d", code)
	}
	if code, _, _ := runCLI("preset", "bogus"); code != 2 {
		t.Fatalf("expected code 2 on unknown preset subcommand, got %d", code)
	}

	tmpDir := t.TempDir()

	// 1. Seed baseline presets into tmpDir.
	code, out, errStr := runCLI("preset", "seed", "--dir", tmpDir)
	if code != 0 || !strings.Contains(out, "seeded 8 presets") {
		t.Fatalf("preset seed failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 2. Add a new bank preset via scaffold flags (BSI QRIS MPM v1.0.0 from GitHub repo).
	code, out, errStr = runCLI(
		"preset", "add",
		"--dir", tmpDir,
		"--bank-name", "PT Bank Syariah Indonesia Tbk",
		"--slug", "bsi",
		"--payment-method", "qris-mpm",
		"--version", "1.0.0",
		"--description", "BSI SNAP QRIS MPM v1.0.0",
		"--source-type", "github_repository",
		"--source-title", "BSI SNAP Open Examples",
		"--source-url", "https://github.com/example/bsi-snap",
		"--contributor", "@bsi-dev",
		"--latest-changes", "Added BSI QRIS v1.0.0",
	)
	if code != 0 || !strings.Contains(out, "bsi/qris-mpm@1.0.0") {
		t.Fatalf("preset add failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 3. Edit the BSI preset to snapd_verified and update source metadata!
	code, out, errStr = runCLI(
		"preset", "edit",
		"--dir", tmpDir,
		"--slug", "bsi",
		"--payment-method", "qris-mpm",
		"--version", "1.0.0",
		"--status", "snapd_verified",
		"--description", "BSI SNAP QRIS MPM v1.0.0 (Verified)",
		"--source-type", "web_documentation",
		"--source-title", "BSI Developer Portal",
		"--source-url", "https://developer.bankbsi.co.id/snap",
		"--source-ref", "v1.0.0",
		"--latest-changes", "Verified against BSI portal.",
		"--author", "@snapd-maintainer",
	)
	if code != 0 || !strings.Contains(out, "status=snapd_verified") {
		t.Fatalf("preset edit failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 4. List in table and JSON formats.
	code, out, _ = runCLI("preset", "list", "--dir", tmpDir, "--bank", "bsi")
	if code != 0 || !strings.Contains(out, "Bank Syariah Indonesia") {
		t.Fatalf("preset list table failed: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI("preset", "list", "--dir", tmpDir, "--status", "snapd_verified", "--json")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "[") {
		t.Fatalf("preset list --json failed: code=%d out=%q", code, out)
	}

	// 5. Get YAML, save to file, export sanitized YAML, and verify both single file and full directory!
	code, yamlStr, _ := runCLI("preset", "get", "--dir", tmpDir, "--bank", "bsi", "--payment-method", "qris-mpm", "--version", "1.0.0")
	if code != 0 || !strings.Contains(yamlStr, "apiVersion: snapd.cloud/v1") {
		t.Fatalf("preset get failed: code=%d", code)
	}

	singleFile := filepath.Join(t.TempDir(), "bsi.yaml")
	if err := os.WriteFile(singleFile, []byte(yamlStr), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	code, exportedYAML, _ := runCLI("preset", "export", "--from", singleFile)
	if code != 0 || !strings.Contains(exportedYAML, "slug: bsi") {
		t.Fatalf("preset export failed: code=%d", code)
	}

	code, out, _ = runCLI("preset", "verify", "--from", singleFile)
	if code != 0 || !strings.Contains(out, "OK bsi/qris-mpm@1.0.0") {
		t.Fatalf("preset verify --from failed: code=%d out=%q", code, out)
	}

	code, out, _ = runCLI("preset", "verify", "--dir", tmpDir)
	if code != 0 || !strings.Contains(out, "OK verified 9 bank presets") {
		t.Fatalf("preset verify --dir failed: code=%d out=%q", code, out)
	}

	// 6. Test `--from` import into a clean second catalog + `--from` edit replacement.
	secondDir := t.TempDir()
	if code, _, errStr := runCLI("preset", "add", "--dir", secondDir, "--from", singleFile); code != 0 {
		t.Fatalf("preset add --from failed: %s", errStr)
	}
	if code, _, errStr := runCLI("preset", "edit", "--dir", secondDir, "--slug", "bsi", "--payment-method", "qris-mpm", "--version", "1.0.0", "--from", singleFile, "--latest-changes", "Re-synced YAML"); code != 0 {
		t.Fatalf("preset edit --from failed: %s", errStr)
	}

	// Negative CLI argument validation checks.
	if code, _, _ := runCLI("preset", "get", "--dir", tmpDir); code != 2 {
		t.Fatalf("expected code 2 on missing get flags, got %d", code)
	}
	if code, _, _ := runCLI("preset", "edit", "--dir", tmpDir, "--slug", "bsi"); code != 2 {
		t.Fatalf("expected code 2 on missing edit flags, got %d", code)
	}
	if code, _, _ := runCLI("preset", "export"); code != 2 {
		t.Fatalf("expected code 2 on missing export --from, got %d", code)
	}
}

// TestSnapctlNegativeErrorPaths exercises invalid flags, missing files, broken YAML, and vector failure exit codes.
//
// Purpose: Ensures `snapd-cli` returns non-zero exit codes cleanly across all CLI error branches (>90% coverage).
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestSnapctlNegativeErrorPaths(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	missingFile := filepath.Join(tmpDir, "missing.yaml")
	brokenFile := filepath.Join(tmpDir, "broken.yaml")
	if err := os.WriteFile(brokenFile, []byte("apiVersion: snapd.cloud/v1\nunknownField: 123\n"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// Flag parse errors across subcommands -> exit code 2.
	for _, sub := range []string{"list", "get", "add", "edit", "verify", "export", "seed"} {
		if code, _, _ := runCLI("preset", sub, "--bogus-flag-xyz"); code != 2 {
			t.Fatalf("expected exit code 2 on unknown flag for preset %s, got %d", sub, code)
		}
	}

	// Get non-existent preset -> exit code 1.
	if code, _, _ := runCLI("preset", "get", "--dir", tmpDir, "--bank", "bca", "--payment-method", "qris-mpm", "--version", "9.9.9"); code != 1 {
		t.Fatalf("expected exit code 1 on missing preset get, got %d", code)
	}

	// Add from missing file, broken YAML, and invalid scaffold metadata -> exit code 1.
	if code, _, _ := runCLI("preset", "add", "--dir", tmpDir, "--from", missingFile); code != 1 {
		t.Fatalf("expected exit code 1 on add missing file, got %d", code)
	}
	if code, _, _ := runCLI("preset", "add", "--dir", tmpDir, "--from", brokenFile); code != 1 {
		t.Fatalf("expected exit code 1 on add broken yaml, got %d", code)
	}
	if code, _, _ := runCLI("preset", "add", "--dir", tmpDir, "--slug", "BAD SLUG"); code != 1 {
		t.Fatalf("expected exit code 1 on add invalid slug, got %d", code)
	}

	// Edit missing file, broken YAML, and non-existent target -> exit code 1.
	if code, _, _ := runCLI("preset", "edit", "--dir", tmpDir, "--slug", "bca", "--payment-method", "qris-mpm", "--version", "1.0.0", "--from", missingFile, "--latest-changes", "x"); code != 1 {
		t.Fatalf("expected exit code 1 on edit missing file, got %d", code)
	}
	if code, _, _ := runCLI("preset", "edit", "--dir", tmpDir, "--slug", "bca", "--payment-method", "qris-mpm", "--version", "1.0.0", "--from", brokenFile, "--latest-changes", "x"); code != 1 {
		t.Fatalf("expected exit code 1 on edit broken yaml, got %d", code)
	}
	if code, _, _ := runCLI("preset", "edit", "--dir", tmpDir, "--slug", "bca", "--payment-method", "qris-mpm", "--version", "1.0.0", "--source-type", "web_documentation", "--latest-changes", "x"); code != 1 {
		t.Fatalf("expected exit code 1 on edit non-existent preset, got %d", code)
	}

	// Verify & export missing/broken YAML files -> exit code 1.
	if code, _, _ := runCLI("preset", "verify", "--from", missingFile); code != 1 {
		t.Fatalf("expected exit code 1 on verify missing file, got %d", code)
	}
	if code, _, _ := runCLI("preset", "verify", "--from", brokenFile); code != 1 {
		t.Fatalf("expected exit code 1 on verify broken file, got %d", code)
	}
	if code, _, _ := runCLI("preset", "verify", "--dir", tmpDir); code != 1 {
		t.Fatalf("expected exit code 1 on verify directory containing broken.yaml, got %d", code)
	}
	if code, _, _ := runCLI("preset", "export", "--from", missingFile); code != 1 {
		t.Fatalf("expected exit code 1 on export missing file, got %d", code)
	}
	if code, _, _ := runCLI("preset", "export", "--from", brokenFile); code != 1 {
		t.Fatalf("expected exit code 1 on export broken file, got %d", code)
	}
}
