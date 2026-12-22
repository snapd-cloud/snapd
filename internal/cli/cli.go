package cli

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/snapd-cloud/snapd/internal/app"
	"github.com/snapd-cloud/snapd/pkg/preset"
)

// Version is the semantic version reported by `snapd-cli version`.
// Release builds override it with -ldflags "-X github.com/snapd-cloud/snapd/internal/cli.Version=<version>".
var Version = "dev"

// Run executes the `snapd-cli` command-line interface with a background context.
//
// Purpose: Provides a 100% unit-testable CLI runner for contributing, editing, listing, and verifying bank presets.
// Inputs: args (CLI arguments excluding argv[0]), stdout (output writer), stderr (diagnostic writer).
// Outputs: Process exit code (0 on success, 1 on runtime/validation error, 2 on usage error).
func Run(args []string, stdout, stderr io.Writer) int {
	return RunContext(context.Background(), args, stdout, stderr)
}

// RunContext executes the `snapd-cli` command-line interface, including the `serve` daemon subcommand.
//
// Purpose: Single dispatcher for the one `snapd-cli` binary; ctx lets `serve` shut down gracefully on SIGINT/SIGTERM.
// Inputs: ctx (process lifetime context), args (CLI arguments excluding argv[0]), stdout, stderr.
// Outputs: Process exit code (0 on success, 1 on runtime/validation error, 2 on usage error).
func RunContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}

	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "snapd-cli %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printRootUsage(stdout)
		return 0
	case "serve":
		return runServe(ctx, args[1:], os.Getenv, stderr, app.Run)
	case "migrate":
		return runMigrate(ctx, args[1:], os.Getenv, stdout, stderr, openMigrator)
	case "escrow":
		return runEscrow(ctx, args[1:], stdout, stderr)
	case "credentials":
		return runCredentials(args[1:], stdout, stderr)
	case "preset":
		return runPresetSubcommand(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

// printRootUsage writes top-level `snapd-cli` usage documentation to w.
//
// Purpose: Guides contributors through preset management subcommands.
// Inputs: w (io.Writer destination).
// Outputs: Writes formatted help text.
func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "snapd-cli — snapd daemon, headless CLI & bank preset contribution tool")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  snapd-cli version")
	_, _ = fmt.Fprintln(w, "  snapd-cli serve          run the snapd daemon (configured via SNAP_* env; see `snapd-cli serve -h`)")
	_, _ = fmt.Fprintln(w, "  snapd-cli migrate [up|status]   apply or inspect database migrations (serve applies them automatically)")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials list | show --credential NAME")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials generate|get --credential NAME --env sandbox|production [--client-key=false] [--client-secret=false] [--rsa=false] [--rsa-bits 2048]")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials rotate --credential NAME --env ENV --file rotate.json|-")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials versions|usage --credential NAME --env ENV [--window-hours 6]")
	_, _ = fmt.Fprintln(w, "  snapd-cli escrow keygen --out IDENTITY_FILE")
	_, _ = fmt.Fprintln(w, "  snapd-cli escrow status | set-recipient --recipient age1...")
	_, _ = fmt.Fprintln(w, "  snapd-cli escrow export --credential NAME --env ENV [--version N] [--bundle-id ID] --out FILE")
	_, _ = fmt.Fprintln(w, "  snapd-cli escrow open --bundle FILE --identity IDENTITY_FILE --signing-key BASE64 --out DIR")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials retire --credential NAME --env ENV --version N --reason TEXT")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials extend --credential NAME --env ENV --version N --hours H")
	_, _ = fmt.Fprintln(w, "  snapd-cli credentials grace --credential NAME --env ENV (--hours H | --default)")
	_, _ = fmt.Fprintln(w, "    SNAP_BASE_URL, SNAP_ADMIN_TOKEN. generate and rotate may write one-time secrets to stdout. Use a secure destination.")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset list   [--dir presets/banks] [--bank slug] [--payment-method pm] [--status status] [--json]")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset get    [--dir presets/banks] --bank slug --payment-method pm --version ver")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset add    [--dir presets/banks] (--from file.yaml | --bank-name ... --slug ... --payment-method ... --version ...)")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset edit   [--dir presets/banks] --slug ... --payment-method ... --version ... --latest-changes ...")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset verify [--dir presets/banks] [--from file.yaml]")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset export --from file.yaml")
	_, _ = fmt.Fprintln(w, "  snapd-cli preset seed   [--dir presets/banks]")
}

// runPresetSubcommand dispatches `snapd-cli preset <subcommand>` operations.
//
// Purpose: Separates bank preset contribution subcommands cleanly.
// Inputs: args (arguments following "preset"), stdout, stderr.
// Outputs: Exit status code (0, 1, or 2).
func runPresetSubcommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}
	switch args[0] {
	case "list":
		return runPresetList(args[1:], stdout, stderr)
	case "get":
		return runPresetGet(args[1:], stdout, stderr)
	case "add":
		return runPresetAdd(args[1:], stdout, stderr)
	case "edit":
		return runPresetEdit(args[1:], stdout, stderr)
	case "verify":
		return runPresetVerify(args[1:], stdout, stderr)
	case "export":
		return runPresetExport(args[1:], stdout, stderr)
	case "seed":
		return runPresetSeed(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown preset subcommand %q\n", args[0])
		return 2
	}
}

// runPresetList implements `snapd-cli preset list` in human table or `--json` format.
//
// Purpose: Displays multi-version, multi-payment-method bank presets with status, source type, and lastChanged.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on error.
func runPresetList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "bank presets root directory")
	bank := fs.String("bank", "", "filter by bank slug")
	pm := fs.String("payment-method", "", "filter by payment method")
	status := fs.String("status", "", "filter by verification status")
	asJSON := fs.Bool("json", false, "output JSON array")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cat := preset.NewCatalog(*dir)
	list, err := cat.List(preset.ListFilter{
		Slug:          *bank,
		PaymentMethod: *pm,
		Status:        *status,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error listing presets: %v\n", err)
		return 1
	}

	if *asJSON {
		raw, err := json.Marshal(list)
		return emitDocument(stdout, stderr, append(raw, '\n'), err)
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SLUG\tBANK NAME\tPAYMENT METHOD\tVERSION\tSTATUS\tSOURCE\tLAST CHANGED")
	for _, p := range list {
		_, _ = fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Metadata.Slug,
			p.Metadata.BankName,
			p.Metadata.PaymentMethod,
			p.Metadata.Version,
			p.Metadata.Status,
			p.Metadata.Source.Type,
			p.Metadata.LastChanged,
		)
	}
	_ = tw.Flush()
	return 0
}

// runPresetGet implements `snapd-cli preset get` printing a specific preset's canonical YAML.
//
// Purpose: Inspects an exact (bank, payment-method, version) preset YAML definition.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on error.
func runPresetGet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "bank presets root directory")
	bank := fs.String("bank", "", "bank slug")
	pm := fs.String("payment-method", "", "payment method slug")
	ver := fs.String("version", "", "preset specification version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *bank == "" || *pm == "" || *ver == "" {
		_, _ = fmt.Fprintln(stderr, "--bank, --payment-method, and --version are required")
		return 2
	}

	p, err := preset.NewCatalog(*dir).Get(*bank, *pm, *ver)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	raw, err := preset.MarshalYAML(p)
	return emitDocument(stdout, stderr, raw, err)
}

// runPresetAdd implements `snapd-cli preset add` from an existing YAML file or scaffold flags.
//
// Purpose: Enables contributors to add new bank presets, payment methods, or spec versions from CLI.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on validation/vector error.
func runPresetAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "bank presets root directory")
	fromFile := fs.String("from", "", "existing YAML file to import into catalog")
	bankName := fs.String("bank-name", "", "official bank name")
	slug := fs.String("slug", "", "lowercase bank slug")
	pm := fs.String("payment-method", "", "SNAP payment method slug (e.g. qris-mpm, virtual-account)")
	ver := fs.String("version", "", "specification version (e.g. 1.0.0, 1.4.5)")
	desc := fs.String("description", "", "technical preset description")
	status := fs.String("status", preset.StatusCommunityContributed, "preset status")
	sourceType := fs.String("source-type", preset.SourcePDFDocumentation, "pdf_documentation | web_documentation | github_repository | official_sandbox_uat")
	sourceTitle := fs.String("source-title", "", "source document/portal/repo title")
	sourceURL := fs.String("source-url", "", "https:// URL for web_documentation or github_repository")
	sourceRef := fs.String("source-ref", "", "document section or commit reference")
	contributor := fs.String("contributor", "", "contributor GitHub handle")
	latestChanges := fs.String("latest-changes", "Initial preset contribution.", "summary of latest changes")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var (
		p   preset.BankPreset
		err error
	)
	if *fromFile != "" {
		raw, readErr := os.ReadFile(*fromFile)
		if readErr != nil {
			_, _ = fmt.Fprintf(stderr, "error reading %s: %v\n", *fromFile, readErr)
			return 1
		}
		p, err = preset.ParseYAML(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error parsing yaml: %v\n", err)
			return 1
		}
	} else {
		var contribs []string
		if strings.TrimSpace(*contributor) != "" {
			contribs = []string{strings.TrimSpace(*contributor)}
		}
		p, err = preset.ScaffoldPreset(preset.ScaffoldRequest{
			BankName:      *bankName,
			Slug:          *slug,
			PaymentMethod: *pm,
			Version:       *ver,
			Description:   *desc,
			Status:        *status,
			LatestChanges: *latestChanges,
			Source: preset.SourceInfo{
				Type:         *sourceType,
				Title:        *sourceTitle,
				URL:          *sourceURL,
				Reference:    *sourceRef,
				Contributors: contribs,
			},
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error scaffolding preset: %v\n", err)
			return 1
		}
	}

	writtenPath, err := preset.NewCatalog(*dir).Add(p)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error adding preset: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "added verified preset %s -> %s\n", p.ID(), writtenPath)
	return 0
}

// runPresetEdit implements `snapd-cli preset edit` updating metadata, status, source, or YAML body and bumping lastChanged.
//
// Purpose: Lets contributors and maintainers edit existing bank preset versions safely with vector re-verification.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on error.
func runPresetEdit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset edit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "bank presets root directory")
	slug := fs.String("slug", "", "target bank slug")
	pm := fs.String("payment-method", "", "target payment method slug")
	ver := fs.String("version", "", "target preset version")
	fromFile := fs.String("from", "", "optional full replacement YAML file")
	bankName := fs.String("bank-name", "", "updated bank name")
	desc := fs.String("description", "", "updated description")
	status := fs.String("status", "", "updated status (e.g. snapd_verified)")
	sourceType := fs.String("source-type", "", "updated source type")
	sourceTitle := fs.String("source-title", "", "updated source title")
	sourceURL := fs.String("source-url", "", "updated source URL")
	sourceRef := fs.String("source-ref", "", "updated source reference")
	latestChanges := fs.String("latest-changes", "", "required summary of what changed")
	author := fs.String("author", "", "editor handle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *slug == "" || *pm == "" || *ver == "" || strings.TrimSpace(*latestChanges) == "" {
		_, _ = fmt.Fprintln(stderr, "--slug, --payment-method, --version, and --latest-changes are required")
		return 2
	}

	cat := preset.NewCatalog(*dir)
	var patch preset.EditPatch
	patch.LatestChanges = *latestChanges
	patch.Author = *author

	if *fromFile != "" {
		raw, err := os.ReadFile(*fromFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error reading %s: %v\n", *fromFile, err)
			return 1
		}
		parsed, err := preset.ParseYAML(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error parsing yaml: %v\n", err)
			return 1
		}
		patch.Replacement = &parsed
	}
	if *bankName != "" {
		patch.BankName = bankName
	}
	if *desc != "" {
		patch.Description = desc
	}
	if *status != "" {
		patch.Status = status
	}
	if *sourceType != "" || *sourceTitle != "" || *sourceURL != "" || *sourceRef != "" {
		cur, err := cat.Get(*slug, *pm, *ver)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error loading existing preset: %v\n", err)
			return 1
		}
		src := cur.Metadata.Source
		src.Type = cmp.Or(*sourceType, src.Type)
		src.Title = cmp.Or(*sourceTitle, src.Title)
		if *sourceURL != "" {
			src.URL = *sourceURL
		}
		if *sourceRef != "" {
			src.Reference = *sourceRef
		}
		patch.Source = &src
	}

	updated, err := cat.Edit(*slug, *pm, *ver, patch)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error editing preset: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "updated preset %s (status=%s, lastChanged=%s)\n", updated.ID(), updated.Metadata.Status, updated.Metadata.LastChanged)
	return 0
}

// runPresetVerify implements `snapd-cli preset verify` validating either a single YAML file or an entire catalog directory.
//
// Purpose: CI and contributor command verifying schema rules and executing all positive/negative golden vectors.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 if all vectors pass, 1/2 otherwise.
func runPresetVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "bank presets root directory")
	fromFile := fs.String("from", "", "single preset YAML file to verify")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *fromFile != "" {
		raw, err := os.ReadFile(*fromFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error reading %s: %v\n", *fromFile, err)
			return 1
		}
		p, err := preset.ParseYAML(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "yaml parse failed: %v\n", err)
			return 1
		}
		if err := preset.VerifyVectors(p); err != nil {
			_, _ = fmt.Fprintf(stderr, "verification failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "OK %s (%d vectors verified)\n", p.ID(), len(p.BundledVectors))
		return 0
	}

	cat := preset.NewCatalog(*dir)
	list, err := cat.List(preset.ListFilter{})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "catalog load failed: %v\n", err)
		return 1
	}
	if err := cat.VerifyAll(); err != nil {
		_, _ = fmt.Fprintf(stderr, "catalog verification failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "OK verified %d bank presets in %s\n", len(list), *dir)
	return 0
}

// runPresetExport implements `snapd-cli preset export --from <file.yaml>` writing sanitized OSS YAML to stdout.
//
// Purpose: Formats and sanitizes a preset YAML document before submitting an open-source GitHub Pull Request.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on error.
func runPresetExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fromFile := fs.String("from", "", "source preset YAML file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *fromFile == "" {
		_, _ = fmt.Fprintln(stderr, "--from is required")
		return 2
	}
	raw, err := os.ReadFile(*fromFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error reading %s: %v\n", *fromFile, err)
		return 1
	}
	p, err := preset.ParseYAML(raw)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error parsing yaml: %v\n", err)
		return 1
	}
	if err := preset.VerifyVectors(p); err != nil {
		_, _ = fmt.Fprintf(stderr, "error verifying preset: %v\n", err)
		return 1
	}
	outBytes, err := preset.MarshalYAML(preset.SanitizeForOSSExport(p))
	return emitDocument(stdout, stderr, outBytes, err)
}

// runPresetSeed implements `snapd-cli preset seed --dir <path>` writing baseline Indonesian bank presets idempotently.
//
// Purpose: Bootstraps an empty preset catalog directory with verified multi-version presets.
// Inputs: args (flag slice), stdout, stderr.
// Outputs: Exit code 0 on success, 1/2 on error.
func runPresetSeed(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preset seed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "presets/banks", "destination bank presets directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	added, err := preset.SeedDefaultPresets(preset.NewCatalog(*dir))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error seeding presets: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "seeded %d presets into %s\n", added, *dir)
	return 0
}

// Purpose: Report serialization and destination errors consistently across preset commands.
// Inputs: Output streams, serialized document and any encoding failure.
// Outputs: Exit status 1 on failure, 0 on complete delivery.
func emitDocument(stdout, stderr io.Writer, raw []byte, err error) int {
	if err == nil {
		_, err = stdout.Write(raw)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error writing preset:", err)
		return 1
	}
	return 0
}
