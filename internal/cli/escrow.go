package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/snapd-cloud/snapd/pkg/escrow"
)

// runEscrow dispatches `snapd-cli escrow` subcommands.
//
// Purpose: Self-hosted Recovery Key workflow without the dashboard: create a Recovery Key, register its recipient,
// export a locked bundle, and open a bundle offline. The identity file never leaves the operator's machine.
// Inputs: ctx, args (subcommand and flags), stdout, stderr.
// Outputs: Exit code 0, 1 (runtime failure) or 2 (usage).
func runEscrow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}
	switch args[0] {
	case "keygen":
		return runEscrowKeygen(args[1:], stdout, stderr)
	case "status":
		return runEscrowAdmin(ctx, http.MethodGet, "/v1/escrow", nil, "", stdout, stderr)
	case "set-recipient":
		fs := flag.NewFlagSet("escrow set-recipient", flag.ContinueOnError)
		fs.SetOutput(stderr)
		rcpt := fs.String("recipient", "", "Recovery Key recipient (age1...)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || !strings.HasPrefix(*rcpt, "age1") {
			fs.Usage()
			return 2
		}
		body, _ := json.Marshal(map[string]string{"recipient": *rcpt})
		return runEscrowAdmin(ctx, http.MethodPut, "/v1/escrow/recipient", body, "", stdout, stderr)
	case "export":
		return runEscrowExport(ctx, args[1:], stdout, stderr)
	case "open":
		return runEscrowOpen(args[1:], stdout, stderr)
	}
	printRootUsage(stderr)
	return 2
}

// runEscrowKeygen creates a Recovery Key identity file and prints its recipient.
//
// Purpose: Lets a self-hosted operator hold the Recovery Key offline (or split it with an external tool).
// Inputs: args (--out path; the file must not exist), stdout, stderr.
// Outputs: Exit code; the recipient line on stdout.
func runEscrowKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("escrow keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "identity file to create (mode 0600)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *out == "" {
		fs.Usage()
		return 2
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return 1
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "cannot create identity file (it must not exist)")
		return 1
	}
	_, werr := fmt.Fprintf(f, "# snapd Recovery Key, created %s\n# recipient: %s\n%s\n", time.Now().UTC().Format(time.RFC3339), id.Recipient(), id)
	if err := f.Close(); err != nil || werr != nil {
		fmt.Fprintln(stderr, "cannot write identity file")
		return 1
	}
	fmt.Fprintln(stdout, id.Recipient())
	return 0
}

// runEscrowExport downloads a locked bundle for one credential environment.
//
// Purpose: Admin export path for self-hosted deployments.
// Inputs: ctx, args (--credential, --env, optional --version and --bundle-id, --out), stdout, stderr.
// Outputs: Exit code; the bundle is written to --out with mode 0600.
func runEscrowExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("escrow export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("credential", "", "bank credential name")
	env := fs.String("env", "", "sandbox or production")
	version := fs.Int("version", 0, "live credential version (default ACTIVE)")
	bundleID := fs.String("bundle-id", "", "bundle id written into the manifest")
	out := fs.String("out", "", "bundle file to create")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !safePathSegment(*name) || (*env != "sandbox" && *env != "production") || *version < 0 || *out == "" {
		fs.Usage()
		return 2
	}
	body, _ := json.Marshal(struct {
		BundleID string `json:"bundleId,omitempty"`
		Version  int    `json:"version,omitzero"`
	}{*bundleID, *version})
	return runEscrowAdmin(ctx, http.MethodPost, "/v1/credentials/"+*name+"/env/"+*env+"/export-bundle", body, *out, stdout, stderr)
}

// runEscrowAdmin calls one escrow admin endpoint.
//
// Purpose: Shared HTTP plumbing; JSON responses go to stdout, binary bundles to outFile.
// Inputs: ctx, method, path, body (nil for none), outFile ("" for JSON on stdout), stdout, stderr.
// Outputs: Exit code.
func runEscrowAdmin(ctx context.Context, method, path string, body []byte, outFile string, stdout, stderr io.Writer) int {
	base, token, code := adminBase(stderr)
	if code != 0 {
		return code
	}
	base.Path += path
	req, err := http.NewRequestWithContext(ctx, method, base.String(), bytes.NewReader(body))
	if err != nil {
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "escrow request failed")
		return 1
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		var e struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(data, &e)
		fmt.Fprintln(stderr, "escrow request failed, HTTP", resp.StatusCode, e.Code)
		return 1
	}
	if outFile == "" {
		_, err = stdout.Write(append(data, '\n'))
	} else {
		err = os.WriteFile(outFile, data, 0o600)
		if err == nil {
			fmt.Fprintln(stdout, "bundle", resp.Header.Get("X-Bundle-Id"), "written to", outFile)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	return 0
}

// runEscrowOpen verifies and decrypts a bundle offline with a Recovery Key identity file.
//
// Purpose: Offline opening path; no network access.
// Inputs: args (--bundle, --identity, --signing-key base64, --out directory that must not exist), stdout, stderr.
// Outputs: Exit code; files are written under --out with mode 0600 and a summary on stdout.
func runEscrowOpen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("escrow open", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundle := fs.String("bundle", "", "bundle file")
	identity := fs.String("identity", "", "Recovery Key identity file")
	signingKey := fs.String("signing-key", "", "bundle signing public key (base64, from `escrow status`)")
	out := fs.String("out", "", "directory to create for the opened files")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *bundle == "" || *identity == "" || *signingKey == "" || *out == "" {
		fs.Usage()
		return 2
	}
	verifier, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*signingKey))
	if err != nil || len(verifier) != ed25519.PublicKeySize {
		fmt.Fprintln(stderr, "--signing-key must be a base64 Ed25519 public key")
		return 2
	}
	idFile, err := os.Open(*identity)
	if err != nil {
		fmt.Fprintln(stderr, "cannot read identity file")
		return 1
	}
	ids, err := age.ParseIdentities(idFile)
	idFile.Close()
	if err != nil || len(ids) != 1 {
		fmt.Fprintln(stderr, "identity file must hold exactly one age identity")
		return 1
	}
	raw, err := os.ReadFile(*bundle)
	if err != nil {
		fmt.Fprintln(stderr, "cannot read bundle")
		return 1
	}
	opened, err := escrow.OpenBundle(bytes.NewReader(raw), ids[0], verifier)
	if err != nil {
		fmt.Fprintln(stderr, "cannot open bundle:", err)
		return 1
	}
	if err := os.Mkdir(*out, 0o700); err != nil {
		fmt.Fprintln(stderr, "cannot create output directory (it must not exist)")
		return 1
	}
	for _, it := range opened.Manifest.Items {
		dst := filepath.Join(*out, filepath.FromSlash(it.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return 1
		}
		if err := os.WriteFile(dst, opened.Files[it.Path], 0o600); err != nil {
			fmt.Fprintln(stderr, "cannot write", it.Path)
			return 1
		}
	}
	m := opened.Manifest
	fmt.Fprintf(stdout, "opened %s: %s %s version %d, %d files\n", m.BundleID, m.Credential, m.Environment, m.Version, len(m.Items))
	for _, o := range m.Omitted {
		fmt.Fprintf(stdout, "not included: %s (%s)\n", o.Path, o.Reason)
	}
	fmt.Fprintln(stdout, "These files are not encrypted. Import them, then delete the directory.")
	return 0
}
