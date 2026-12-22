package cli_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/escrow"
)

// TestEscrowCLIOfflineRoundTrip covers keygen, export through the admin API and offline open.
//
// Purpose: Proves an operator can create a Recovery Key, fetch a bundle and open it with only local files.
// Inputs: t (*testing.T).
// Outputs: Fails on any mismatch, unsafe overwrite or accepted bad flag.
func TestEscrowCLIOfflineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "recovery.key")
	code, out, _ := runCLI("escrow", "keygen", "--out", idPath)
	recipient := strings.TrimSpace(out)
	if code != 0 || !strings.HasPrefix(recipient, "age1") {
		t.Fatalf("keygen: %d %q", code, out)
	}
	if info, err := os.Stat(idPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode: %v %v", info, err)
	}
	if code, _, _ := runCLI("escrow", "keygen", "--out", idPath); code != 1 {
		t.Fatal("keygen overwrote an existing identity")
	}

	rcpt, err := escrow.ParseRecipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := escrow.Seal(rcpt, []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"))
	pub, priv, _ := ed25519.GenerateKey(nil)
	bundle, err := escrow.BuildBundle(t.Context(), escrow.BundleContents{
		BundleID: "EXP-7", Credential: "nobu", Environment: "sandbox", Version: 1, Recipient: rcpt, CreatedAt: time.Now(),
		Items:   []escrow.BundleItem{{Path: escrow.PathClientSecret, Sealed: sealed}, {Path: escrow.PathBankClientKey, Plain: []byte("ck")}},
		Omitted: []escrow.Omission{{Path: escrow.PathOurPrivateKey, Reason: escrow.OmitNotExportable}},
	}, escrow.NewLocalSigner(priv))
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SNAP_ADMIN_TOKEN", "test-admin")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-admin" {
			t.Error("missing auth")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/escrow":
			io.WriteString(w, `{"enabled":true}`)
		case "PUT /v1/escrow/recipient":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), recipient) {
				t.Error("recipient not sent")
			}
			io.WriteString(w, `{"recipient":"`+recipient+`"}`)
		case "POST /v1/credentials/nobu/env/sandbox/export-bundle":
			w.Header().Set("X-Bundle-Id", "EXP-7")
			w.Write(bundle)
		default:
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"code":"ESCROW_DISABLED"}`)
		}
	}))
	defer srv.Close()
	t.Setenv("SNAP_BASE_URL", srv.URL)

	if code, out, _ := runCLI("escrow", "status"); code != 0 || !strings.Contains(out, "enabled") {
		t.Fatalf("status: %d %q", code, out)
	}
	if code, _, _ := runCLI("escrow", "set-recipient", "--recipient", recipient); code != 0 {
		t.Fatal("set-recipient failed")
	}
	bundlePath := filepath.Join(dir, "nobu.snapd.tar")
	if code, out, _ := runCLI("escrow", "export", "--credential", "nobu", "--env", "sandbox", "--out", bundlePath); code != 0 || !strings.Contains(out, "EXP-7") {
		t.Fatalf("export: %d %q", code, out)
	}
	if code, _, errOut := runCLI("escrow", "export", "--credential", "nobu", "--env", "production", "--out", filepath.Join(dir, "x")); code != 1 || !strings.Contains(errOut, "ESCROW_DISABLED") {
		t.Fatalf("export error: %d %q", code, errOut)
	}

	outDir := filepath.Join(dir, "opened")
	key := base64.StdEncoding.EncodeToString(pub)
	code, out, errOut := runCLI("escrow", "open", "--bundle", bundlePath, "--identity", idPath, "--signing-key", key, "--out", outDir)
	if code != 0 || !strings.Contains(out, "not included: "+escrow.PathOurPrivateKey) {
		t.Fatalf("open: %d %q %q", code, out, errOut)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "bank", "client_secret.txt"))
	if err != nil || string(got) != "9ef0539f-b84a-4dad-98ef-bb5686006fe9" {
		t.Fatalf("client secret: %q %v", got, err)
	}
	if code, _, _ := runCLI("escrow", "open", "--bundle", bundlePath, "--identity", idPath, "--signing-key", key, "--out", outDir); code != 1 {
		t.Fatal("open overwrote an existing directory")
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if code, _, _ := runCLI("escrow", "open", "--bundle", bundlePath, "--identity", idPath, "--signing-key", base64.StdEncoding.EncodeToString(otherPub), "--out", filepath.Join(dir, "o2")); code != 1 {
		t.Fatal("foreign signing key accepted")
	}

	for _, args := range [][]string{
		{"escrow"}, {"escrow", "nope"}, {"escrow", "keygen"}, {"escrow", "set-recipient", "--recipient", "ssh-rsa x"},
		{"escrow", "export", "--credential", "a/b", "--env", "sandbox", "--out", "x"}, {"escrow", "export", "--credential", "n", "--env", "dev", "--out", "x"},
		{"escrow", "open", "--bundle", bundlePath}, {"escrow", "open", "--bundle", bundlePath, "--identity", idPath, "--signing-key", "!!", "--out", "x"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("bad flags accepted: %v", args)
		}
	}
}
