package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/preset"
)

// Purpose: Reject corrupt catalogs and prevent publishing any failed serialization.
// Inputs: Invalid vector fixtures, invalid CLI coordinates and a closed destination.
// Outputs: Fails if a command reports success or releases incomplete data.
func TestCommandFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	write := func(b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fail := func(args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		if code := Run(append([]string{"preset"}, args...), &out, &diag); code != 1 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("args %v, status %d", args, code)
		}
	}
	write([]byte("["))
	fail("list", "--dir", dir)
	fail("seed", "--dir", path)
	fail("add", "--dir", dir, "--payment-method", "../bad")
	fail("edit", "--dir", dir, "--slug", "missing", "--payment-method", "qris", "--version", "1.0.0", "--latest-changes", "test", "--bank-name", "example")
	defaults, err := preset.DefaultCommunityPresets()
	if err != nil {
		t.Fatal(err)
	}
	p := defaults[0]
	p.BundledVectors[0].Signature = "invalid"
	raw, err := preset.MarshalYAML(p)
	if err != nil {
		t.Fatal(err)
	}
	write(raw)
	fail("verify", "--dir", dir)
	fail("verify", "--from", path)
	fail("export", "--from", path)
	var out bytes.Buffer
	if emitDocument(&out, io.Discard, raw, io.ErrUnexpectedEOF) != 1 || out.Len() != 0 {
		t.Fatal("partial document emitted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(srv.Close)
	t.Setenv("SNAP_ADMIN_TOKEN", "test")
	t.Setenv("SNAP_BASE_URL", srv.URL)
	dst, err := os.CreateTemp(dir, "result")
	if err != nil {
		t.Fatal(err)
	}
	dst.Close()
	if Run([]string{"credentials", "get", "--credential", "test", "--env", "sandbox"}, dst, io.Discard) != 1 {
		t.Fatal("closed output accepted")
	}
	if sendCredentialRequest(nil, "test", io.ErrUnexpectedEOF, 200, dst, io.Discard) != 1 {
		t.Fatal("request error suppressed")
	}
}
