package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCredentialsCLI checks credential generation and redacted errors.
//
// Purpose: Protect one-time material and validate the administrative request.
// Inputs: Local HTTP server, simulated admin token and CLI flags.
// Outputs: Fails for invalid requests or leaked error bodies.
func TestCredentialsCLI(t *testing.T) {
	t.Setenv("SNAP_ADMIN_TOKEN", "test-admin")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-admin" {
			t.Error("missing auth")
		}
		if r.URL.Path != "/v1/credentials/demo/env/sandbox/generate" {
			w.WriteHeader(409)
			io.WriteString(w, "sensitive")
			return
		}
		data, _ := io.ReadAll(r.Body)
		if strings.Contains(string(data), "secretByteLength") || !strings.Contains(string(data), "generateClientSecret") {
			t.Error("bad payload")
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"inboundClientSecret":"once"}`)
	}))
	defer srv.Close()
	t.Setenv("SNAP_BASE_URL", srv.URL)
	if code, out, err := runCLI("credentials", "generate", "--credential", "demo", "--env", "sandbox"); code != 0 || !strings.Contains(out, "once") || err != "" {
		t.Fatal("issuance failed")
	}
	if code, out, err := runCLI("credentials", "generate", "--credential", "demo", "--env", "production"); code != 1 || out != "" || strings.Contains(err, "sensitive") {
		t.Fatal("unsafe error")
	}
	for _, args := range [][]string{{"credentials"}, {"credentials", "generate"}, {"credentials", "generate", "--credential", "..", "--env", "sandbox"}, {"credentials", "generate", "--credential", "a/b", "--env", "sandbox"}, {"credentials", "nope"}, {"credentials", "generate", "--credential", "demo", "--env", "bad"}} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatal("invalid flags accepted")
		}
	}
}

// TestCredentialsTransport checks secure transport and output handling.
//
// Purpose: Prevent misdirected tokens, redirect following and malformed output.
// Inputs: A loopback metadata service with simulated failure modes.
// Outputs: Fails if invalid responses or CLI arguments are accepted.
func TestCredentialsTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/handoff") {
			t.Error("bad metadata request")
		}
		switch {
		case strings.Contains(r.URL.Path, "/redirect/"):
			http.Redirect(w, r, "/unexpected", 302)
		case strings.Contains(r.URL.Path, "/invalid/"):
			io.WriteString(w, "<html>")
		default:
			io.WriteString(w, `{"inboundClientKey":"client-id"}`)
		}
	}))
	defer srv.Close()
	t.Setenv("SNAP_BASE_URL", srv.URL)
	t.Setenv("SNAP_ADMIN_TOKEN", "")
	args := []string{"credentials", "get", "--credential", "demo", "--env", "sandbox"}
	if code, _, _ := runCLI(args...); code != 1 {
		t.Fatal("missing token accepted")
	}
	t.Setenv("SNAP_ADMIN_TOKEN", "private-token")
	if code, out, _ := runCLI(args...); code != 0 || !strings.Contains(out, "client-id") {
		t.Fatal("metadata lookup failed")
	}
	for _, alias := range []string{"invalid", "redirect"} {
		args[3] = alias
		if code, out, _ := runCLI(args...); code != 1 || out != "" {
			t.Fatal("invalid server response accepted")
		}
	}
	t.Setenv("SNAP_BASE_URL", "http://bank.example")
	if code, _, _ := runCLI(args...); code != 2 {
		t.Fatal("plaintext transport allowed")
	}
	srv.Close()
	t.Setenv("SNAP_BASE_URL", srv.URL)
	if code, out, err := runCLI(args...); code != 1 || out != "" || strings.Contains(err, "private-token") {
		t.Fatal("unsafe network error")
	}
}

// TestCredentialLifecycleCLI checks the rotate, versions, usage, retire, extend and grace subcommands.
//
// Purpose: Each subcommand calls the matching admin route with the right method and body, and rejects bad flags locally.
// Inputs: A loopback admin API that records requests.
// Outputs: Fails on a wrong route, method, body or exit code.
func TestCredentialLifecycleCLI(t *testing.T) {
	t.Setenv("SNAP_ADMIN_TOKEN", "test-admin")
	type seen struct{ method, path, query, body string }
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got = seen{r.Method, r.URL.Path, r.URL.RawQuery, string(data)}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	t.Setenv("SNAP_BASE_URL", srv.URL)
	body := filepath.Join(t.TempDir(), "rotate.json")
	if err := os.WriteFile(body, []byte(`{"outboundClientKey":"ck-2","bankPublicKeyPem":"pem"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--credential", "nobu", "--env", "sandbox"}
	for _, tc := range []struct {
		args []string
		want seen
	}{
		{[]string{"list"}, seen{"GET", "/v1/credentials", "", ""}},
		{[]string{"show", "--credential", "nobu"}, seen{"GET", "/v1/credentials/nobu", "", ""}},
		{append([]string{"rotate", "--file", body}, base...), seen{"POST", "/v1/credentials/nobu/env/sandbox/rotate", "", `{"outboundClientKey":"ck-2","bankPublicKeyPem":"pem"}`}},
		{append([]string{"versions"}, base...), seen{"GET", "/v1/credentials/nobu/env/sandbox/versions", "", ""}},
		{append([]string{"usage", "--window-hours", "12"}, base...), seen{"GET", "/v1/credentials/nobu/env/sandbox/usage", "windowHours=12", ""}},
		{append([]string{"retire", "--version", "2", "--reason", "bank switched"}, base...), seen{"POST", "/v1/credentials/nobu/env/sandbox/versions/2/retire", "", `{"reason":"bank switched"}`}},
		{append([]string{"extend", "--version", "2", "--hours", "24"}, base...), seen{"POST", "/v1/credentials/nobu/env/sandbox/versions/2/extend", "", `{"hours":24,"reason":""}`}},
		{append([]string{"grace", "--hours", "72"}, base...), seen{"PUT", "/v1/credentials/nobu/env/sandbox/grace-policy", "", `{"graceHours":72}`}},
		{append([]string{"grace", "--default"}, base...), seen{"PUT", "/v1/credentials/nobu/env/sandbox/grace-policy", "", `{"graceHours":null}`}},
	} {
		got = seen{}
		code, out, errOut := runCLI(append([]string{"credentials"}, tc.args...)...)
		if code != 0 || errOut != "" || !strings.Contains(out, "ok") || got != tc.want {
			t.Fatalf("%v: code=%d err=%q got=%+v want=%+v", tc.args, code, errOut, got, tc.want)
		}
	}
	for _, args := range [][]string{
		{"show"},
		append([]string{"rotate"}, base...),
		append([]string{"rotate", "--file", filepath.Join(t.TempDir(), "missing.json")}, base...),
		append([]string{"retire", "--version", "2"}, base...),
		append([]string{"retire", "--reason", "x"}, base...),
		append([]string{"extend", "--version", "2", "--hours", "0"}, base...),
		append([]string{"extend", "--version", "2", "--hours", "721"}, base...),
		append([]string{"grace"}, base...),
		append([]string{"grace", "--hours", "1", "--default"}, base...),
		append([]string{"grace", "--hours", "721"}, base...),
		append([]string{"versions", "extra"}, base...),
	} {
		if code, _, _ := runCLI(append([]string{"credentials"}, args...)...); code != 2 {
			t.Fatalf("%v accepted", args)
		}
	}
	notObject := filepath.Join(t.TempDir(), "array.json")
	if err := os.WriteFile(notObject, []byte(`[1]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(append([]string{"credentials", "rotate", "--file", notObject}, base...)...); code != 2 {
		t.Fatal("non-object rotation body accepted")
	}
}
