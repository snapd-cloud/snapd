package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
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
		if r.URL.Path != "/v1/connections/demo/env/sandbox/credentials/generate" {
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
	if code, out, err := runCLI("credentials", "generate", "--alias", "demo", "--env", "sandbox"); code != 0 || !strings.Contains(out, "once") || err != "" {
		t.Fatal("issuance failed")
	}
	if code, out, err := runCLI("credentials", "generate", "--alias", "demo", "--env", "production"); code != 1 || out != "" || strings.Contains(err, "sensitive") {
		t.Fatal("unsafe error")
	}
	for _, args := range [][]string{{"credentials"}, {"credentials", "generate"}, {"credentials", "generate", "--alias", "../a", "--env", "sandbox"}, {"credentials", "generate", "--alias", "demo", "--env", "bad"}} {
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
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/credentials") {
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
	args := []string{"credentials", "get", "--alias", "demo", "--env", "sandbox"}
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
