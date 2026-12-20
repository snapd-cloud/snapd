package cli

import (
	"bytes"
	"cmp"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// runCredentials requests bank handoff data without persisting it locally.
//
// Purpose: Deliver a single JSON result to a protected stdout consumer.
// Inputs: generate or get, connection flags, SNAP_BASE_URL and SNAP_ADMIN_TOKEN.
// Outputs: Exit code 0, 1 or 2. Never reproduce server error bodies or tokens.
func runCredentials(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "generate" && args[0] != "get" {
		printRootUsage(stderr)
		return 2
	}
	fs := flag.NewFlagSet("credentials "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	alias := fs.String("alias", "", "connection alias")
	env := fs.String("env", "", "sandbox or production")
	var req struct {
		Client bool `json:"generateClientKey"`
		Secret bool `json:"generateClientSecret"`
		RSA    bool `json:"generateOutboundRsa"`
		Bits   int  `json:"rsaBits,omitzero"`
	}
	if args[0] == "generate" {
		fs.BoolVar(&req.Client, "client-key", true, "generate inbound client identifier")
		fs.BoolVar(&req.Secret, "client-secret", true, "generate one-time inbound secret")
		fs.BoolVar(&req.RSA, "rsa", true, "generate outbound RSA")
		fs.IntVar(&req.Bits, "rsa-bits", 0, "RSA bits (default 2048)")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || strings.TrimSpace(*alias) == "" || *alias == "." || *alias == ".." || strings.ContainsAny(*alias, "/\\") || (*env != "sandbox" && *env != "production") {
		fs.Usage()
		return 2
	}
	token := strings.TrimSpace(os.Getenv("SNAP_ADMIN_TOKEN"))
	if token == "" {
		fmt.Fprintln(stderr, "SNAP_ADMIN_TOKEN required")
		return 1
	}
	base, err := url.Parse(cmp.Or(os.Getenv("SNAP_BASE_URL"), "http://localhost:8080"))
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		!(base.Scheme == "https" || base.Scheme == "http" && (base.Hostname() == "localhost" || base.Hostname() == "127.0.0.1" || base.Hostname() == "::1")) {
		fmt.Fprintln(stderr, "SNAP_BASE_URL requires HTTPS or loopback HTTP")
		return 2
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/v1/connections/" + *alias + "/env/" + *env + "/credentials"
	method, want := http.MethodGet, http.StatusOK
	var body io.Reader
	var encodingErr error
	if args[0] == "generate" {
		method, want = http.MethodPost, http.StatusCreated
		base.Path += "/generate"
		var data []byte
		data, encodingErr = json.Marshal(req)
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, base.String(), body)
	return sendCredentialRequest(request, token, errors.Join(encodingErr, err), want, stdout, stderr)
}

// Purpose: Send only a successfully prepared credential request.
// Inputs: Prepared request, preparation error, expected HTTP status and output streams.
// Outputs: Command status and a single protected response on success.
func sendCredentialRequest(request *http.Request, token string, err error, want int, stdout, stderr io.Writer) int {
	if err != nil {
		return 1
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		fmt.Fprintln(stderr, "credential request failed, check issuance before retrying")
		return 1
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		fmt.Fprintln(stderr, "credential request failed, HTTP", response.StatusCode)
		return 1
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 512*1024))
	if err != nil || json.Unmarshal(data, new(map[string]any)) != nil {
		fmt.Fprintln(stderr, "invalid credential response")
		return 1
	}
	if _, err = stdout.Write(append(data, '\n')); err != nil {
		fmt.Fprintln(stderr, "credential output failed, check issuance before retrying")
		return 1
	}
	return 0
}
