package cli

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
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

// credentialCommand describes how one `snapd-cli credentials` subcommand maps onto the admin REST API.
type credentialCommand struct {
	method  string
	suffix  string // appended to /v1/credentials/{name}/env/{env}
	want    int
	name    bool // requires --credential
	env     bool // requires --env
	version bool // requires --version
}

// credentialCommands lists every `snapd-cli credentials` subcommand.
var credentialCommands = map[string]credentialCommand{
	"list":     {method: http.MethodGet, want: http.StatusOK},
	"show":     {method: http.MethodGet, want: http.StatusOK, name: true},
	"generate": {method: http.MethodPost, suffix: "/generate", want: http.StatusCreated, name: true, env: true},
	"get":      {method: http.MethodGet, suffix: "/handoff", want: http.StatusOK, name: true, env: true},
	"rotate":   {method: http.MethodPost, suffix: "/rotate", want: http.StatusOK, name: true, env: true},
	"versions": {method: http.MethodGet, suffix: "/versions", want: http.StatusOK, name: true, env: true},
	"usage":    {method: http.MethodGet, suffix: "/usage", want: http.StatusOK, name: true, env: true},
	"retire":   {method: http.MethodPost, suffix: "/retire", want: http.StatusOK, name: true, env: true, version: true},
	"extend":   {method: http.MethodPost, suffix: "/extend", want: http.StatusOK, name: true, env: true, version: true},
	"grace":    {method: http.MethodPut, suffix: "/grace-policy", want: http.StatusOK, name: true, env: true},
}

// runCredentials manages shared bank credentials through the admin REST API without persisting anything locally.
//
// Purpose: Generate handoff material, rotate components, inspect versions and usage, and end or extend grace windows.
// Inputs: subcommand and flags, SNAP_BASE_URL and SNAP_ADMIN_TOKEN; `rotate --file -` reads the JSON body from stdin
// so secrets never appear in argv or shell history.
// Outputs: Exit code 0, 1 or 2. Never reproduce server error bodies or tokens.
func runCredentials(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}
	cmd, ok := credentialCommands[args[0]]
	if !ok {
		printRootUsage(stderr)
		return 2
	}
	fs := flag.NewFlagSet("credentials "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("credential", "", "bank credential name")
	env := fs.String("env", "", "sandbox or production")
	version := fs.Int("version", 0, "credential version")
	var gen struct {
		Client bool `json:"generateClientKey"`
		Secret bool `json:"generateClientSecret"`
		RSA    bool `json:"generateOutboundRsa"`
		Bits   int  `json:"rsaBits,omitzero"`
	}
	var file, reason *string
	var hours, window *int
	var followDefault *bool
	switch args[0] {
	case "generate":
		fs.BoolVar(&gen.Client, "client-key", true, "generate inbound client identifier")
		fs.BoolVar(&gen.Secret, "client-secret", true, "generate one-time inbound secret")
		fs.BoolVar(&gen.RSA, "rsa", true, "generate outbound RSA")
		fs.IntVar(&gen.Bits, "rsa-bits", 0, "RSA bits (default 2048)")
	case "rotate":
		file = fs.String("file", "", "JSON rotation body, or - for stdin")
	case "usage":
		window = fs.Int("window-hours", 6, "audit window in hours (1-720)")
	case "retire":
		reason = fs.String("reason", "", "why the transition ends early (required)")
	case "extend":
		hours = fs.Int("hours", 0, "hours to add (1-720)")
		reason = fs.String("reason", "", "optional note")
	case "grace":
		hours = fs.Int("hours", -1, "grace window override in hours (0-720)")
		followDefault = fs.Bool("default", false, "follow the workspace default")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 ||
		(cmd.name && !safePathSegment(*name)) || (cmd.env && *env != "sandbox" && *env != "production") ||
		(cmd.version && *version < 1) {
		fs.Usage()
		return 2
	}

	var body any
	switch args[0] {
	case "generate":
		body = gen
	case "rotate":
		raw, err := readRotationBody(*file)
		if err != nil {
			fmt.Fprintln(stderr, "rotation body must be a JSON object (--file path or -)")
			return 2
		}
		body = raw
	case "retire":
		if strings.TrimSpace(*reason) == "" {
			fs.Usage()
			return 2
		}
		body = map[string]string{"reason": *reason}
	case "extend":
		if *hours < 1 || *hours > 720 {
			fs.Usage()
			return 2
		}
		body = struct {
			Hours  int    `json:"hours"`
			Reason string `json:"reason"`
		}{*hours, *reason}
	case "grace":
		if *followDefault == (*hours >= 0) || *hours > 720 {
			fs.Usage()
			return 2
		}
		var grace *int
		if !*followDefault {
			grace = hours
		}
		body = map[string]*int{"graceHours": grace}
	}

	base, token, code := adminBase(stderr)
	if code != 0 {
		return code
	}
	base.Path += "/v1/credentials"
	if cmd.name {
		base.Path += "/" + *name
	}
	if cmd.env {
		base.Path += "/env/" + *env
	}
	if cmd.version {
		base.Path += fmt.Sprintf("/versions/%d", *version)
	}
	base.Path += cmd.suffix
	if window != nil {
		base.RawQuery = url.Values{"windowHours": {fmt.Sprint(*window)}}.Encode()
	}
	var reader io.Reader
	var encodingErr error
	if body != nil {
		var data []byte
		data, encodingErr = json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequest(cmd.method, base.String(), reader)
	return sendCredentialRequest(request, token, errors.Join(encodingErr, err), cmd.want, stdout, stderr)
}

// adminBase reads SNAP_BASE_URL and SNAP_ADMIN_TOKEN for admin REST calls.
//
// Purpose: One place that refuses plaintext HTTP to a remote host and a missing token.
// Inputs: stderr (for the one-line reason).
// Outputs: Base URL with its path trimmed of "/", the token, and exit code 0 (ok), 1 (no token) or 2 (bad URL).
func adminBase(stderr io.Writer) (*url.URL, string, int) {
	token := strings.TrimSpace(os.Getenv("SNAP_ADMIN_TOKEN"))
	if token == "" {
		fmt.Fprintln(stderr, "SNAP_ADMIN_TOKEN required")
		return nil, "", 1
	}
	base, err := url.Parse(cmp.Or(os.Getenv("SNAP_BASE_URL"), "http://localhost:8080"))
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		!(base.Scheme == "https" || base.Scheme == "http" && (base.Hostname() == "localhost" || base.Hostname() == "127.0.0.1" || base.Hostname() == "::1")) {
		fmt.Fprintln(stderr, "SNAP_BASE_URL requires HTTPS or loopback HTTP")
		return nil, "", 2
	}
	base.Path = strings.TrimRight(base.Path, "/")
	return base, token, 0
}

// safePathSegment reports whether s can be used as one URL path segment.
//
// Purpose: Rejects empty names, dot segments and separators before building admin URLs.
// Inputs: s.
// Outputs: true when safe.
func safePathSegment(s string) bool {
	return strings.TrimSpace(s) != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\?#")
}

// readRotationBody loads a rotation request JSON object from a file or stdin.
//
// Purpose: Keeps new secrets and keys out of argv and shell history.
// Inputs: path (file path, or "-" for stdin).
// Outputs: Raw JSON object, or an error for a missing path or a non-object body.
func readRotationBody(path string) (jsontext.Value, error) {
	var data []byte
	var err error
	switch path {
	case "":
		return nil, errors.New("missing --file")
	case "-":
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 512*1024))
	default:
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	return jsontext.Value(data), nil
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
