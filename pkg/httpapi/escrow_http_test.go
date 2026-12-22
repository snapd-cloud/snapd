package httpapi_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"testing"

	"filippo.io/age"

	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/escrow"
)

// TestEscrowRoutes drives the escrow admin API end to end.
//
// Purpose: Proves status, recipient registration, seal-on-write through the credential API, bundle export and the
// ESCROW_DISABLED mapping on a daemon without an escrow KEK.
// Inputs: t (*testing.T).
// Outputs: None.
func TestEscrowRoutes(t *testing.T) {
	const admin = "escrow-admin"
	off := newTestHTTPServer(t, admin)
	if code, body, _ := doHTTP(t, "GET", off.URL+"/v1/escrow", admin, "", nil); code != 200 || !bytes.Contains(body, []byte(`"enabled":false`)) {
		t.Fatalf("disabled status: %d %s", code, body)
	}
	if code, body, _ := doHTTP(t, "PUT", off.URL+"/v1/escrow/recipient", admin, "application/json", []byte(`{"recipient":"age1x"}`)); code != 409 || !bytes.Contains(body, []byte("ESCROW_DISABLED")) {
		t.Fatalf("disabled set: %d %s", code, body)
	}

	_, signer, _ := ed25519.GenerateKey(nil)
	srv := newTestHTTPServerWith(t, admin, func(c *engine.Config) {
		c.Escrow, _ = escrow.NewLocalWrapper("escrow-kek-http", bytes.Repeat([]byte{0x42}, 32))
		c.BundleSigner = escrow.NewLocalSigner(signer)
	})
	expect := func(method, path, body string, want int) []byte {
		t.Helper()
		var raw []byte
		if body != "" {
			raw = []byte(body)
		}
		code, data, _ := doHTTP(t, method, srv.URL+path, admin, "application/json", raw)
		if code != want {
			t.Fatalf("%s %s: want %d got %d body=%s", method, path, want, code, data)
		}
		return data
	}
	var st struct {
		Enabled          bool   `json:"enabled"`
		BundleSigningKey string `json:"bundleSigningKey"`
		Recipient        *struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"recipient"`
		Coverage []engine.EscrowCoverage `json:"coverage"`
	}
	if err := json.Unmarshal(expect("GET", "/v1/escrow", "", 200), &st); err != nil || !st.Enabled || st.Recipient != nil {
		t.Fatalf("status: %+v %v", st, err)
	}
	expect("PUT", "/v1/escrow/recipient", `{bad`, 400)
	expect("PUT", "/v1/escrow/recipient", `{"recipient":"ssh-ed25519 AAAA"}`, 400)
	id, _ := age.GenerateX25519Identity()
	expect("PUT", "/v1/escrow/recipient", `{"recipient":"`+id.Recipient().String()+`","actor":"rina"}`, 200)

	expect("POST", "/v1/credentials", `{"name":"nobu-main","bankSlug":"nobu"}`, 201)
	expect("POST", "/v1/connections", `{"alias":"nobu-qris","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5","credential":"nobu-main"}`, 201)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/export-bundle", "", 409)
	expect("PUT", "/v1/credentials/nobu-main/env/sandbox", `{"outboundBaseUrl":"https://sbx.nobu.test","outboundClientKey":"ck","outboundClientSecret":"9ef0539f-b84a-4dad-98ef-bb5686006fe9","generateOutboundRsa":true,"escrowOutboundRsa":true}`, 200)

	if err := json.Unmarshal(expect("GET", "/v1/escrow", "", 200), &st); err != nil || st.Recipient == nil || len(st.Coverage) != 1 || st.Coverage[0].Sealed != 2 {
		t.Fatalf("status after configure: %+v %v", st, err)
	}
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/export-bundle", `{bad`, 400)
	code, raw, hdr := doHTTP(t, "POST", srv.URL+"/v1/credentials/nobu-main/env/sandbox/export-bundle", admin, "application/json", []byte(`{"bundleId":"EXP-9"}`))
	if code != 200 || hdr.Get("X-Bundle-Id") != "EXP-9" || hdr.Get("Content-Type") != "application/x-tar" {
		t.Fatalf("export: %d %v", code, hdr)
	}
	verifier, _ := base64.StdEncoding.DecodeString(st.BundleSigningKey)
	opened, err := escrow.OpenBundle(bytes.NewReader(raw), id, verifier)
	if err != nil || string(opened.Files[escrow.PathClientSecret]) != "9ef0539f-b84a-4dad-98ef-bb5686006fe9" || opened.Files[escrow.PathOurPrivateKey] == nil {
		t.Fatalf("open: %v", err)
	}
	if code, _, _ := doHTTP(t, "GET", srv.URL+"/v1/escrow", "", "", nil); code != 401 {
		t.Fatalf("unauthenticated status: %d", code)
	}
}
