package httpapi_test

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/engine"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// TestBankCredentialRoutes drives the shared-credential admin API end to end over HTTP.
//
// Purpose: Covers create, list, get, configure, grace policy, multi-component rotation, versions, usage, extend,
// retire, per-connection activation and base URL override, including their error mappings.
// Inputs: t.
// Outputs: None.
func TestBankCredentialRoutes(t *testing.T) {
	const admin = "cred-admin"
	srv := newTestHTTPServer(t, admin)
	call := func(method, path, body string) (int, []byte) {
		t.Helper()
		var raw []byte
		if body != "" {
			raw = []byte(body)
		}
		code, data, _ := doHTTP(t, method, srv.URL+path, admin, "application/json", raw)
		return code, data
	}
	expect := func(method, path, body string, want int) []byte {
		t.Helper()
		code, data := call(method, path, body)
		if code != want {
			t.Fatalf("%s %s: want %d got %d body=%s", method, path, want, code, data)
		}
		return data
	}

	expect("POST", "/v1/credentials", `{"name":"x","bankSlug":"nobu"}`, 400)
	expect("POST", "/v1/credentials", `{"name":"nobu-main","bankSlug":"missing"}`, 404)
	expect("POST", "/v1/credentials", `{bad`, 400)
	expect("POST", "/v1/credentials", `{"name":"nobu-main","bankSlug":"nobu","productionGraceHours":168}`, 201)
	expect("POST", "/v1/credentials", `{"name":"nobu-main","bankSlug":"nobu"}`, 409)
	expect("POST", "/v1/connections", `{"alias":"nobu-qris","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5","credential":"nobu-main"}`, 201)
	expect("POST", "/v1/connections", `{"alias":"nobu-emoney","bankSlug":"nobu","paymentMethod":"emoney-inquiry","presetVersion":"2.4.0","credential":"nobu-main"}`, 201)

	expect("PUT", "/v1/credentials/nobu-main/env/sandbox", `{"outboundBaseUrl":"https://sbx.nobu.test","outboundClientKey":"ck","inboundCallbackSecret":"11111111-2222-3333-4444-555555555555","generateOutboundRsa":true}`, 200)
	expect("PUT", "/v1/credentials/nobu-main/env/sandbox/grace-policy", `{"graceHours":721}`, 400)
	expect("PUT", "/v1/credentials/nobu-main/env/sandbox/grace-policy", `{bad`, 400)
	expect("PUT", "/v1/credentials/nobu-main/env/sandbox/grace-policy", `{"graceHours":48}`, 200)

	var detail engine.BankCredentialDetail
	if err := json.Unmarshal(expect("GET", "/v1/credentials/nobu-main", "", 200), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Connections) != 2 || detail.Environments["sandbox"].GraceHours != 48 || detail.Environments["production"].GraceHours != 168 ||
		detail.Environments["sandbox"].Active == nil || detail.Environments["sandbox"].Active.Version != 1 {
		t.Fatalf("detail: %+v", detail)
	}
	if bytes.Contains(expect("GET", "/v1/credentials", "", 200), []byte("11111111-2222")) {
		t.Fatal("list leaked a secret")
	}

	expect("POST", "/v1/credentials/nobu-main/env/sandbox/rotate", `{bad`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/rotate", `{}`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/production/rotate", `{"outboundClientKey":"x"}`, 409)
	code, data, hdr := doHTTP(t, "POST", srv.URL+"/v1/credentials/nobu-main/env/sandbox/rotate", admin, "application/json",
		[]byte(`{"outboundClientKey":"ck-2","generateInboundCallbackSecret":true,"regenerateOutboundRsa":true}`))
	var rot engine.RotateBankCredentialResult
	if code != 200 || hdr.Get("Cache-Control") != "no-store" || json.Unmarshal(data, &rot) != nil || rot.Version.Version != 2 ||
		rot.GraceHours != 48 || len(rot.ImpactedConnections) != 2 || rot.InboundCallbackSecret == "" || rot.OutboundRSAPublicPEM == "" {
		t.Fatalf("rotate: %d %s", code, data)
	}

	expect("POST", "/v1/credentials/nobu-main/env/sandbox/next-rsa-key", `{bad`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/production/next-rsa-key", `{}`, 409)
	var next store.KeyVersionRecord
	if err := json.Unmarshal(expect("POST", "/v1/credentials/nobu-main/env/sandbox/next-rsa-key", `{}`, 201), &next); err != nil || next.PublicPEM == "" {
		t.Fatalf("next key: %+v %v", next, err)
	}
	if !bytes.Contains(expect("GET", "/v1/credentials/nobu-main", "", 200), []byte(next.FingerprintSHA256)) {
		t.Fatal("detail does not show the waiting key")
	}
	expect("DELETE", "/v1/credentials/nobu-main/env/sandbox/next-rsa-key", "", 200)
	expect("DELETE", "/v1/credentials/nobu-main/env/sandbox/next-rsa-key", "", 404)

	var versions struct {
		Versions []store.CredentialVersionRecord `json:"versions"`
	}
	if err := json.Unmarshal(expect("GET", "/v1/credentials/nobu-main/env/sandbox/versions", "", 200), &versions); err != nil || len(versions.Versions) != 2 {
		t.Fatalf("versions: %+v %v", versions, err)
	}
	if bytes.Contains(expect("GET", "/v1/credentials/nobu-main/env/sandbox/versions", "", 200), []byte(rot.InboundCallbackSecret)) {
		t.Fatal("versions leaked the generated secret")
	}
	var usage engine.CredentialUsageReport
	if err := json.Unmarshal(expect("GET", "/v1/credentials/nobu-main/env/sandbox/usage?windowHours=24", "", 200), &usage); err != nil || len(usage.Versions) != 2 || !usage.Versions[1].SafeToRetire {
		t.Fatalf("usage: %+v %v", usage, err)
	}
	expect("GET", "/v1/credentials/nobu-main/env/sandbox/usage?windowHours=0", "", 400)
	expect("GET", "/v1/credentials/nobu-main/env/sandbox/usage?windowHours=abc", "", 400)

	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/x/extend", `{"hours":1}`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/extend", `{bad`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/extend", `{"hours":0}`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/2/extend", `{"hours":1}`, 409)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/9/extend", `{"hours":1}`, 404)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/extend", `{"hours":24,"reason":"bank UAT"}`, 200)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/x/retire", `{"reason":"r"}`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/retire", `{bad`, 400)
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/retire", `{}`, 400)
	var retired store.CredentialVersionRecord
	if err := json.Unmarshal(expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/retire", `{"reason":"bank switched"}`, 200), &retired); err != nil || retired.State != store.KeyStateRetired {
		t.Fatalf("retire: %+v %v", retired, err)
	}
	expect("POST", "/v1/credentials/nobu-main/env/sandbox/versions/1/retire", `{"reason":"again"}`, 409)

	expect("POST", "/v1/connections/nobu-qris/env/production/activate", "", 409)
	expect("PUT", "/v1/credentials/nobu-main/env/production", `{"outboundBaseUrl":"https://api.nobu.test","outboundClientKey":"live"}`, 200)
	var conn store.ConnectionRecord
	if err := json.Unmarshal(expect("POST", "/v1/connections/nobu-qris/env/production/activate", "", 200), &conn); err != nil || conn.ProdStatus != store.StatusActive {
		t.Fatalf("activate: %+v %v", conn, err)
	}
	expect("POST", "/v1/connections/nobu-qris/env/production/deactivate", "", 200)
	expect("POST", "/v1/connections/missing/env/production/activate", "", 404)
	expect("PUT", "/v1/connections/nobu-emoney/env/sandbox/base-url", `{"baseUrl":"ftp://x"}`, 400)
	expect("PUT", "/v1/connections/nobu-emoney/env/sandbox/base-url", `{bad`, 400)
	expect("PUT", "/v1/connections/missing/env/sandbox/base-url", `{"baseUrl":""}`, 404)
	if err := json.Unmarshal(expect("PUT", "/v1/connections/nobu-emoney/env/sandbox/base-url", `{"baseUrl":"https://emoney.nobu.test"}`, 200), &conn); err != nil || conn.SandboxBaseURL != "https://emoney.nobu.test" {
		t.Fatalf("base url: %+v %v", conn, err)
	}

	// Every credential route stays behind the admin token.
	if code, _, _ := doHTTP(t, "GET", srv.URL+"/v1/credentials", "wrong", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list: %d", code)
	}
}
