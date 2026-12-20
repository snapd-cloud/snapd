package sdk_test

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/sdk"
)

// TestSDKClientValidationAndErrorHandling verifies SDK constructor validation, success decoding, and typed *APIError matching.
//
// Purpose: Ensures downstream microservices get clear typed APIError responses via Go 1.26+ errors.AsType.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestSDKClientValidationAndErrorHandling(t *testing.T) {
	t.Parallel()

	if _, err := sdk.NewClient(sdk.Config{}); err == nil {
		t.Fatal("expected error when BaseURL and APIKey are empty")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer snap_test_demo" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"UNAUTHENTICATED","message":"bad key"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/sign/outbound":
			var req sdk.SignOutboundInput
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.Path == "/v2.0/access-token/b2b/" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"url":"https://sbx.bank.id/v2.0/access-token/b2b/","headers":{"X-SIGNATURE":"sig1"},"algorithm":"RSA_SHA256_PKCS1_V15","environment":"sandbox","keyVersion":1,"requestId":"req-1"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"url":"https://sbx.bank.id/v1.2/qr/","headers":{"X-SIGNATURE":"sig2"},"algorithm":"HMAC_SHA512","environment":"sandbox","keyVersion":2,"requestId":"req-2"}`))
		case "/v1/verify/inbound":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"valid":true,"reasonCode":"OK","environment":"sandbox","matchedKeyVersion":1,"requestId":"req-3"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	goodClient, err := sdk.NewClient(sdk.Config{
		BaseURL: srv.URL + "/",
		APIKey:  "snap_test_demo",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	r1, err := goodClient.SignOutbound(t.Context(), "nobu-qris", sdk.SignOutboundInput{Path: "/v2.0/access-token/b2b/"})
	if err != nil || r1.Headers["X-SIGNATURE"] != "sig1" {
		t.Fatalf("SignOutbound failed: %+v err=%v", r1, err)
	}
	r2, err := goodClient.SignOutbound(t.Context(), "nobu-qris", sdk.SignOutboundInput{Path: "/v1.2/qr/"})
	if err != nil || r2.KeyVersion != 2 {
		t.Fatalf("SignOutbound failed: %+v err=%v", r2, err)
	}
	r3, err := goodClient.VerifyInbound(t.Context(), "nobu-qris", sdk.VerifyInboundInput{Path: "/v1.0/notify/"})
	if err != nil || !r3.Valid {
		t.Fatalf("VerifyInbound failed: %+v err=%v", r3, err)
	}

	badClient, err := sdk.NewClient(sdk.Config{
		BaseURL: srv.URL,
		APIKey:  "snap_test_wrong",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	_, err = badClient.SignOutbound(t.Context(), "nobu-qris", sdk.SignOutboundInput{Path: "/v2.0/access-token/b2b/"})
	if !errors.Is(err, sdk.ErrAPI) {
		t.Fatalf("expected wrapped sdk.ErrAPI, got %v", err)
	}
	apiErr, ok := errors.AsType[*sdk.APIError](err)
	if !ok || apiErr.StatusCode != http.StatusUnauthorized || !strings.Contains(apiErr.Error(), "UNAUTHENTICATED") {
		t.Fatalf("expected typed *sdk.APIError 401, got ok=%v err=%v", ok, err)
	}
}

// TestSDKNetworkAndDecodeFailureBranches tests error propagation on SignOutbound, VerifyInbound, bad JSON, and closed servers.
//
// Purpose: Ensures pkg/sdk exceeds 90% statement coverage across transport and decoding error paths.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestSDKNetworkAndDecodeFailureBranches(t *testing.T) {
	t.Parallel()

	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{corrupt-json`))
	}))
	clientBadJSON, err := sdk.NewClient(sdk.Config{BaseURL: badJSONSrv.URL, APIKey: "snap_test_1"})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if _, err := clientBadJSON.SignOutbound(t.Context(), "nobu-qris", sdk.SignOutboundInput{Path: "/v1"}); err == nil {
		t.Fatal("expected decode error on corrupt 200 JSON response")
	}
	badJSONSrv.Close()

	// Closed server triggers transport error on VerifyInbound as well.
	if _, err := clientBadJSON.VerifyInbound(t.Context(), "nobu-qris", sdk.VerifyInboundInput{Path: "/v1"}); err == nil {
		t.Fatal("expected transport error against closed server")
	}
}

// Purpose: Check transport failures never yield a usable signed request.
// Inputs: Invalid UTF-8, malformed URL and a truncated HTTP response.
// Outputs: Fails if the SDK hides an error or returns partial credentials.
func TestSigningTransportFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "256")
		_, _ = w.Write([]byte(`{"url":"partial"}`))
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct{ base, path, stage string }{
		{srv.URL, "/\xff", "marshal request"},
		{"http://[", "/token", "build request"},
		{srv.URL, "/token", "read response"},
	} {
		client, err := sdk.NewClient(sdk.Config{BaseURL: tc.base, APIKey: "snap_test_example"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.SignOutbound(t.Context(), "test", sdk.SignOutboundInput{Path: tc.path})
		if err == nil || !strings.Contains(err.Error(), tc.stage) || result.URL != "" || result.Headers != nil {
			t.Errorf("expected %s failure without a signed response, got %v", tc.stage, err)
		}
	}
}
