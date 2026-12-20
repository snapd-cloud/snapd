package sdk

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ErrAPI indicates snapd returned a non-2xx HTTP response.
var ErrAPI = errors.New("sdk: snapd api error")

// APIError captures the HTTP status code and structured error code returned by snapd.
type APIError struct {
	StatusCode int    `json:"statusCode"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

// Error formats APIError as a human-readable diagnostic string.
//
// Purpose: Satisfies the standard Go error interface for typed matching with errors.AsType[*APIError].
// Inputs: None.
// Outputs: Formatted error string.
func (e *APIError) Error() string {
	return fmt.Sprintf("snapd http %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

// Config configures the Go SDK client for microservices calling snapd.
type Config struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

// Client is a concurrency-safe Go SDK client for `snapd` runtime signing and inbound verification.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// SignOutboundInput selects a B2B or service route. Omit AccessToken, Body and Headers for B2B.
type SignOutboundInput struct {
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	AccessToken string            `json:"accessToken,omitempty"`
	Timestamp   string            `json:"timestamp,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// SignedRequest holds the resolved Bank URL (Sandbox or Production) and complete SNAP headers returned by snapd.
type SignedRequest struct {
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Algorithm   string            `json:"algorithm"`
	Environment string            `json:"environment"`
	KeyVersion  int               `json:"keyVersion"`
	RequestID   string            `json:"requestId"`
}

// VerifyInboundInput carries an incoming Bank HTTP request (Leg 3 B2B Token or Leg 4 Webhook) for verification.
type VerifyInboundInput struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
}

// VerifyInboundOutput reports whether the incoming Bank signature is valid along with matched key version metadata.
type VerifyInboundOutput struct {
	Valid         bool   `json:"valid"`
	ReasonCode    string `json:"reasonCode"`
	DiagnosisHint string `json:"diagnosisHint,omitempty"`
	Leg           string `json:"leg,omitempty"`
	Algorithm     string `json:"algorithm,omitempty"`
	Environment   string `json:"environment"`
	// MatchedKeyVersion is the bank credential version whose key verified the signature (an older one during a grace window).
	MatchedKeyVersion int    `json:"matchedKeyVersion,omitzero"`
	RequestID         string `json:"requestId"`
}

// NewClient constructs a snapd Go SDK Client authenticated with `SNAP_API_KEY` (`snap_test_...` or `snap_live_...`).
//
// Purpose: Enables zero-code Sandbox -> Production cutover in payment microservices by changing only SNAP_API_KEY.
// Inputs: cfg (Config with non-empty BaseURL and APIKey).
// Outputs: *Client instance, or error if BaseURL or APIKey is empty.
func NewClient(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	key := strings.TrimSpace(cfg.APIKey)
	if base == "" || key == "" {
		return nil, errors.New("sdk: BaseURL and APIKey are required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	return &Client{
		baseURL:    base,
		apiKey:     key,
		httpClient: hc,
	}, nil
}

// SignOutbound signs a B2B token or service request by method and path for connectionAlias.
//
// Purpose: Resolves Sandbox vs Production Bank Base URL automatically from `SNAP_API_KEY` and signs canonical payload.
// Inputs: ctx (request context), connectionAlias (e.g. "nobu-qris"), in (SignOutboundInput).
// Outputs: SignedRequest with ready-to-send URL and SNAP headers, or *APIError / transport error.
func (c *Client) SignOutbound(ctx context.Context, connectionAlias string, in SignOutboundInput) (SignedRequest, error) {
	payload := struct {
		Connection  string            `json:"connection"`
		Method      string            `json:"method"`
		Path        string            `json:"path"`
		AccessToken string            `json:"accessToken,omitempty"`
		Timestamp   string            `json:"timestamp,omitempty"`
		Body        string            `json:"body,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
	}{
		Connection:  connectionAlias,
		Method:      cmp.Or(in.Method, http.MethodPost),
		Path:        in.Path,
		AccessToken: in.AccessToken,
		Timestamp:   in.Timestamp,
		Body:        in.Body,
		Headers:     in.Headers,
	}
	var out SignedRequest
	if err := c.postJSON(ctx, "/v1/sign/outbound", payload, &out); err != nil {
		return SignedRequest{}, err
	}
	return out, nil
}

// VerifyInbound verifies an incoming Bank B2B Token (Leg 3 RSA) or Callback/Webhook (Leg 4 HMAC) request.
//
// Purpose: Validates inbound `X-SIGNATURE` and `X-TIMESTAMP` freshness across ACTIVE and 24h VERIFY_ONLY keys.
// Inputs: ctx (request context), connectionAlias (e.g. "nobu-qris"), in (VerifyInboundInput).
// Outputs: VerifyInboundOutput, or *APIError / transport error.
func (c *Client) VerifyInbound(ctx context.Context, connectionAlias string, in VerifyInboundInput) (VerifyInboundOutput, error) {
	payload := struct {
		Connection string            `json:"connection"`
		Method     string            `json:"method"`
		Path       string            `json:"path"`
		Headers    map[string]string `json:"headers"`
		Body       string            `json:"body,omitempty"`
	}{
		Connection: connectionAlias,
		Method:     cmp.Or(in.Method, http.MethodPost),
		Path:       in.Path,
		Headers:    in.Headers,
		Body:       in.Body,
	}
	var out VerifyInboundOutput
	if err := c.postJSON(ctx, "/v1/verify/inbound", payload, &out); err != nil {
		return VerifyInboundOutput{}, err
	}
	return out, nil
}

// postJSON sends an authenticated JSON POST request to snapd and decodes the response or structured APIError.
//
// Purpose: Internal transport helper attaching Bearer SNAP_API_KEY and parsing JSON responses safely.
// Inputs: ctx (request context), route (endpoint path), reqBody (payload), dst (output struct pointer).
// Outputs: nil on 2xx success, or *APIError / network error.
func (c *Client) postJSON(ctx context.Context, route string, reqBody any, dst any) error {
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("sdk: marshal request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+route, bytes.NewReader(rawReq))
	if err != nil {
		return fmt.Errorf("sdk: build request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("sdk: execute request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return fmt.Errorf("sdk: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rawResp, &errPayload)
		return fmt.Errorf("%w: %w", ErrAPI, &APIError{
			StatusCode: resp.StatusCode,
			Code:       cmp.Or(errPayload.Code, "HTTP_ERROR"),
			Message:    cmp.Or(errPayload.Message, string(rawResp)),
		})
	}
	if err := json.Unmarshal(rawResp, dst); err != nil {
		return fmt.Errorf("sdk: decode response: %w", err)
	}
	return nil
}
