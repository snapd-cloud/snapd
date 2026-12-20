package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

// Purpose: Reject interrupted requests and prevent partial response serialization.
// Inputs: A broken request stream, bare remote IP and unsupported JSON value.
// Outputs: Fails on incorrect status, leaked bytes or incorrect caller identity.
func TestTransportFailureBoundaries(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/sign/outbound", iotest.ErrReader(io.ErrUnexpectedEOF))
	req.RemoteAddr = " 192.0.2.1 "
	if extractClientIP(req) != "192.0.2.1" {
		t.Fatal("expected bare caller IP")
	}
	response := httptest.NewRecorder()
	NewServer(nil, "").ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest {
		t.Errorf("read failure status %d", response.Code)
	}
	response = httptest.NewRecorder()
	writeJSON(response, http.StatusOK, make(chan int))
	if response.Code != http.StatusInternalServerError || response.Body.Len() != 0 {
		t.Error("invalid response escaped encoder")
	}
}

// Purpose: Prevent partial YAML when serialization fails.
// Inputs: Failed encoder output and a response recorder.
// Outputs: Fails if partial data is published.
func TestPresetExportFailure(t *testing.T) {
	w := httptest.NewRecorder()
	writePresetExport(w, []byte("partial"), io.ErrShortWrite)
	if w.Code != 503 || strings.Contains(w.Body.String(), "partial") {
		t.Fatal("export did not fail closed")
	}
}
