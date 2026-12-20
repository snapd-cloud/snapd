package app

import (
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/engine"
)

// Purpose: Verify bootstrap dependency errors and listener failures are reported.
// Inputs: Missing engine dependencies and a closed TCP listener.
// Outputs: Fails on silent startup or accept failure.
func TestBrokenDependencies(t *testing.T) {
	if _, err := startEngine(t.Context(), engine.Config{}); err == nil {
		t.Fatal("missing database accepted")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err = serveHTTP(&http.Server{}, ln); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener error: %v", err)
	}
}
