package httpapi_test

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/engine"
)

// TestAppKeyCreatorComesFromTheActor issues keys with and without an X-Actor header.
//
// Purpose: The creator is who the caller authenticated, never a value from the request body.
// Inputs: t (*testing.T) test harness.
// Outputs: Fails if the header is ignored, the default is missing, or the body can name someone.
func TestAppKeyCreatorComesFromTheActor(t *testing.T) {
	srv := newTestHTTPServer(t, "")
	for actor, want := range map[string]string{"ops@example.test": "ops@example.test", "": "admin"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/app-keys", strings.NewReader(`{"name":"svc","environment":"sandbox","actor":"someone-else","createdBy":"someone-else"}`))
		r.Header.Set("Content-Type", "application/json")
		if actor != "" {
			r.Header.Set("X-Actor", actor)
		}
		w := httptest.NewRecorder()
		srv.Config.Handler.ServeHTTP(w, r)
		var issued engine.IssuedAppAPIKeyResult
		if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || w.Code != http.StatusCreated || issued.Record.CreatedBy != want {
			t.Errorf("actor %q: %d, created by %q, %v", actor, w.Code, issued.Record.CreatedBy, err)
		}
	}
}
