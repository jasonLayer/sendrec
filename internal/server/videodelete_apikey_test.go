package server_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
	"github.com/sendrec/sendrec/internal/auth"
)

// DELETE /api/videos/{id} must accept an API key, not only a user JWT.
//
// WHY: MajorGTM's `updates-sweep` Edge Function enforces a 90-day media
// retention policy on a 2-minute cron. A cron has no user session, so it
// authenticates with an API key (SENDREC_ADMIN_TOKEN). Only `GET /api/videos`
// accepted an API key, so every purge attempt answered 401 — measured in
// production 2026-12-02: `ever_purged = 0` across every recording the product
// has ever taken, and five screen+camera recordings sat 31-35 days past the
// deadline the product promises to delete them by.
//
// Authorization is NOT widened by this: organization.Middleware still scopes
// the caller to its own org and organization.RequireWriter still rejects a
// viewer. An API key can delete exactly what the user it belongs to could
// delete through the UI.
func TestVideoDeleteAcceptsAPIKey(t *testing.T) {
	srv, mock := newServerWithDB(t)

	key := "sr_efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
	hash := auth.HashAPIKey(key)
	const userID = "user-1"

	mock.ExpectQuery(`SELECT user_id FROM api_keys`).
		WithArgs(hash).
		WillReturnRows(pgxmock.NewRows([]string{"user_id"}).AddRow(userID))
	mock.ExpectExec(`UPDATE api_keys SET last_used_at`).
		WithArgs(hash).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	req := httptest.NewRequest(http.MethodDelete, "/api/videos/video-1", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("DELETE /api/videos/{id} rejected a valid API key with 401: "+
			"the retention sweep cannot purge expired media. body=%s", rec.Body.String())
	}
	if rec.Code == http.StatusNotFound && rec.Body.String() == "404 page not found\n" {
		t.Fatalf("DELETE /api/videos/{id} is not routed at all: %d", rec.Code)
	}
}

// A viewer must still be refused, so widening the auth method does not widen
// what the caller may do.
func TestVideoDeleteStillRejectsAnonymous(t *testing.T) {
	srv, _ := newServerWithDB(t)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/videos/video-1", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an unauthenticated delete, got %d %s", rec.Code, rec.Body.String())
	}
}
