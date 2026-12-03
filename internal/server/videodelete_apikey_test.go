package server_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"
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
// WHAT ACTUALLY AUTHORIZES THE DELETE: the SQL predicates inside
// video_crud.go Delete, not the middleware chain. organization.Middleware and
// organization.RequireWriter are BOTH pass-throughs when the caller sends no
// `X-Organization-Id` (middleware.go:19-22, :70-74), so in personal context
// the only thing scoping the caller is `AND user_id = $2 AND organization_id
// IS NULL` in the UPDATE. That is why the happy-path test below pins the
// query's arguments rather than just its status code: the argument pin IS the
// ownership assertion. The org-scoped cases that follow are what exercise the
// middleware, and they only run because they send the header.
const (
	testAPIKey = "sr_efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
	testUserID = "user-1"
	testVideo  = "video-1"
)

// expectAPIKeyAuth stubs the two queries apiKeyOrJWTMiddleware issues. The
// `last_used_at` UPDATE is fired from a detached goroutine (apikey.go), so
// these tests never assert that every expectation was CONSUMED — that race is
// what would make them flaky. They assert the response instead.
func expectAPIKeyAuth(mock pgxmock.PgxPoolIface) {
	hash := auth.HashAPIKey(testAPIKey)
	mock.ExpectQuery(`SELECT user_id FROM api_keys`).
		WithArgs(hash).
		WillReturnRows(pgxmock.NewRows([]string{"user_id"}).AddRow(testUserID))
	mock.ExpectExec(`UPDATE api_keys SET last_used_at`).
		WithArgs(hash).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
}

func deleteRequest(orgID string) *http.Request {
	req := httptest.NewRequest(http.MethodDelete, "/api/videos/"+testVideo, nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	if orgID != "" {
		req.Header.Set("X-Organization-Id", orgID)
	}
	return req
}

func videoRow() *pgxmock.Rows {
	return pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key", "title"}).
		AddRow("videos/user-1/video-1.webm", nil, nil, nil, "An expired recording")
}

// The happy path, asserted on 204 rather than "not 401".
//
// An earlier version of this test asserted only `rec.Code !=
// http.StatusUnauthorized`, with a second check meant to catch an unrouted
// request by matching the body "404 page not found". Review 2026-12-02 proved
// BOTH vacuous: deleting the DELETE registration entirely left this test
// GREEN, because chi answers a removed method on a registered pattern with
// 405 (PATCH /{id} and POST /{id}/extend are still mounted there), not 404 —
// and the 404 body it looked for is only installed when WebFS is set, which
// newServerWithDB never does. It was also green on an injected 403 and on an
// injected 500. It passed today on a real 404 from video_crud.go:566, which
// collapses every QueryRow error into "video not found", because the test
// declared no expectation for the delete query at all.
//
// Every one of those green states is a production where the cron purges
// nothing. Asserting the success code is what makes the test move only when
// the thing it is named for actually works.
func TestVideoDeleteAcceptsAPIKey(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	// Personal-context branch (video_crud.go:557). WithArgs is the ownership
	// assertion: if the handler ever stopped binding the caller's own user_id,
	// the args would not match, the query would error, and the handler would
	// answer 404 instead of 204.
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnRows(videoRow())
	mock.ExpectExec(`DELETE FROM playlist_videos`).
		WithArgs(testVideo).
		WillReturnResult(pgxmock.NewResult("DELETE", 0))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from an API-key purge, got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// An org viewer must be refused. This is the test the route comment's
// "RequireWriter still refuses a viewer" claim rests on; before review
// 2026-12-02 that claim had no route-level test on either credential, and the
// only viewer coverage (organization/middleware_test.go) wires a stub handler
// and so cannot catch a middleware-ordering mistake in the r.With chain.
func TestVideoDeleteRefusesOrgViewer(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`SELECT om.role FROM organization_members`).
		WithArgs("org-1", testUserID).
		WillReturnRows(pgxmock.NewRows([]string{"role"}).AddRow("viewer"))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest("org-1"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a viewer deleting through an API key, got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// A writer in the org deletes, and the query is scoped to BOTH its own user
// and that org (video_crud.go:553 — the non-admin org branch).
func TestVideoDeleteAllowsOrgMember(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`SELECT om.role FROM organization_members`).
		WithArgs("org-1", testUserID).
		WillReturnRows(pgxmock.NewRows([]string{"role"}).AddRow("member"))
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID, "org-1").
		WillReturnRows(videoRow())
	mock.ExpectExec(`DELETE FROM playlist_videos`).
		WithArgs(testVideo).
		WillReturnResult(pgxmock.NewResult("DELETE", 0))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest("org-1"))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for an org member deleting through an API key, got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// A key whose user is not in the org it names is refused by the membership
// lookup, before the handler runs. This is the org-scoping half of the
// comment's claim.
func TestVideoDeleteRefusesNonMember(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`SELECT om.role FROM organization_members`).
		WithArgs("org-someone-else", testUserID).
		WillReturnError(pgx.ErrNoRows)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest("org-someone-else"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a non-member, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// An unauthenticated DELETE must still be 401. This also pins the route's
// existence: with the registration removed, chi answers 405 and this fails —
// which is the check that caught the vacuity in the original happy-path test.
func TestVideoDeleteStillRejectsAnonymous(t *testing.T) {
	srv, _ := newServerWithDB(t)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/videos/"+testVideo, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an unauthenticated delete, got %d %s", rec.Code, rec.Body.String())
	}
}

// The batch route is deliberately NOT widened: the retention sweep deletes one
// video per request, so nothing needs it. Pinning that keeps the asymmetry
// intentional — if the sweep is ever changed to batch its purges, this is the
// test that says "widen it on purpose, with its own review" rather than
// letting it regress to the original 401 bug silently.
func TestVideoBatchDeleteStaysJWTOnly(t *testing.T) {
	srv, _ := newServerWithDB(t)

	req := httptest.NewRequest(http.MethodPost, "/api/videos/batch/delete", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401: batch delete must stay JWT-only, got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// A transient database failure must answer 500, not 404.
//
// WHY THIS IS LOAD-BEARING AND NOT PEDANTRY: video_crud.go collapsed every
// QueryRow error into 404 "video not found" — a missing row, a row outside the
// caller's scope, and a connection reset were one response. MajorGTM's sweep
// treats 404 as proof the object is gone (updates-sweep/index.ts:698) and then
// nulls the row's share_token, which permanently excludes it from every future
// purge batch (retention_logic.ts:105). So one Postgres blip during a tick
// would mark media destroyed that is still sitting in object storage, with no
// retry path and nothing logged. A 500 is retried on the next tick.
func TestVideoDeleteReturns500OnDatabaseError(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(errors.New("conn closed: connection reset by peer"))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code == http.StatusNotFound {
		t.Fatalf("a transient DB error answered 404, which MajorGTM's sweep reads as " +
			"'already deleted' and then permanently retires the row: the media is " +
			"never purged and never retried")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on a transient DB error, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// ── The delete diagnostic: a 404 must mean "gone", nothing else ──────────────
//
// WHY THIS EXISTS. The UPDATE above carries `AND status != 'deleted'` on every
// branch, so a zero-row result conflates three different worlds:
//
//   1. no such video                      -> genuinely absent
//   2. live video, outside what you may delete (member role, someone else's
//      recording) -> a refusal, and retrying will not help until a human
//      changes the token's role
//   3. already soft-deleted, bytes NOT yet removed from object storage
//      -> deletion is in flight; the cleanup loop still owns it
//
// Collapsing all three into 404 is what let MajorGTM's sweep read "absent" as
// "destroyed". It stamps media_purged_at and nulls share_token, and a row
// without a share_token never returns to a purge batch — so a wrong 404 is
// unrecoverable and the media outlives its deletion date with the ledger
// claiming otherwise.
//
// Delete still returns 204 BEFORE the bytes are gone (the storage deletes run
// in a detached goroutine and stamp file_purged_at when they finish), so
// file_purged_at is the only column that means destroyed. The diagnostic
// reports it rather than guessing.
//
// The diagnostic is deliberately scoped to what the caller could already
// reach. An unscoped "does this id exist anywhere" answer would turn this
// endpoint into an existence oracle for every recording in the system, which
// is exactly what the signed-playback gate in video_query.go:350 refuses to
// be. API keys here are self-serve, unscoped and never expire, so the narrow
// answer is the right one.

func purgeDiagnosticRow(status string, bytesPurged bool) *pgxmock.Rows {
	return pgxmock.NewRows([]string{"status", "bytes_purged"}).AddRow(status, bytesPurged)
}

// World 2: the video is live and the caller may not delete it. A refusal, not
// an absence — MajorGTM must retry rather than stamp.
func TestVideoDeleteReturns403WhenVideoIsLiveButNotDeletable(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`SELECT status, file_purged_at IS NOT NULL FROM videos`).
		WithArgs(testVideo, testUserID).
		WillReturnRows(purgeDiagnosticRow("ready", false))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("a live video the caller cannot delete must be 403, not a bare 404 "+
			"(404 is read as proof of destruction and permanently stamps the row); got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// World 3: already soft-deleted, bytes still present. Deletion is pending, so
// the caller must come back — stamping now would record destruction that has
// not happened.
func TestVideoDeleteReturns409WhenDeletionIsStillPending(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`SELECT status, file_purged_at IS NOT NULL FROM videos`).
		WithArgs(testVideo, testUserID).
		WillReturnRows(purgeDiagnosticRow("deleted", false))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusConflict {
		t.Fatalf("a soft-deleted video whose bytes are not purged yet must be 409 so the "+
			"caller retries; got %d body=%s", rec.Code, rec.Body.String())
	}
}

// World 1a: soft-deleted AND the bytes are gone. This is the only state that
// justifies a 404, because file_purged_at is the record of actual destruction.
func TestVideoDeleteReturns404WhenAlreadyDeletedAndPurged(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`SELECT status, file_purged_at IS NOT NULL FROM videos`).
		WithArgs(testVideo, testUserID).
		WillReturnRows(purgeDiagnosticRow("deleted", true))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("a deleted-and-purged video is genuinely gone and must be 404; got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// World 1b: no row at all in the caller's scope.
func TestVideoDeleteReturns404WhenNoSuchVideo(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`SELECT status, file_purged_at IS NOT NULL FROM videos`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("an id with no row in the caller's scope is 404; got %d body=%s",
			rec.Code, rec.Body.String())
	}
}

// A broken database during the DIAGNOSTIC must not become a 404 either. The
// diagnostic exists to remove doubt; a failed diagnostic is doubt, so it has
// to answer 5xx and be retried, never "absent".
func TestVideoDeleteReturns500WhenDiagnosticFails(t *testing.T) {
	srv, mock := newServerWithDB(t)
	mock.MatchExpectationsInOrder(false)

	expectAPIKeyAuth(mock)
	mock.ExpectQuery(`UPDATE videos SET status`).
		WithArgs(testVideo, testUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`SELECT status, file_purged_at IS NOT NULL FROM videos`).
		WithArgs(testVideo, testUserID).
		WillReturnError(errors.New("connection reset by peer"))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, deleteRequest(""))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a diagnostic that could not run is doubt and must be 5xx, never 404; got %d body=%s",
			rec.Code, rec.Body.String())
	}
}
