package video

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestPurgeOrphanedFiles_DeletesUnpurgedFiles(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), (*string)(nil), (*string)(nil)).
				AddRow("recordings/user-2/def.webm", (*string)(nil), (*string)(nil), (*string)(nil)),
		)

	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-2/def.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
	if storage.deleteCallCount != 2 {
		t.Errorf("expected 2 delete calls, got %d", storage.deleteCallCount)
	}
}

func TestPurgeOrphanedFiles_SkipsWhenNoOrphans(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
	if storage.deleteCallCount != 0 {
		t.Errorf("expected 0 delete calls, got %d", storage.deleteCallCount)
	}
}

func TestPurgeOrphanedFiles_HandlesStorageFailure(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{deleteErr: errors.New("s3 down")}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), (*string)(nil), (*string)(nil)),
		)

	// No UPDATE expectation — storage fails so purge mark should be skipped
	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestPurgeOrphanedFiles_HandlesDBQueryError(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnError(errors.New("connection refused"))

	// Should not panic
	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestPurgeOrphanedFiles_DeletesTranscriptFile(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{}

	transcriptKey := "recordings/user-1/abc.vtt"
	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), (*string)(nil), &transcriptKey),
		)

	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
	if storage.deleteCallCount != 2 {
		t.Errorf("expected 2 delete calls (video + transcript), got %d", storage.deleteCallCount)
	}
}

// The orphan sweep must delete the webcam object too.
//
// WHY: PurgeOrphanedFiles selected only file_key, thumbnail_key and
// transcript_key, yet stamped file_purged_at for the row — and once that stamp
// lands the row is never revisited, so a screen+camera recording left its
// camera track in object storage permanently. Handler.Delete does delete
// webcam_key, so this only bit when the 10-minute loop was the actor that
// purged a row. Two live ways in: Handler.Delete's goroutine returns early if
// the main file's retries fail, skipping the webcam delete AND the stamp; and
// StartRetentionWorker soft-deletes rows to status='deleted' without touching
// storage at all, so those are only ever purged by this loop.
//
// It mattered here because MajorGTM's five overdue recordings are screen_cam:
// a purge that misses webcam_key keeps camera footage of a person past the
// date the product promised to destroy it. Reachable only now — production
// had ever_purged = 0, so this code had never run.
func TestPurgeOrphanedFiles_DeletesWebcamKey(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	storage := &mockStorage{deleteCalled: make(chan string, 8)}

	webcam := "recordings/user-1/abc_webcam.webm"
	thumb := "recordings/user-1/abc.jpg"
	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", &thumb, &webcam, (*string)(nil)),
		)
	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
	close(storage.deleteCalled)
	deleted := map[string]bool{}
	for k := range storage.deleteCalled {
		deleted[k] = true
	}
	if !deleted[webcam] {
		t.Fatalf("webcam object was never deleted, but the row was stamped purged: "+
			"camera footage is retained forever. deleted=%v", deleted)
	}
	if !deleted["recordings/user-1/abc.webm"] || !deleted[thumb] {
		t.Errorf("expected the file and thumbnail deleted too, got %v", deleted)
	}
}

// A partial failure must NOT stamp file_purged_at.
//
// The scan predicate is `file_purged_at IS NULL`, so the stamp is exactly what
// removes a row from this loop's retry set. Stamping after one object failed to
// delete therefore retires the row with bytes still in storage, and nothing
// ever revisits it — the same shape as the MajorGTM bug this whole change is
// about: a success marker written on an unproven outcome.
//
// Only the PRIMARY file key used to `continue`; thumbnail, webcam and
// transcript failures fell through to the stamp. The webcam case is the one
// that matters most, because it is the object this loop was just taught to
// delete at all.
func TestPurgeOrphanedFiles_DoesNotStampWhenWebcamDeleteFails(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	webcam := "recordings/user-1/abc_webcam.webm"
	storage := &mockStorage{
		deleteFailKeys: map[string]error{webcam: errors.New("r2 503")},
	}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), &webcam, (*string)(nil)),
		)
	// The assertion is INVERTED on purpose. Simply omitting the ExpectExec
	// proves nothing: pgxmock answers an unexpected Exec with an error, the
	// code logs it and carries on, and the test passes whether or not the
	// stamp was attempted. So the stamp IS expected here, and the test demands
	// that the expectation go UNFULFILLED.
	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err == nil {
		t.Fatal("file_purged_at was stamped even though the webcam object failed to delete: " +
			"the scan filters on file_purged_at IS NULL, so the row leaves the retry set " +
			"forever with camera footage still in storage")
	}
}

// The same rule for the transcript, so the fix is not special-cased to webcam.
func TestPurgeOrphanedFiles_DoesNotStampWhenTranscriptDeleteFails(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	transcript := "recordings/user-1/abc.vtt"
	storage := &mockStorage{
		deleteFailKeys: map[string]error{transcript: errors.New("r2 503")},
	}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), (*string)(nil), &transcript),
		)
	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err == nil {
		t.Fatal("file_purged_at was stamped even though the transcript failed to delete")
	}
}

// And the row must still be stamped when every object really did go, or the
// loop would re-delete the same keys every 10 minutes forever.
func TestPurgeOrphanedFiles_StampsWhenAllDeletesSucceed(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	webcam := "recordings/user-1/abc_webcam.webm"
	transcript := "recordings/user-1/abc.vtt"
	storage := &mockStorage{}

	mock.ExpectQuery(`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos`).
		WillReturnRows(
			pgxmock.NewRows([]string{"file_key", "thumbnail_key", "webcam_key", "transcript_key"}).
				AddRow("recordings/user-1/abc.webm", (*string)(nil), &webcam, &transcript),
		)
	mock.ExpectExec(`UPDATE videos SET file_purged_at`).
		WithArgs("recordings/user-1/abc.webm").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	PurgeOrphanedFiles(context.Background(), mock, storage)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}
