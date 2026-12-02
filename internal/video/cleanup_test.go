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
