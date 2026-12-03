package video

import (
	"context"
	"log/slog"
	"time"

	"github.com/sendrec/sendrec/internal/database"
)

func PurgeOrphanedFiles(ctx context.Context, db database.DBTX, storage ObjectStorage) {
	rows, err := db.Query(ctx,
		`SELECT file_key, thumbnail_key, webcam_key, transcript_key FROM videos
		 WHERE status = 'deleted' AND file_purged_at IS NULL
		 LIMIT 50`)
	if err != nil {
		slog.Error("cleanup: failed to query orphaned files", "error", err)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var fileKey string
		var thumbnailKey *string
		var webcamKey *string
		var transcriptKey *string
		if err := rows.Scan(&fileKey, &thumbnailKey, &webcamKey, &transcriptKey); err != nil {
			slog.Error("cleanup: failed to scan file key", "error", err)
			continue
		}
		if err := deleteWithRetry(ctx, storage, fileKey, 3); err != nil {
			slog.Error("cleanup: failed to delete file", "key", fileKey, "error", err)
			continue
		}
		// EVERY object has to go before the row is stamped. The scan predicate
		// is `file_purged_at IS NULL`, so the stamp is precisely what removes a
		// row from this loop's retry set — stamping after a failed delete
		// retires it with bytes still in storage and nothing ever comes back
		// for them. That is the same mistake as marking media purged on a 404:
		// a success marker written on an unproven outcome.
		purgedEverything := true
		if thumbnailKey != nil {
			if err := deleteWithRetry(ctx, storage, *thumbnailKey, 3); err != nil {
				slog.Error("cleanup: failed to delete thumbnail", "key", *thumbnailKey, "error", err)
				purgedEverything = false
			}
		}
		// webcam_key was missing from this loop while file_purged_at was
		// stamped regardless, and a stamped row is never revisited — so a
		// screen+camera recording kept its camera track forever. Handler
		// .Delete does remove it, so this only bit when THIS loop was the
		// actor: either Handler.Delete's goroutine returned early on a failed
		// file delete (skipping both the webcam delete and the stamp), or the
		// row was soft-deleted by StartRetentionWorker, which never touches
		// storage at all.
		if webcamKey != nil {
			if err := deleteWithRetry(ctx, storage, *webcamKey, 3); err != nil {
				slog.Error("cleanup: failed to delete webcam", "key", *webcamKey, "error", err)
				purgedEverything = false
			}
		}
		if transcriptKey != nil {
			if err := deleteWithRetry(ctx, storage, *transcriptKey, 3); err != nil {
				slog.Error("cleanup: failed to delete transcript", "key", *transcriptKey, "error", err)
				purgedEverything = false
			}
		}
		if !purgedEverything {
			slog.Warn("cleanup: leaving row unstamped so the next pass retries it",
				"key", fileKey)
			continue
		}
		if _, err := db.Exec(ctx,
			`UPDATE videos SET file_purged_at = now() WHERE file_key = $1`,
			fileKey,
		); err != nil {
			slog.Error("cleanup: failed to mark purged", "key", fileKey, "error", err)
		}
	}
	if err := rows.Err(); err != nil {
		slog.Error("cleanup: row iteration error", "error", err)
	}
}

func StartCleanupLoop(ctx context.Context, db database.DBTX, storage ObjectStorage, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				slog.Info("cleanup: shutting down")
				return
			case <-ticker.C:
				PurgeOrphanedFiles(ctx, db, storage)
			}
		}
	}()
}
