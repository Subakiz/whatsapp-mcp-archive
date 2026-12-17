package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

const historyChunkSize = 50

type historyChunk struct {
	ChatName string
	ChatConf int
	Events   []*NormalizedEvent
}

type historySpool struct {
	db   *sql.DB
	wake chan struct{}
}

func openHistorySpool(path string) (*historySpool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = ErrUnsafeMediaPath
	}
	if err == nil {
		err = file.Chmod(0600)
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	dsn, err := buildSQLiteDSN(path, false)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", dsn+"&_secure_delete=on&_journal_mode=truncate&_synchronous=FULL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS history_sync_chunks (
			batch_digest BLOB NOT NULL, chunk_index INTEGER NOT NULL, payload BLOB NOT NULL,
			UNIQUE (batch_digest, chunk_index)
		);
		CREATE TABLE IF NOT EXISTS history_sync_completed (
			batch_digest BLOB PRIMARY KEY,
			completed_at TEXT NOT NULL
		);
	`); err != nil {
		db.Close()
		return nil, err
	}
	return &historySpool{db: db, wake: make(chan struct{}, 1)}, nil
}

type historyDownload func(context.Context, *waE2E.HistorySyncNotification, bool) (*waHistorySync.HistorySync, error)

// The pinned client dispatches its automatic history_sync receipt before
// dispatching events.Message. Disable it independently of the synchronous
// transport ACK, then send the history protocol receipt only after staging.
func configureHistoryReceipts(client *whatsmeow.Client) {
	client.SynchronousAck = true
	client.ManualHistorySyncDownload = true
	client.DisableManualHistorySyncReceipt = true
}

func (s *historySpool) receive(ctx context.Context, b *Bridge, id types.MessageID,
	notification *waE2E.HistorySyncNotification, download historyDownload, receipt func(context.Context, types.MessageID, types.ReceiptType) error,
) error {
	digest := sha256.Sum256([]byte(id))
	var staged bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM history_sync_chunks WHERE batch_digest = ?
	) OR EXISTS (
		SELECT 1 FROM history_sync_completed WHERE batch_digest = ?
	)`, digest[:], digest[:]).Scan(&staged); err != nil {
		return err
	}
	if !staged {
		data, err := downloadHistory(ctx, notification, download)
		if err != nil {
			return err
		}
		if err := s.checkpoint(ctx, b, digest, data, 0); err != nil {
			return err
		}
	}
	return receipt(ctx, id, types.ReceiptTypeHistorySync)
}

func downloadHistory(ctx context.Context, notification *waE2E.HistorySyncNotification, download historyDownload) (*waHistorySync.HistorySync, error) {
	dlCtx, cancel := context.WithTimeout(ctx, DefaultMediaTimeout)
	defer cancel()
	return download(dlCtx, notification, true)
}

func (s *historySpool) checkpoint(ctx context.Context, b *Bridge, digest [32]byte, data *waHistorySync.HistorySync, legacyID int64) error {
	chunks, err := b.prepareHistoryChunks(ctx, data)
	if err != nil {
		return err
	}
	// Persist permitted chunks (with their attachment metadata/credentials) directly into
	// protected archive storage when available. Only chunks that encounter a transient archive
	// failure (or spool-only callers with nil archive) are staged in the 0600 secure-delete spool.
	var pendingIndices []int
	var pendingChunks []historyChunk
	for index, chunk := range chunks {
		if b.archive != nil {
			if ingestErr := b.ingestHistoryChunk(ctx, chunk); ingestErr == nil {
				continue
			}
		}
		pendingIndices = append(pendingIndices, index)
		pendingChunks = append(pendingChunks, chunk)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, chunk := range pendingChunks {
		payload, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO history_sync_chunks (batch_digest, chunk_index, payload)
			VALUES (?, ?, ?) ON CONFLICT(batch_digest, chunk_index) DO NOTHING
		`, digest[:], pendingIndices[i], payload); err != nil {
			return err
		}
	}
	if len(pendingChunks) == 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO history_sync_completed (batch_digest, completed_at)
			VALUES (?, ?)
		`, digest[:], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	if legacyID != 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM history_sync_batches WHERE batch_id = ?", legacyID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(pendingChunks) > 0 {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

// Convert inherited raw spool rows in place. They were acknowledged by the
// previous writer, so remove a row only when its filtered replacement commits.
func (s *historySpool) importLegacy(ctx context.Context, b *Bridge, download historyDownload) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'history_sync_batches'
	)`).Scan(&exists); err != nil || !exists {
		return err
	}
	for ctx.Err() == nil {
		var id int64
		var downloaded bool
		var digest, payload []byte
		err := s.db.QueryRowContext(ctx, `SELECT batch_id, digest, payload, downloaded
			FROM history_sync_batches ORDER BY batch_id LIMIT 1`).Scan(&id, &digest, &payload, &downloaded)
		if err == sql.ErrNoRows {
			_, err = s.db.ExecContext(ctx, "DROP TABLE history_sync_batches")
			return err
		}
		if err != nil {
			return err
		}
		data := &waHistorySync.HistorySync{}
		if downloaded {
			err = proto.Unmarshal(payload, data)
		} else {
			var notification waE2E.HistorySyncNotification
			if err = proto.Unmarshal(payload, &notification); err == nil {
				data, err = downloadHistory(ctx, &notification, download)
			}
		}
		if err != nil {
			return err
		}
		var key [32]byte
		copy(key[:], digest)
		if err := s.checkpoint(ctx, b, key, data, id); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *historySpool) run(ctx context.Context, b *Bridge) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		legacyErr := s.importLegacy(ctx, b, b.client.DownloadHistorySync)
		replayErr := s.replay(ctx, b.ingestHistoryChunk)
		if errors.Join(legacyErr, replayErr) != nil && ctx.Err() == nil {
			b.logger.Warnf("bridge", "history_replay_pending", nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *historySpool) replay(ctx context.Context, ingest func(context.Context, historyChunk) error) error {
	for ctx.Err() == nil {
		var id int64
		var payload []byte
		err := s.db.QueryRowContext(ctx, "SELECT rowid, payload FROM history_sync_chunks ORDER BY rowid LIMIT 1").Scan(&id, &payload)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		var chunk historyChunk
		if err := json.Unmarshal(payload, &chunk); err != nil {
			return err
		}
		if err := ingest(ctx, chunk); err != nil {
			return err
		}
		// The next pending row is the durable cursor. A crash between the archive
		// commit and deletion can replay at most this chunk through archive dedupe.
		if _, err := s.db.ExecContext(ctx, "DELETE FROM history_sync_chunks WHERE rowid = ?", id); err != nil {
			return err
		}
	}
	return ctx.Err()
}
