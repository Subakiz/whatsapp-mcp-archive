package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// RedactID hashes a potentially sensitive identifier (JID, phone number, message ID)
// into a short, non-reversible 12-hex-char correlation token for structured logs.
func RedactID(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:6])
}

// RedactedLogger emits newline-delimited JSON logs containing ONLY structural
// metadata and sanitized error codes — never message content, phone numbers,
// names, media URLs, or media keys.
type RedactedLogger struct {
	mu  sync.Mutex
	out io.Writer
}

func NewRedactedLogger(out io.Writer) *RedactedLogger {
	if out == nil {
		out = os.Stdout
	}
	return &RedactedLogger{out: out}
}

func (l *RedactedLogger) Log(level, component, event string, fields map[string]any) {
	if l == nil {
		return
	}
	entry := map[string]any{
		"ts":        time.Now().UTC().Format(time.RFC3339),
		"level":     level,
		"component": component,
		"event":     event,
	}
	for k, v := range fields {
		// Defensive guard: never serialize known PII/secret field names even by mistake.
		switch k {
		case "content", "text", "caption", "name", "phone", "jid", "sender", "chat_jid", "url", "direct_path", "media_key", "vcard":
			continue
		default:
			entry[k] = v
		}
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(append(b, '\n'))
}

func (l *RedactedLogger) Infof(component, event string, fields map[string]any) {
	l.Log("INFO", component, event, fields)
}

func (l *RedactedLogger) Warnf(component, event string, fields map[string]any) {
	l.Log("WARN", component, event, fields)
}

func (l *RedactedLogger) Errorf(component, event string, fields map[string]any) {
	l.Log("ERROR", component, event, fields)
}

// ArchiveHealthSnapshot represents the singleton archive_health table state.
type ArchiveHealthSnapshot struct {
	ConnectionState       string `json:"connection_state"`
	LastConnectedAt       string `json:"last_connected_at,omitempty"`
	LastDisconnectedAt    string `json:"last_disconnected_at,omitempty"`
	LastOfflineSyncAt     string `json:"last_offline_sync_at,omitempty"`
	LastCommitAt          string `json:"last_commit_at,omitempty"`
	EventsIngestedTotal   int64  `json:"events_ingested_total"`
	EventsBlockedTotal    int64  `json:"events_blocked_total"`
	RevokesCapturedTotal  int64  `json:"revokes_captured_total"`
	EditsCapturedTotal    int64  `json:"edits_captured_total"`
	UndecryptableTotal    int64  `json:"undecryptable_total"`
	MediaQueuePending     int64  `json:"media_queue_pending"`
	MediaQueueDownloading int64  `json:"media_queue_downloading"`
	MediaReadyTotal       int64  `json:"media_ready_total"`
	MediaFailedTotal      int64  `json:"media_failed_total"`
	MediaBytesStored      int64  `json:"media_bytes_stored"`
	DiskFreeBytes         int64  `json:"disk_free_bytes"`
	StoragePressure       bool   `json:"storage_pressure"`
	SchemaVersion         int    `json:"schema_version"`
	UpdatedAt             string `json:"updated_at"`
}

// HealthTracker maintains aggregate operational metrics in archive_health.
type HealthTracker struct {
	db      *sql.DB
	writeMu *sync.Mutex
}

func NewHealthTracker(db *sql.DB, writeMu *sync.Mutex) *HealthTracker {
	if writeMu == nil {
		writeMu = &sync.Mutex{}
	}
	return &HealthTracker{db: db, writeMu: writeMu}
}

func (h *HealthTracker) SetConnectionState(ctx context.Context, state string) error {
	if h == nil || h.db == nil {
		return nil
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	switch state {
	case "connected":
		_, err := h.db.ExecContext(ctx, `
			UPDATE archive_health
			SET connection_state = ?, last_connected_at = ?, updated_at = ?
			WHERE singleton_id = 1
		`, state, nowStr, nowStr)
		return err
	case "disconnected", "logged_out", "stream_replaced":
		_, err := h.db.ExecContext(ctx, `
			UPDATE archive_health
			SET connection_state = ?, last_disconnected_at = ?, updated_at = ?
			WHERE singleton_id = 1
		`, state, nowStr, nowStr)
		return err
	default:
		_, err := h.db.ExecContext(ctx, `
			UPDATE archive_health
			SET connection_state = ?, updated_at = ?
			WHERE singleton_id = 1
		`, state, nowStr)
		return err
	}
}

func (h *HealthTracker) RecordOfflineSyncCompleted(ctx context.Context) error {
	if h == nil || h.db == nil {
		return nil
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	_, err := h.db.ExecContext(ctx, `
		UPDATE archive_health
		SET last_offline_sync_at = ?, updated_at = ?
		WHERE singleton_id = 1
	`, nowStr, nowStr)
	return err
}

func (h *HealthTracker) IncrementBlocked(ctx context.Context) error {
	if h == nil || h.db == nil {
		return nil
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	_, err := h.db.ExecContext(ctx, `
		UPDATE archive_health
		SET events_blocked_total = events_blocked_total + 1, updated_at = ?
		WHERE singleton_id = 1
	`, nowStr)
	return err
}

// RefreshMediaAndDiskStats recomputes media queue counters and available disk space.
func (h *HealthTracker) RefreshMediaAndDiskStats(ctx context.Context, mediaDir string, cacheBudgetBytes, minFreeBytes int64) error {
	if h == nil || h.db == nil {
		return nil
	}
	var freeBytes int64
	if mediaDir != "" {
		if fb, err := DiskFreeBytes(mediaDir); err == nil {
			freeBytes = fb
		}
	}

	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	var pending, downloading, ready, failed, storedBytes int64
	err := h.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN status IN ('pending', 'retry_wait') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'downloading' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'ready' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('failed', 'integrity_failed', 'expired', 'too_large', 'quota_exceeded') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'ready' THEN actual_bytes ELSE 0 END), 0)
		FROM media_attachments
	`).Scan(&pending, &downloading, &ready, &failed, &storedBytes)
	if err != nil {
		return err
	}

	pressure := false
	if minFreeBytes > 0 && freeBytes > 0 && freeBytes < minFreeBytes {
		pressure = true
	}
	if cacheBudgetBytes > 0 && storedBytes >= cacheBudgetBytes {
		pressure = true
	}

	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = h.db.ExecContext(ctx, `
		UPDATE archive_health
		SET media_queue_pending = ?,
			media_queue_downloading = ?,
			media_ready_total = ?,
			media_failed_total = ?,
			media_bytes_stored = ?,
			disk_free_bytes = ?,
			storage_pressure = ?,
			updated_at = ?
		WHERE singleton_id = 1
	`, pending, downloading, ready, failed, storedBytes, freeBytes, pressure, nowStr)
	return err
}

func (h *HealthTracker) ReadHealth(ctx context.Context) (*ArchiveHealthSnapshot, error) {
	if h == nil || h.db == nil {
		return nil, sql.ErrConnDone
	}
	var snap ArchiveHealthSnapshot
	var lastConn, lastDisconn, lastOff, lastCommit sql.NullString
	err := h.db.QueryRowContext(ctx, `
		SELECT
			connection_state,
			last_connected_at,
			last_disconnected_at,
			last_offline_sync_at,
			last_commit_at,
			events_ingested_total,
			events_blocked_total,
			revokes_captured_total,
			edits_captured_total,
			undecryptable_total,
			media_queue_pending,
			media_queue_downloading,
			media_ready_total,
			media_failed_total,
			media_bytes_stored,
			disk_free_bytes,
			storage_pressure,
			schema_version,
			updated_at
		FROM archive_health
		WHERE singleton_id = 1
	`).Scan(
		&snap.ConnectionState,
		&lastConn,
		&lastDisconn,
		&lastOff,
		&lastCommit,
		&snap.EventsIngestedTotal,
		&snap.EventsBlockedTotal,
		&snap.RevokesCapturedTotal,
		&snap.EditsCapturedTotal,
		&snap.UndecryptableTotal,
		&snap.MediaQueuePending,
		&snap.MediaQueueDownloading,
		&snap.MediaReadyTotal,
		&snap.MediaFailedTotal,
		&snap.MediaBytesStored,
		&snap.DiskFreeBytes,
		&snap.StoragePressure,
		&snap.SchemaVersion,
		&snap.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	snap.LastConnectedAt = lastConn.String
	snap.LastDisconnectedAt = lastDisconn.String
	snap.LastOfflineSyncAt = lastOff.String
	snap.LastCommitAt = lastCommit.String
	return &snap, nil
}

// DiskFreeBytes returns available bytes for unprivileged users on the filesystem containing path.
func DiskFreeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	avail := uint64(st.Bavail) * uint64(st.Bsize)
	if avail > uint64(1<<62) {
		return int64(1 << 62), nil
	}
	return int64(avail), nil
}
