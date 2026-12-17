package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// MediaQueueConfig controls concurrency, quotas, disk safety margins, and retries.
type MediaQueueConfig struct {
	Workers          int
	MaxFileBytes     int64
	CacheBudgetBytes int64
	MinFreeDiskBytes int64
	DownloadTimeout  time.Duration
	MaxAttempts      int
	LeaseDuration    time.Duration
	RetryBackoff     []time.Duration
	PollInterval     time.Duration
	DiskFreeFunc     func(path string) (int64, error)
}

func defaultMediaQueueConfig(cfg MediaQueueConfig) MediaQueueConfig {
	if cfg.Workers <= 0 {
		cfg.Workers = DefaultMediaWorkerCount
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = DefaultMaxMediaBytes
	}
	if cfg.CacheBudgetBytes <= 0 {
		cfg.CacheBudgetBytes = DefaultMediaCacheBudget
	}
	if cfg.MinFreeDiskBytes <= 0 {
		cfg.MinFreeDiskBytes = DefaultMinFreeDiskBytes
	}
	if cfg.DownloadTimeout <= 0 {
		cfg.DownloadTimeout = DefaultMediaTimeout
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = DefaultMediaMaxAttempts
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = DefaultMediaLeaseSeconds * time.Second
	}
	if len(cfg.RetryBackoff) == 0 {
		cfg.RetryBackoff = []time.Duration{5 * time.Second, 20 * time.Second, 60 * time.Second}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.DiskFreeFunc == nil {
		cfg.DiskFreeFunc = DiskFreeBytes
	}
	return cfg
}

// MediaQueue is the single durable SQLite-backed download queue serving both
// eager capture and on-demand historical recovery.
type MediaQueue struct {
	db         *sql.DB
	writeMu    *sync.Mutex
	store      *MediaStore
	downloader MediaDownloader
	policy     *BlockPolicy
	identity   *IdentityManager
	health     *HealthTracker
	logger     *RedactedLogger
	cfg        MediaQueueConfig

	wakeCh chan struct{}

	budgetMu          sync.Mutex
	reservedBytes     int64
	reservedDiskBytes int64

	waitMu  sync.Mutex
	waiters map[int64][]chan struct{}

	stopOnce        sync.Once
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	processLock     *os.File
	ownsProcessLock bool
}

type MediaQueueOptions struct {
	DB          *sql.DB
	WriteMu     *sync.Mutex
	Store       *MediaStore
	Downloader  MediaDownloader
	Policy      *BlockPolicy
	Identity    *IdentityManager
	Health      *HealthTracker
	Logger      *RedactedLogger
	Config      MediaQueueConfig
	ProcessLock *os.File
}

func NewMediaQueue(opts MediaQueueOptions) *MediaQueue {
	mu := opts.WriteMu
	if mu == nil {
		mu = &sync.Mutex{}
	}
	cfg := defaultMediaQueueConfig(opts.Config)
	return &MediaQueue{
		db:          opts.DB,
		writeMu:     mu,
		store:       opts.Store,
		downloader:  opts.Downloader,
		policy:      opts.Policy,
		identity:    opts.Identity,
		health:      opts.Health,
		logger:      opts.Logger,
		cfg:         cfg,
		wakeCh:      make(chan struct{}, 1),
		waiters:     make(map[int64][]chan struct{}),
		processLock: opts.ProcessLock,
	}
}

func lockBridgeProcess(storeDir string) (*os.File, error) {
	path := filepath.Join(storeDir, ".bridge.lock")
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("bridge lock is not a regular file")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("acquire exclusive bridge lock: %w", err)
	}
	return f, nil
}

// RecoverOnStartup cleans abandoned partial staging files and resets interrupted
// 'downloading' leases back to 'pending' (or 'failed' if max attempts exhausted)
// without touching 'pending_historical' rows or evicting archived media.
func (q *MediaQueue) RecoverOnStartup(ctx context.Context) error {
	if q.processLock == nil {
		return fmt.Errorf("bridge lock required for media recovery")
	}
	if err := q.removeUncommittedFiles(ctx); err != nil {
		return err
	}
	if _, err := q.store.CleanupPartials(); err != nil {
		return fmt.Errorf("cleanup partial files: %w", err)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	q.writeMu.Lock()
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		q.writeMu.Unlock()
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Interrupted downloads with remaining attempts -> pending for clean retry.
	if _, err := tx.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = CASE WHEN attempts >= ? THEN 'failed' ELSE 'pending' END,
			lease_owner = '',
			lease_token = '',
			staged_rel_path = '',
			lease_expires_at = NULL,
			failure_code = CASE WHEN attempts >= ? THEN 'interrupted_max_attempts' ELSE failure_code END,
			updated_at = ?
		WHERE status = 'downloading'
	`, q.cfg.MaxAttempts, q.cfg.MaxAttempts, nowStr); err != nil {
		q.writeMu.Unlock()
		return fmt.Errorf("recover downloading leases: %w", err)
	}

	if err := tx.Commit(); err != nil {
		q.writeMu.Unlock()
		return err
	}
	q.writeMu.Unlock()

	if q.health != nil {
		_ = q.health.RefreshMediaAndDiskStats(ctx, q.store.RootDir(), q.cfg.CacheBudgetBytes, q.cfg.MinFreeDiskBytes)
	}
	return nil
}

func (q *MediaQueue) removeUncommittedFiles(ctx context.Context) error {
	rows, err := q.db.QueryContext(ctx, `
		SELECT staged_rel_path FROM media_attachments AS interrupted
		WHERE status = 'downloading' AND staged_rel_path != '' AND NOT EXISTS (
			SELECT 1 FROM media_attachments AS ready
			WHERE ready.status = 'ready' AND ready.local_rel_path = interrupted.staged_rel_path
		)
	`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var relPath string
		if err := rows.Scan(&relPath); err != nil {
			return err
		}
		if err := q.store.removePublished(relPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return rows.Err()
}

// Start launches the bounded worker pool after running startup crash recovery.
func (q *MediaQueue) Start(parentCtx context.Context) error {
	if q.processLock == nil {
		lock, err := lockBridgeProcess(filepath.Dir(q.store.RootDir()))
		if err != nil {
			return err
		}
		q.processLock = lock
		q.ownsProcessLock = true
	}
	if err := q.RecoverOnStartup(parentCtx); err != nil {
		q.Stop()
		return err
	}
	ctx, cancel := context.WithCancel(parentCtx)
	q.cancel = cancel

	for i := 0; i < q.cfg.Workers; i++ {
		workerID := fmt.Sprintf("worker-%d", i+1)
		q.wg.Add(1)
		go q.workerLoop(ctx, workerID)
	}
	q.Wake()
	return nil
}

// Stop signals all workers to finish and waits for clean shutdown.
func (q *MediaQueue) Stop() {
	q.stopOnce.Do(func() {
		if q.cancel != nil {
			q.cancel()
		}
		q.wg.Wait()
		if q.ownsProcessLock {
			q.processLock.Close()
		}
	})
}

// Wake notifies workers via a non-blocking bounded channel so ingestion never blocks.
func (q *MediaQueue) Wake() {
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
}

func (q *MediaQueue) workerLoop(ctx context.Context, workerID string) {
	defer q.wg.Done()
	ticker := time.NewTicker(q.cfg.PollInterval)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}
		job, err := q.claimNextJob(ctx, workerID)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if q.logger != nil {
				q.logger.Warnf("media_queue", "claim_error", map[string]any{"worker": workerID})
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			continue
		}
		if job != nil {
			q.processJob(ctx, workerID, job)
			// Immediately try to drain next ready job before sleeping.
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-q.wakeCh:
		case <-ticker.C:
		}
	}
}

type mediaJob struct {
	AttachmentID     int64
	EventID          int64
	ChatJID          string
	MessageID        string
	SenderJID        string
	Ordinal          int
	MediaKind        string
	MimeType         string
	OriginalFilename string
	DirectPath       string
	URL              string
	MediaKey         []byte
	FileSHA256       []byte
	FileEncSHA256    []byte
	FileLength       int64
	Attempts         int
	LeaseToken       string
}

func (q *MediaQueue) claimNextJob(ctx context.Context, workerID string) (*mediaJob, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	leaseExpStr := now.Add(q.cfg.LeaseDuration).Format(time.RFC3339Nano)

	q.writeMu.Lock()
	defer q.writeMu.Unlock()

	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Reclaim any expired leases from stalled workers.
	if _, err := tx.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = CASE WHEN attempts >= ? THEN 'failed' ELSE 'pending' END,
			lease_owner = '',
			lease_token = '',
			staged_rel_path = '',
			lease_expires_at = NULL,
			failure_code = CASE WHEN attempts >= ? THEN 'lease_expired_max_attempts' ELSE failure_code END,
			updated_at = ?
		WHERE status = 'downloading'
		  AND staged_rel_path = ''
		  AND lease_expires_at IS NOT NULL
		  AND julianday(lease_expires_at) <= julianday(?)
	`, q.cfg.MaxAttempts, q.cfg.MaxAttempts, nowStr, nowStr); err != nil {
		return nil, err
	}

	var job mediaJob
	err = tx.QueryRowContext(ctx, `
		SELECT
			ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id,
			COALESCE(NULLIF(ms.sender_jid, ''), me.actor_jid, ''),
			ma.ordinal, ma.media_kind, ma.mime_type, ma.original_filename,
			ma.direct_path, ma.url, ma.media_key, ma.file_sha256, ma.file_enc_sha256,
			ma.file_length, ma.attempts
		FROM media_attachments ma
		JOIN message_events me ON me.event_id = ma.event_id AND me.auth_pending = 0
		JOIN message_state ms ON ms.chat_jid = ma.chat_jid AND ms.message_id = ma.message_id
		WHERE ma.status = 'pending'
		   OR (ma.status = 'retry_wait' AND (ma.next_retry_at IS NULL OR julianday(ma.next_retry_at) <= julianday(?)))
		ORDER BY ma.priority DESC, ma.created_at ASC, ma.attachment_id ASC
		LIMIT 1
	`, nowStr).Scan(
		&job.AttachmentID, &job.EventID, &job.ChatJID, &job.MessageID,
		&job.SenderJID,
		&job.Ordinal, &job.MediaKind, &job.MimeType, &job.OriginalFilename,
		&job.DirectPath, &job.URL, &job.MediaKey, &job.FileSHA256, &job.FileEncSHA256,
		&job.FileLength, &job.Attempts,
	)
	if err == sql.ErrNoRows {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	job.Attempts++
	job.LeaseToken, err = randomHexID(16)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = 'downloading',
			lease_owner = ?,
			lease_token = ?,
			lease_expires_at = ?,
			attempts = ?,
			updated_at = ?
		WHERE attachment_id = ?
	`, workerID, job.LeaseToken, leaseExpStr, job.Attempts, nowStr, job.AttachmentID); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &job, nil
}

func (q *MediaQueue) processJob(ctx context.Context, workerID string, job *mediaJob) {
	defer q.notifyWaiters(job.AttachmentID)

	// Re-check policy and legacy sender authorization before touching the network.
	if q.denyJob(ctx, job) {
		return
	}

	// 2. Validate size & credentials before touching disk or network.
	if job.FileLength > q.cfg.MaxFileBytes {
		q.finishJobError(ctx, job, "too_large", "declared_exceeds_max_size", false, 0)
		return
	}
	if _, err := ResolveDownloadDirectPath(job.DirectPath, job.URL); err != nil {
		q.finishJobError(ctx, job, "missing_metadata", "missing_or_untrusted_url", false, 0)
		return
	}
	if len(job.MediaKey) != 32 || len(job.FileSHA256) != 32 || len(job.FileEncSHA256) != 32 {
		q.finishJobError(ctx, job, "missing_metadata", "incomplete_crypto_metadata", false, 0)
		return
	}
	if q.downloader == nil {
		q.finishJobError(ctx, job, "unavailable", "downloader_unavailable", false, 0)
		return
	}

	// 3. Reserve quota & check minimum free disk space BEFORE downloading.
	estBytes := job.FileLength
	if estBytes <= 0 {
		estBytes = q.cfg.MaxFileBytes
	}
	if err := q.reserveStorage(ctx, estBytes); err != nil {
		q.finishJobError(ctx, job, "quota_exceeded", err.Error(), false, 0)
		return
	}
	reserved := true
	defer func() {
		if reserved {
			q.releaseStorage(estBytes)
		}
	}()

	// 4. Create bounded staging file (+64 bytes headroom for AES padding + 10B HMAC during decryption).
	boundedFile, stagePath, err := q.store.CreateStagingFile(estBytes + mediaStreamOverhead)
	if err != nil {
		q.finishJobError(ctx, job, "failed", "staging_create_failed", false, 0)
		return
	}

	dlCtx, cancel := context.WithTimeout(ctx, q.cfg.DownloadTimeout)
	dlErr := q.downloader.DownloadToFile(dlCtx, MediaDownloadRequest{
		AttachmentID:  job.AttachmentID,
		MediaKind:     job.MediaKind,
		DirectPath:    job.DirectPath,
		URL:           job.URL,
		MediaKey:      job.MediaKey,
		FileSHA256:    job.FileSHA256,
		FileEncSHA256: job.FileEncSHA256,
		FileLength:    job.FileLength,
	}, boundedFile)
	cancel()
	_ = boundedFile.Close()

	if dlErr != nil {
		_ = q.store.removeStage(stagePath)
		status, code, retryable := ClassifyDownloadError(dlErr)
		if errors.Is(dlErr, context.Canceled) && ctx.Err() != nil {
			// Process shutting down: leave pending without consuming permanent failure.
			q.requeueInterrupted(job)
			return
		}
		q.handleJobOutcomeError(ctx, job, status, code, retryable)
		return
	}

	// Policy or an alias can change while a download is in flight.
	if q.denyJob(ctx, job) {
		_ = q.store.removeStage(stagePath)
		return
	}

	status, code := q.publishJob(ctx, job, stagePath, estBytes)
	reserved = false
	if status != "" {
		q.finishJobError(ctx, job, status, code, false, 0)
	}
	if q.health != nil {
		_ = q.health.RefreshMediaAndDiskStats(ctx, q.store.RootDir(), q.cfg.CacheBudgetBytes, q.cfg.MinFreeDiskBytes)
	}
}

var errStaleMediaLease = errors.New("media lease is no longer owned")

const mediaStreamOverhead = 64

func (q *MediaQueue) publishJob(ctx context.Context, job *mediaJob, stagePath string, reserved int64) (string, string) {
	q.budgetMu.Lock()
	defer func() {
		q.reservedBytes -= reserved
		q.reservedDiskBytes -= reserved + mediaStreamOverhead
		q.budgetMu.Unlock()
	}()
	q.writeMu.Lock()
	defer q.writeMu.Unlock()

	quotaFailure := ""
	pub, err := q.store.verifyAndPublish(stagePath, q.cfg.MaxFileBytes, job.FileSHA256, job.MediaKind, job.MimeType, func(result PublishResult) error {
		if job.FileLength > 0 && result.ActualBytes != job.FileLength {
			return ErrIntegrityFailed
		}
		if err := q.checkStorageLocked(ctx, result.ActualBytes, reserved, true); err != nil {
			quotaFailure = err.Error()
			return err
		}
		// SQLite commits the intent before the filesystem rename. A crash
		// before the ready commit leaves a recoverable, unpublished path.
		res, err := q.db.ExecContext(ctx, `
			UPDATE media_attachments SET staged_rel_path = ?
			WHERE attachment_id = ? AND status = 'downloading' AND lease_token = ?
		`, result.RelPath, job.AttachmentID, job.LeaseToken)
		return checkLeaseUpdate(res, err)
	})
	if err == nil {
		err = q.commitReady(ctx, job, pub)
		if err == nil {
			return "", ""
		}
	}
	if pub != nil {
		if removeErr := q.store.removePublished(pub.RelPath); removeErr != nil && !os.IsNotExist(removeErr) {
			if q.logger != nil {
				q.logger.Errorf("media_queue", "publish_cleanup_failed", nil)
			}
			// Keep the intent for startup recovery.
			return "", ""
		}
	}
	if q.logger != nil && pub != nil {
		q.logger.Errorf("media_queue", "commit_ready_failed", map[string]any{"attachment_id": job.AttachmentID})
	}
	if errors.Is(err, errStaleMediaLease) {
		return "", ""
	}
	if quotaFailure != "" {
		return "quota_exceeded", quotaFailure
	}
	status, code, retryable := ClassifyDownloadError(err)
	if retryable {
		return "failed", "publish_failed"
	}
	return status, code
}

func (q *MediaQueue) commitReady(ctx context.Context, job *mediaJob, pub *PublishResult) error {
	result, err := q.db.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = 'ready', local_rel_path = ?, actual_bytes = ?, actual_sha256 = ?, detected_mime = ?,
			lease_owner = '', lease_token = '', staged_rel_path = '', lease_expires_at = NULL,
			next_retry_at = NULL, failure_code = '', updated_at = ?
		WHERE attachment_id = ? AND status = 'downloading' AND lease_token = ?
	`, pub.RelPath, pub.ActualBytes, pub.ActualSHA256, pub.DetectedMIME,
		time.Now().UTC().Format(time.RFC3339Nano), job.AttachmentID, job.LeaseToken)
	return checkLeaseUpdate(result, err)
}

func checkLeaseUpdate(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errStaleMediaLease
	}
	return nil
}

func (q *MediaQueue) reserveStorage(ctx context.Context, estBytes int64) error {
	q.budgetMu.Lock()
	defer q.budgetMu.Unlock()
	if err := q.checkStorageLocked(ctx, estBytes, 0, false); err != nil {
		return err
	}
	q.reservedBytes += estBytes
	q.reservedDiskBytes += estBytes + mediaStreamOverhead
	return nil
}

func (q *MediaQueue) checkStorageLocked(ctx context.Context, size, ownReservation int64, staged bool) error {
	freeBytes, err := q.cfg.DiskFreeFunc(q.store.RootDir())
	if err != nil {
		return fmt.Errorf("disk_stat_error")
	}
	requiredDisk := q.reservedDiskBytes + size + mediaStreamOverhead
	if staged {
		// statfs already accounts for the bytes of this staged file.
		requiredDisk = q.reservedDiskBytes - ownReservation - mediaStreamOverhead
	}
	if freeBytes < q.cfg.MinFreeDiskBytes || freeBytes-q.cfg.MinFreeDiskBytes < requiredDisk {
		return fmt.Errorf("low_disk_space")
	}
	var storedBytes int64
	if err := q.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(actual_bytes), 0) FROM media_attachments WHERE status = 'ready'
	`).Scan(&storedBytes); err != nil {
		return fmt.Errorf("quota_query_error")
	}
	if storedBytes+q.reservedBytes-ownReservation+size > q.cfg.CacheBudgetBytes {
		return fmt.Errorf("cache_budget_exceeded")
	}
	return nil
}

func (q *MediaQueue) releaseStorage(estBytes int64) {
	q.budgetMu.Lock()
	defer q.budgetMu.Unlock()
	q.reservedBytes -= estBytes
	q.reservedDiskBytes -= estBytes + mediaStreamOverhead
}

func (q *MediaQueue) handleJobOutcomeError(ctx context.Context, job *mediaJob, status, code string, retryable bool) {
	if retryable && job.Attempts < q.cfg.MaxAttempts {
		idx := job.Attempts - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(q.cfg.RetryBackoff) {
			idx = len(q.cfg.RetryBackoff) - 1
		}
		q.finishJobError(ctx, job, "retry_wait", code, true, q.cfg.RetryBackoff[idx])
		return
	}
	if retryable {
		status = "failed"
	}
	q.finishJobError(ctx, job, status, code, false, 0)
}

func (q *MediaQueue) finishJobError(ctx context.Context, job *mediaJob, status, code string, setRetry bool, backoff time.Duration) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	var nextRetry sql.NullString
	if setRetry {
		nextRetry = sql.NullString{
			String: now.Add(backoff).Format(time.RFC3339Nano),
			Valid:  true,
		}
	}
	q.writeMu.Lock()
	result, err := q.db.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = ?,
			failure_code = ?,
			next_retry_at = ?,
			lease_owner = '',
			lease_token = '',
			staged_rel_path = '',
			lease_expires_at = NULL,
			updated_at = ?
		WHERE attachment_id = ? AND status = 'downloading' AND lease_token = ?
	`, status, code, nextRetry, nowStr, job.AttachmentID, job.LeaseToken)
	q.writeMu.Unlock()

	if checkLeaseUpdate(result, err) == nil && q.health != nil {
		_ = q.health.RefreshMediaAndDiskStats(ctx, q.store.RootDir(), q.cfg.CacheBudgetBytes, q.cfg.MinFreeDiskBytes)
	}
}

func (q *MediaQueue) requeueInterrupted(job *mediaJob) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	q.writeMu.Lock()
	result, err := q.db.Exec(`
		UPDATE media_attachments
		SET status = 'pending',
			attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END,
			lease_owner = '',
			lease_token = '',
			staged_rel_path = '',
			lease_expires_at = NULL,
			updated_at = ?
		WHERE attachment_id = ? AND status = 'downloading' AND lease_token = ?
	`, nowStr, job.AttachmentID, job.LeaseToken)
	q.writeMu.Unlock()
	if err := checkLeaseUpdate(result, err); err != nil && !errors.Is(err, errStaleMediaLease) && q.logger != nil {
		q.logger.Warnf("media_queue", "requeue_interrupted_failed", nil)
	}
}

func (q *MediaQueue) registerWaiter(attachmentID int64) chan struct{} {
	ch := make(chan struct{}, 1)
	q.waitMu.Lock()
	q.waiters[attachmentID] = append(q.waiters[attachmentID], ch)
	q.waitMu.Unlock()
	return ch
}

func (q *MediaQueue) unregisterWaiter(attachmentID int64, ch chan struct{}) {
	q.waitMu.Lock()
	defer q.waitMu.Unlock()
	list := q.waiters[attachmentID]
	for i, c := range list {
		if c == ch {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(q.waiters, attachmentID)
	} else {
		q.waiters[attachmentID] = list
	}
}

func (q *MediaQueue) notifyWaiters(attachmentID int64) {
	q.waitMu.Lock()
	list := append([]chan struct{}(nil), q.waiters[attachmentID]...)
	q.waitMu.Unlock()
	for _, ch := range list {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// EnsureMediaRequest identifies an attachment strictly by archive identity (never caller URL/key/path).
type EnsureMediaRequest struct {
	ChatJID     string `json:"chat_jid"`
	MessageID   string `json:"message_id"`
	RevisionID  *int64 `json:"revision_id,omitempty"`
	Index       int    `json:"index"`
	WaitSeconds int    `json:"wait_seconds,omitempty"`
}

// EnsureMediaResponse returns explicit attachment status and validated relative path when ready.
type EnsureMediaResponse struct {
	Status           string `json:"status"`
	AttachmentID     int64  `json:"attachment_id,omitempty"`
	RevisionID       int64  `json:"revision_id,omitempty"`
	Index            int    `json:"index"`
	MediaKind        string `json:"media_kind,omitempty"`
	MimeType         string `json:"mime_type,omitempty"`
	DetectedMIME     string `json:"detected_mime,omitempty"`
	OriginalFilename string `json:"original_filename,omitempty"`
	LocalRelPath     string `json:"local_rel_path,omitempty"`
	ActualBytes      int64  `json:"actual_bytes,omitempty"`
	ActualSHA256     string `json:"actual_sha256,omitempty"`
	FailureCode      string `json:"failure_code,omitempty"`
}

// EnsureAttachment resolves an attachment by archive identity, enforces blocklist,
// promotes 'pending_historical' rows to active 'pending' on demand, and optionally
// waits up to wait_seconds (capped at 5s) for completion.
func (q *MediaQueue) EnsureAttachment(ctx context.Context, req EnsureMediaRequest) (EnsureMediaResponse, error) {
	resp := EnsureMediaResponse{Index: req.Index}
	req.ChatJID = normalizeJIDString(req.ChatJID)
	if req.ChatJID == "" || req.MessageID == "" || req.Index < 0 {
		resp.Status = "unavailable"
		resp.FailureCode = "invalid_request"
		return resp, nil
	}

	if denied := q.ensureDenial(ctx, req.Index, req.ChatJID, ""); denied != nil {
		return *denied, nil
	}
	row, sender, err := q.lookupAttachment(ctx, req)
	if err == sql.ErrNoRows {
		resp.Status, resp.FailureCode = "unavailable", "not_found"
		return resp, nil
	}
	if err != nil {
		return resp, err
	}
	if denied := q.ensureDenial(ctx, req.Index, row.ChatJID, sender); denied != nil {
		return *denied, nil
	}

	switch row.Status {
	case "pending_historical", "failed", "retry_wait":
		if err := q.promoteForOnDemand(ctx, row.AttachmentID); err != nil {
			return resp, err
		}
	case "pending":
		q.Wake()
	}
	waitSec := min(req.WaitSeconds, 5)
	if waitSec <= 0 {
		latest, sender, err := q.lookupAttachmentByID(ctx, row.AttachmentID)
		if err != nil {
			return resp, err
		}
		return q.authorizedResponse(ctx, latest, sender), nil
	}

	ch := q.registerWaiter(row.AttachmentID)
	defer q.unregisterWaiter(row.AttachmentID, ch)
	deadline := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer deadline.Stop()

	for {
		latest, sender, err := q.lookupAttachmentByID(ctx, row.AttachmentID)
		if err != nil {
			return resp, err
		}
		if latest.Status != "pending" && latest.Status != "downloading" {
			return q.authorizedResponse(ctx, latest, sender), nil
		}
		select {
		case <-ctx.Done():
			return resp, ctx.Err()
		case <-deadline.C:
			return q.authorizedResponse(ctx, latest, sender), nil
		case <-ch:
		}
	}
}

func (q *MediaQueue) denyJob(ctx context.Context, job *mediaJob) bool {
	denied := q.ensureDenial(ctx, job.Ordinal, job.ChatJID, job.SenderJID)
	if denied == nil {
		return false
	}
	if denied.FailureCode == "policy_unavailable" {
		q.handleJobOutcomeError(ctx, job, "retry_wait", denied.FailureCode, true)
	} else {
		q.finishJobError(ctx, job, "failed", denied.FailureCode, false, 0)
	}
	return true
}

func (q *MediaQueue) ensureDenial(ctx context.Context, index int, chat, sender string) *EnsureMediaResponse {
	blocked, err := q.identity.IsBlocked(ctx, q.policy, []string{chat, sender}, nil)
	if err != nil {
		return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "policy_unavailable"}
	}
	if blocked {
		return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "blocked"}
	}
	if bareSenderDigits(sender) {
		aliases, err := q.identity.ExpandActiveAliasesForAuth(ctx, nil, sender)
		if err != nil {
			return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "policy_unavailable"}
		}
		if len(aliases) == 0 {
			return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "unverified_sender"}
		}
		aliasBlocked, err := q.identity.IsBlocked(ctx, q.policy, aliases, nil)
		if err != nil {
			return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "policy_unavailable"}
		}
		if aliasBlocked {
			return &EnsureMediaResponse{Status: "unavailable", Index: index, FailureCode: "blocked"}
		}
	}
	return nil
}

func (q *MediaQueue) authorizedResponse(ctx context.Context, row *attachmentRecord, sender string) EnsureMediaResponse {
	if row.Status == "ready" {
		if _, err := q.store.ResolveSafeRelativePath(row.LocalRelPath); err != nil {
			row.Status, row.FailureCode = "integrity_failed", "unsafe_path"
		}
	}
	if denied := q.ensureDenial(ctx, row.Ordinal, row.ChatJID, sender); denied != nil {
		return *denied
	}
	return row.toResponse()
}

func (q *MediaQueue) promoteForOnDemand(ctx context.Context, attachmentID int64) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	q.writeMu.Lock()
	_, err := q.db.ExecContext(ctx, `
		UPDATE media_attachments
		SET status = 'pending',
			priority = max(priority, 20),
			attempts = CASE WHEN status = 'failed' THEN 0 ELSE attempts END,
			next_retry_at = NULL, failure_code = '', updated_at = ?
		WHERE attachment_id = ? AND status IN ('pending_historical', 'failed', 'retry_wait')
	`, nowStr, attachmentID)
	q.writeMu.Unlock()
	if err == nil {
		q.Wake()
	}
	return err
}

type attachmentRecord struct {
	AttachmentID     int64
	EventID          int64
	ChatJID          string
	MessageID        string
	Ordinal          int
	MediaKind        string
	MimeType         string
	DetectedMIME     string
	OriginalFilename string
	LocalRelPath     string
	ActualBytes      int64
	ActualSHA256     string
	Status           string
	FailureCode      string
}

func (r *attachmentRecord) toResponse() EnsureMediaResponse {
	rel := ""
	if r.Status == "ready" {
		rel = r.LocalRelPath
	}
	status := r.Status
	if status == "pending_historical" {
		status = "pending"
	}
	return EnsureMediaResponse{
		Status:           status,
		AttachmentID:     r.AttachmentID,
		RevisionID:       r.EventID,
		Index:            r.Ordinal,
		MediaKind:        r.MediaKind,
		MimeType:         r.MimeType,
		DetectedMIME:     r.DetectedMIME,
		OriginalFilename: r.OriginalFilename,
		LocalRelPath:     rel,
		ActualBytes:      r.ActualBytes,
		ActualSHA256:     r.ActualSHA256,
		FailureCode:      r.FailureCode,
	}
}

func (q *MediaQueue) lookupAttachment(ctx context.Context, req EnsureMediaRequest) (*attachmentRecord, string, error) {
	var rec attachmentRecord
	var sender string
	var err error
	if req.RevisionID != nil && *req.RevisionID > 0 {
		err = q.db.QueryRowContext(ctx, `
			SELECT ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id, ma.ordinal,
				   ma.media_kind, ma.mime_type, ma.detected_mime, ma.original_filename,
				   ma.local_rel_path, ma.actual_bytes, ma.actual_sha256, ma.status, ma.failure_code,
				   COALESCE(NULLIF(ms.sender_jid, ''), me.actor_jid, '')
			FROM media_attachments ma
			JOIN message_events me ON me.event_id = ma.event_id AND me.auth_pending = 0
		JOIN message_state ms ON ms.chat_jid = ma.chat_jid AND ms.message_id = ma.message_id
			WHERE ma.chat_jid = ? AND ma.message_id = ? AND ma.event_id = ? AND ma.ordinal = ?
			LIMIT 1
		`, req.ChatJID, req.MessageID, *req.RevisionID, req.Index).Scan(
			&rec.AttachmentID, &rec.EventID, &rec.ChatJID, &rec.MessageID, &rec.Ordinal,
			&rec.MediaKind, &rec.MimeType, &rec.DetectedMIME, &rec.OriginalFilename,
			&rec.LocalRelPath, &rec.ActualBytes, &rec.ActualSHA256, &rec.Status, &rec.FailureCode,
			&sender,
		)
	} else {
		err = q.db.QueryRowContext(ctx, `
			SELECT ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id, ma.ordinal,
				   ma.media_kind, ma.mime_type, ma.detected_mime, ma.original_filename,
				   ma.local_rel_path, ma.actual_bytes, ma.actual_sha256, ma.status, ma.failure_code,
				   COALESCE(NULLIF(ms.sender_jid, ''), me.actor_jid, '')
			FROM media_attachments ma
			JOIN message_events me ON me.event_id = ma.event_id AND me.auth_pending = 0
		JOIN message_state ms ON ms.chat_jid = ma.chat_jid AND ms.message_id = ma.message_id
			WHERE ma.chat_jid = ? AND ma.message_id = ? AND ma.ordinal = ?
			  AND (ma.event_id = ms.current_revision_event_id OR me.event_kind IN ('original', 'edit', 'legacy_snapshot'))
			ORDER BY COALESCE(ma.event_id = ms.current_revision_event_id, 0) DESC,
				(me.event_kind != 'legacy_snapshot') DESC,
				julianday(me.event_timestamp) DESC, ma.event_id DESC
			LIMIT 1
		`, req.ChatJID, req.MessageID, req.Index).Scan(
			&rec.AttachmentID, &rec.EventID, &rec.ChatJID, &rec.MessageID, &rec.Ordinal,
			&rec.MediaKind, &rec.MimeType, &rec.DetectedMIME, &rec.OriginalFilename,
			&rec.LocalRelPath, &rec.ActualBytes, &rec.ActualSHA256, &rec.Status, &rec.FailureCode,
			&sender,
		)
	}
	if err != nil {
		return nil, "", err
	}
	return &rec, sender, nil
}

func (q *MediaQueue) lookupAttachmentByID(ctx context.Context, attachmentID int64) (*attachmentRecord, string, error) {
	var rec attachmentRecord
	var sender string
	err := q.db.QueryRowContext(ctx, `
		SELECT ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id, ma.ordinal,
			   ma.media_kind, ma.mime_type, ma.detected_mime, ma.original_filename,
			   ma.local_rel_path, ma.actual_bytes, ma.actual_sha256, ma.status, ma.failure_code,
			   COALESCE(NULLIF(ms.sender_jid, ''), me.actor_jid, '')
		FROM media_attachments ma
		JOIN message_events me ON me.event_id = ma.event_id AND me.auth_pending = 0
		JOIN message_state ms ON ms.chat_jid = ma.chat_jid AND ms.message_id = ma.message_id
		WHERE ma.attachment_id = ?
	`, attachmentID).Scan(
		&rec.AttachmentID, &rec.EventID, &rec.ChatJID, &rec.MessageID, &rec.Ordinal,
		&rec.MediaKind, &rec.MimeType, &rec.DetectedMIME, &rec.OriginalFilename,
		&rec.LocalRelPath, &rec.ActualBytes, &rec.ActualSHA256, &rec.Status, &rec.FailureCode,
		&sender,
	)
	if err != nil {
		return nil, "", err
	}
	return &rec, sender, nil
}

func removeIfRegular(path string) error {
	return osRemove(path)
}
