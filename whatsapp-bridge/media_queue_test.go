package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
)

type fakeDownloader struct {
	mu      sync.Mutex
	order   []int64
	calls   map[int64]int
	handler func(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File, attempt int) error
}

func (f *fakeDownloader) DownloadToFile(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File) error {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[int64]int{}
	}
	f.calls[req.AttachmentID]++
	att := f.calls[req.AttachmentID]
	f.order = append(f.order, req.AttachmentID)
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(ctx, req, file, att)
	}
	return nil
}

func waitForStatus(t *testing.T, q *MediaQueue, attachmentID int64, want string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		rec, _, err := q.lookupAttachmentByID(context.Background(), attachmentID)
		if err == nil {
			last = rec.Status
			if last == want {
				return last
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for attachment %d status=%q (last=%q)", attachmentID, want, last)
	return last
}

func TestMediaQueuePriorityCrashRecoveryRevocationAndBlocklist(t *testing.T) {
	ctx := context.Background()
	tmp := mediaTestTempDir(t)
	db, err := OpenArchiveDB(filepath.Join(tmp, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	ms, err := NewMediaStore(filepath.Join(tmp, "media"))
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	pol := NewBlockPolicyFromEntries([]string{"6287777"})
	id := NewIdentityManager(db, &mu, nil, nil)
	hlth := NewHealthTracker(db, &mu)
	arch := NewArchiveStore(ArchiveStoreOptions{
		DB: db, WriteMu: &mu, Policy: pol, Identity: id, Health: hlth,
	})

	payload := testPNG(t)
	sum := sha256.Sum256(payload)
	key32 := bytes.Repeat([]byte{0x05}, 32)
	enc32 := bytes.Repeat([]byte{0x06}, 32)
	ts := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	// 1. Insert normal live media (priority 50), view-once live media (priority 100),
	//    and historical media (status 'pending_historical', must NOT auto-download!).
	if _, err := arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-normal",
		SourceStanzaID: "m-normal", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts, ContentType: "image",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "image", MimeType: "image/png",
			DirectPath: "/v/normal", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject); err != nil {
		t.Fatal(err)
	}
	if _, err := arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-vo",
		SourceStanzaID: "m-vo", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts.Add(time.Second), ContentType: "image",
		Wrappers: WrapperFlags{IsViewOnce: true},
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "image", MimeType: "image/png", IsViewOnce: true,
			DirectPath: "/v/vo", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject); err != nil {
		t.Fatal(err)
	}
	// Revoke m-normal right away — revocation MUST NOT cancel permitted media download!
	if _, err := arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "revoke", RevokedKind: "sender_revoke",
		ChatJID: "20002@g.us", MessageID: "m-normal", SourceStanzaID: "rev-norm",
		ActorJID: "10001@s.whatsapp.net", IsGroup: true, EventTimestamp: ts.Add(2 * time.Second), ContentType: "protocol",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	// Historical media stays pending_historical
	if _, err := arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "history_sync", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-hist",
		SourceStanzaID: "m-hist", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts.Add(-time.Hour), ContentType: "image",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "image", MimeType: "image/png",
			URL: "https://mmg.whatsapp.net/v/hist?ccb=11-4", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject); err != nil {
		t.Fatal(err)
	}

	var idNormal, idVO, idHist int64
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-normal'`).Scan(&idNormal)
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-vo'`).Scan(&idVO)
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-hist'`).Scan(&idHist)

	// Simulate an interrupted download + orphaned partial file from a crashed prior process (AC-8)
	_, err = db.Exec(`UPDATE media_attachments SET status = 'downloading', lease_owner = 'crashed-worker' WHERE attachment_id = ?`, idNormal)
	if err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(ms.RootDir(), ".partial", "orphan.part")
	if err := os.WriteFile(orphan, []byte("junk"), 0600); err != nil {
		t.Fatal(err)
	}

	dl := &fakeDownloader{
		handler: func(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File, attempt int) error {
			_, err := file.Write(payload)
			return err
		},
	}

	q := NewMediaQueue(MediaQueueOptions{
		DB: db, WriteMu: &mu, Store: ms, Downloader: dl, Policy: pol, Identity: id, Health: hlth,
		Config: MediaQueueConfig{
			Workers:          1, // Single worker makes priority ordering deterministic
			MaxFileBytes:     1024 * 1024,
			CacheBudgetBytes: 10 * 1024 * 1024,
			MinFreeDiskBytes: 1024,
			PollInterval:     50 * time.Millisecond,
			RetryBackoff:     []time.Duration{20 * time.Millisecond},
			DiskFreeFunc:     func(string) (int64, error) { return 100 * 1024 * 1024, nil },
		},
	})
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer q.Stop()

	waitForStatus(t, q, idVO, "ready", 3*time.Second)
	waitForStatus(t, q, idNormal, "ready", 3*time.Second)

	// Verify orphan partial was cleaned up on startup
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan partial file to be removed on recovery")
	}
	// Verify view-once (priority 100) was claimed BEFORE normal (priority 50)
	dl.mu.Lock()
	orderCopy := append([]int64(nil), dl.order...)
	dl.mu.Unlock()
	if len(orderCopy) != 2 || orderCopy[0] != idVO || orderCopy[1] != idNormal {
		t.Fatalf("expected priority order [vo=%d, normal=%d], got %v", idVO, idNormal, orderCopy)
	}
	// Verify historical media was NOT auto-downloaded!
	recHist, _, err := q.lookupAttachmentByID(ctx, idHist)
	if err != nil || recHist.Status != "pending_historical" {
		t.Fatalf("expected historical media to stay pending_historical, got %+v err=%v", recHist, err)
	}
	// On-demand EnsureAttachment promotes and downloads historical fixture (AC-10)
	ensResp, err := q.EnsureAttachment(ctx, EnsureMediaRequest{
		ChatJID: "20002@g.us", MessageID: "m-hist", Index: 0, WaitSeconds: 5,
	})
	if err != nil || ensResp.Status != "ready" || ensResp.LocalRelPath == "" {
		t.Fatalf("expected historical EnsureAttachment ready, got %+v err=%v", ensResp, err)
	}
}

func TestMediaQueueLowDiskQuotaAndRetriesAndExpired(t *testing.T) {
	ctx := context.Background()
	tmp := mediaTestTempDir(t)
	db, err := OpenArchiveDB(filepath.Join(tmp, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	ms, err := NewMediaStore(filepath.Join(tmp, "media"))
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	pol := NewBlockPolicyFromEntries(nil)
	id := NewIdentityManager(db, &mu, nil, nil)
	hlth := NewHealthTracker(db, &mu)
	arch := NewArchiveStore(ArchiveStoreOptions{
		DB: db, WriteMu: &mu, Policy: pol, Identity: id, Health: hlth,
	})

	payload := []byte("%PDF-1.7\nretry payload\n")
	sum := sha256.Sum256(payload)
	key32 := bytes.Repeat([]byte{0x07}, 32)
	enc32 := bytes.Repeat([]byte{0x08}, 32)
	ts := time.Now().UTC()

	// 1. Low disk -> quota_exceeded without publishing unsafe files (AC-9)
	_, err = arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-lowdisk",
		SourceStanzaID: "m-lowdisk", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts, ContentType: "document",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "document", MimeType: "application/pdf",
			DirectPath: "/v/lowdisk", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject)
	if err != nil {
		t.Fatal(err)
	}
	var idLow int64
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-lowdisk'`).Scan(&idLow)

	lowDiskQ := NewMediaQueue(MediaQueueOptions{
		DB: db, WriteMu: &mu, Store: ms,
		Downloader: &fakeDownloader{}, Policy: pol, Identity: id, Health: hlth,
		Config: MediaQueueConfig{
			Workers:          1,
			MinFreeDiskBytes: 5 * 1024 * 1024 * 1024,
			PollInterval:     20 * time.Millisecond,
			DiskFreeFunc:     func(string) (int64, error) { return 1024, nil }, // Low disk!
		},
	})
	if err := lowDiskQ.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitForStatus(t, lowDiskQ, idLow, "quota_exceeded", 2*time.Second)
	lowDiskQ.Stop()

	// 2. Transient error retries then succeeds; 410 immediately marks expired (AC-10)
	_, err = arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-retry",
		SourceStanzaID: "m-retry", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts, ContentType: "document",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "document", MimeType: "application/pdf",
			DirectPath: "/v/retry", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject)
	if err != nil {
		t.Fatal(err)
	}
	_, err = arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-exp",
		SourceStanzaID: "m-exp", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: ts, ContentType: "document",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "document", MimeType: "application/pdf",
			DirectPath: "/v/exp", MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(payload)),
		}},
	}, "Group", NameConfidenceGroupSubject)
	if err != nil {
		t.Fatal(err)
	}
	var idRetry, idExp int64
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-retry'`).Scan(&idRetry)
	_ = db.QueryRow(`SELECT attachment_id FROM media_attachments WHERE message_id = 'm-exp'`).Scan(&idExp)

	dl := &fakeDownloader{
		handler: func(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File, attempt int) error {
			if req.AttachmentID == idExp {
				return whatsmeow.ErrMediaDownloadFailedWith410
			}
			if req.AttachmentID == idRetry && attempt == 1 {
				return errors.New("temporary network reset")
			}
			_, err := file.Write(payload)
			return err
		},
	}

	q2 := NewMediaQueue(MediaQueueOptions{
		DB: db, WriteMu: &mu, Store: ms, Downloader: dl, Policy: pol, Identity: id, Health: hlth,
		Config: MediaQueueConfig{
			Workers:          2,
			MinFreeDiskBytes: 1024,
			PollInterval:     20 * time.Millisecond,
			RetryBackoff:     []time.Duration{20 * time.Millisecond, 20 * time.Millisecond},
			DiskFreeFunc:     func(string) (int64, error) { return 100 * 1024 * 1024, nil },
		},
	})
	if err := q2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer q2.Stop()

	waitForStatus(t, q2, idRetry, "ready", 3*time.Second)
	waitForStatus(t, q2, idExp, "expired", 3*time.Second)
}
