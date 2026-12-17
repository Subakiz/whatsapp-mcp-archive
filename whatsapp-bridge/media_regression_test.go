package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/types"
)

func mediaRegressionQueue(t *testing.T, cfg MediaQueueConfig, downloader MediaDownloader) (*ArchiveStore, *MediaQueue) {
	t.Helper()
	a, _ := newTestArchive(t, nil)
	store, err := NewMediaStore(filepath.Join(mediaTestTempDir(t), "media"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DiskFreeFunc == nil {
		cfg.DiskFreeFunc = func(string) (int64, error) { return 10 * DefaultMaxMediaBytes, nil }
	}
	if cfg.MinFreeDiskBytes <= 0 {
		cfg.MinFreeDiskBytes = 1024
	}
	q := NewMediaQueue(MediaQueueOptions{
		DB: a.db, WriteMu: a.writeMu, Store: store, Identity: a.identity, Policy: a.policy, Config: cfg, Downloader: downloader,
	})
	return a, q
}

func ingestMediaRegression(t *testing.T, a *ArchiveStore, ev NormalizedEvent) IngestResult {
	t.Helper()
	res, err := a.IngestNormalized(context.Background(), &ev, "", 0)
	if err != nil || res.Blocked || res.Rejected || res.EventID == 0 {
		t.Fatalf("ingest %s: %+v, %v", ev.MessageID, res, err)
	}
	return res
}

func claimRegressionMedia(t *testing.T, q *MediaQueue, worker string) *mediaJob {
	t.Helper()
	job, err := q.claimNextJob(context.Background(), worker)
	if err != nil || job == nil {
		t.Fatalf("claim %s: %+v, %v", worker, job, err)
	}
	return job
}

func TestPolicyRefreshBeforeReadyMetadataAndPath(t *testing.T) {
	ctx := context.Background()
	payload := testPNG(t)
	downloader := &fakeDownloader{handler: func(_ context.Context, _ MediaDownloadRequest, file whatsmeow.File, _ int) error {
		_, err := file.Write(payload)
		return err
	}}
	a, q := mediaRegressionQueue(t, MediaQueueConfig{}, downloader)
	path := filepath.Join(t.TempDir(), "policy.txt")
	if err := os.WriteFile(path, []byte("# fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadBlockPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	a.policy, q.policy = pol, pol
	ev := mediaRegressionEvent("live", "original", "ready-policy", payload)
	ingestMediaRegression(t, a, ev)
	q.processJob(ctx, "owner", claimRegressionMedia(t, q, "owner"))
	req := EnsureMediaRequest{ChatJID: ev.ChatJID, MessageID: ev.MessageID}
	initial, err := q.EnsureAttachment(ctx, req)
	if err != nil || initial.Status != "ready" || initial.LocalRelPath == "" {
		t.Fatalf("setup ready attachment: %+v, %v", initial, err)
	}

	denied := func(code string) {
		t.Helper()
		resp, err := q.EnsureAttachment(ctx, req)
		if err != nil || resp.Status != "unavailable" || resp.FailureCode != code ||
			resp.AttachmentID != 0 || resp.RevisionID != 0 || resp.MediaKind != "" || resp.LocalRelPath != "" {
			t.Fatalf("expected %s without metadata: %+v, %v", code, resp, err)
		}
	}
	if err := os.WriteFile(path, []byte(ev.SenderJID+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	denied("blocked")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	denied("policy_unavailable")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if resp, err := q.EnsureAttachment(ctx, req); err != nil || resp.LocalRelPath != initial.LocalRelPath {
		t.Fatalf("restored policy did not reauthorize cached content: %+v, %v", resp, err)
	}
}

func TestMediaPDFAsImageFailsIntegrity(t *testing.T) {
	ctx := context.Background()
	payload := []byte("%PDF-1.7\nwrong format")
	d := &fakeDownloader{handler: func(_ context.Context, _ MediaDownloadRequest, file whatsmeow.File, _ int) error {
		_, err := file.Write(payload)
		return err
	}}
	a, q := mediaRegressionQueue(t, MediaQueueConfig{}, d)
	ev := mediaRegressionEvent("live", "original", "mismatch", payload)
	ingestMediaRegression(t, a, ev)
	q.processJob(ctx, "owner", claimRegressionMedia(t, q, "owner"))
	got, err := q.EnsureAttachment(ctx, EnsureMediaRequest{ChatJID: ev.ChatJID, MessageID: ev.MessageID})
	if err != nil || got.Status != "integrity_failed" || got.LocalRelPath != "" {
		t.Fatalf("unexpected mismatched MIME response: %+v, %v", got, err)
	}
}

func TestMediaQuotaUnknownLengthAndConcurrentReservations(t *testing.T) {
	t.Run("unknown reserves maximum", func(t *testing.T) {
		ctx := context.Background()
		payload := testPNG(t)
		d := &fakeDownloader{}
		a, q := mediaRegressionQueue(t, MediaQueueConfig{MaxFileBytes: 2048, CacheBudgetBytes: 2047}, d)
		ev := mediaRegressionEvent("live", "original", "unknown", payload)
		ev.Media[0].FileLength = 0
		ingestMediaRegression(t, a, ev)
		job := claimRegressionMedia(t, q, "owner")
		q.processJob(ctx, "owner", job)
		got, _, err := q.lookupAttachmentByID(ctx, job.AttachmentID)
		if err != nil || got.FailureCode != "cache_budget_exceeded" || len(d.calls) != 0 {
			t.Fatalf("unknown-size reservation permitted download: %+v, %v", got, err)
		}
	})

	for _, limit := range []string{"cache_budget_exceeded", "low_disk_space"} {
		t.Run(limit, func(t *testing.T) {
			cfg := MediaQueueConfig{CacheBudgetBytes: 2048, MinFreeDiskBytes: 1024}
			if limit == "low_disk_space" {
				cfg.CacheBudgetBytes = 10 * 1024
				cfg.DiskFreeFunc = func(string) (int64, error) { return 1024 + 2048, nil }
			}
			_, q := mediaRegressionQueue(t, cfg, nil)
			start, release := make(chan struct{}), make(chan struct{})
			outcomes := make(chan error, 8)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					<-start
					err := q.reserveStorage(context.Background(), 1536)
					outcomes <- err
					if err == nil {
						<-release
						q.releaseStorage(1536)
					}
				})
			}
			close(start)
			accepted := 0
			for range 8 {
				if err := <-outcomes; err == nil {
					accepted++
				} else if err.Error() != limit {
					t.Error(err)
				}
			}
			close(release)
			wg.Wait()
			if accepted != 1 {
				t.Fatalf("accepted %d oversubscribing reservations", accepted)
			}
		})
	}
}

func TestDefaultAttachmentPrefersCurrentRevisionAfterLateOriginalAndRevoke(t *testing.T) {
	ctx := context.Background()
	a, q := mediaRegressionQueue(t, MediaQueueConfig{}, nil)
	payload := testPNG(t)
	orig := mediaRegressionEvent("history_sync", "original", "current", payload)
	edit := orig
	edit.EventKind, edit.SourceStanzaID = "edit", "new-edit"
	edit.EventTimestamp = orig.EventTimestamp.Add(2 * time.Second)
	want := ingestMediaRegression(t, a, edit).EventID
	ingestMediaRegression(t, a, orig)
	older := edit
	older.SourceStanzaID = "older-edit"
	older.EventTimestamp = orig.EventTimestamp.Add(time.Second)
	ingestMediaRegression(t, a, older)
	revoke := orig
	revoke.EventKind, revoke.Media = "revoke", nil
	revoke.EventTimestamp = orig.EventTimestamp.Add(3 * time.Second)
	revokeID := ingestMediaRegression(t, a, revoke).EventID
	check := func() {
		t.Helper()
		req := EnsureMediaRequest{ChatJID: orig.ChatJID, MessageID: orig.MessageID}
		got, _, err := q.lookupAttachment(ctx, req)
		if err != nil || got.EventID != want {
			t.Fatalf("want revision %d, got %+v, %v", want, got, err)
		}
	}
	check()
	// Older schema revisions or consumers can represent a revoke as current.
	if _, err := a.db.Exec("UPDATE message_state SET current_revision_event_id = ?", revokeID); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestConcurrentEnsureAndStaleLeaseCompletion(t *testing.T) {
	ctx := context.Background()
	a, q := mediaRegressionQueue(t, MediaQueueConfig{}, nil)
	ev := mediaRegressionEvent("history_sync", "original", "lease", testPNG(t))
	ingestMediaRegression(t, a, ev)
	req := EnsureMediaRequest{ChatJID: ev.ChatJID, MessageID: ev.MessageID}
	if _, err := q.EnsureAttachment(ctx, req); err != nil {
		t.Fatal(err)
	}
	old := claimRegressionMedia(t, q, "worker")
	var requests sync.WaitGroup
	for range 32 {
		requests.Go(func() {
			r, err := q.EnsureAttachment(ctx, req)
			if err != nil || r.Status != "downloading" {
				t.Errorf("ensure reset claimed row: %+v, %v", r, err)
			}
		})
	}
	requests.Wait()
	if _, err := a.db.Exec("UPDATE media_attachments SET lease_expires_at = '2000-01-01'"); err != nil {
		t.Fatal(err)
	}
	newJob := claimRegressionMedia(t, q, "worker")
	if newJob.LeaseToken == old.LeaseToken {
		t.Fatal("lease token not rotated")
	}
	if err := q.commitReady(ctx, old, &PublishResult{}); !errors.Is(err, errStaleMediaLease) {
		t.Fatalf("stale worker completion: %v", err)
	}
	q.finishJobError(ctx, old, "failed", "stale", false, 0)
	q.requeueInterrupted(old)
	var status, token string
	if err := a.db.QueryRow("SELECT status, lease_token FROM media_attachments").Scan(&status, &token); err != nil ||
		status != "downloading" || token != newJob.LeaseToken {
		t.Fatalf("stale worker changed the new lease: %s, %s, %v", status, token, err)
	}
}

func TestMediaPublicationCrashAndCommitFailure(t *testing.T) {
	for _, crash := range []bool{true, false} {
		name := "failed_commit"
		if crash {
			name = "post_rename_crash"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, q := mediaRegressionQueue(t, MediaQueueConfig{}, nil)
			payload := testPNG(t)
			ev := mediaRegressionEvent("live", "original", name, payload)
			ingestMediaRegression(t, a, ev)
			job := claimRegressionMedia(t, q, "worker")
			file, stage, err := q.store.CreateStagingFile(4096)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(payload); err != nil {
				t.Fatal(err)
			}
			file.Close()
			if crash {
				pub, err := q.store.verifyAndPublish(stage, 4096, job.FileSHA256, job.MediaKind, job.MimeType, func(pub PublishResult) error {
					_, err := a.db.Exec("UPDATE media_attachments SET staged_rel_path = ? WHERE attachment_id = ?", pub.RelPath, job.AttachmentID)
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				lock, err := lockBridgeProcess(filepath.Dir(q.store.RootDir()))
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				q.processLock = lock
				if second, err := lockBridgeProcess(filepath.Dir(q.store.RootDir())); err == nil {
					second.Close()
					t.Fatal("a second process lock was accepted")
				}
				if err := q.RecoverOnStartup(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(pub.AbsPath); !os.IsNotExist(err) {
					t.Fatalf("post-rename orphan survived recovery: %v", err)
				}
				waitForStatus(t, q, job.AttachmentID, "pending", time.Second)
			} else {
				if _, err := a.db.Exec(`CREATE TRIGGER fail_ready BEFORE UPDATE ON media_attachments
					WHEN NEW.status = 'ready' BEGIN SELECT RAISE(ABORT, 'synthetic commit failure'); END`); err != nil {
					t.Fatal(err)
				}
				if err := q.reserveStorage(ctx, int64(len(payload))); err != nil {
					t.Fatal(err)
				}
				status, code := q.publishJob(ctx, job, stage, int64(len(payload)))
				if status != "failed" || code != "publish_failed" {
					t.Fatalf("unexpected publish outcome: %s/%s", status, code)
				}
				q.finishJobError(ctx, job, status, code, false, 0)
				files, err := filepath.Glob(filepath.Join(q.store.RootDir(), "*", "*", "*.png"))
				if err != nil || len(files) != 0 {
					t.Fatalf("failed ready commit left files: %v, %v", files, err)
				}
			}
		})
	}
}

func TestMediaWorkerSaturationAndWaiterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	payload := testPNG(t)
	entered := make(chan struct{}, 8)
	unblock := make(chan struct{})
	var active, peak atomic.Int32
	d := &fakeDownloader{handler: func(ctx context.Context, _ MediaDownloadRequest, file whatsmeow.File, _ int) error {
		n := active.Add(1)
		defer active.Add(-1)
		for prior := peak.Load(); n > prior && !peak.CompareAndSwap(prior, n); prior = peak.Load() {
		}
		entered <- struct{}{}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-unblock:
			_, err := file.Write(payload)
			return err
		}
	}}
	a, q := mediaRegressionQueue(t, MediaQueueConfig{Workers: 2}, d)
	for _, id := range []string{"first", "second", "third", "fourth"} {
		ingestMediaRegression(t, a, mediaRegressionEvent("live", "original", id, payload))
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer q.Stop()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not start")
		}
	}
	var pending int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM media_attachments WHERE status = 'pending'").Scan(&pending); err != nil || pending != 2 {
		t.Fatalf("saturated queue pending=%d, %v", pending, err)
	}
	rec, _, err := q.lookupAttachment(ctx, EnsureMediaRequest{ChatJID: "20002@g.us", MessageID: "first"})
	if err != nil {
		t.Fatal(err)
	}
	req := EnsureMediaRequest{ChatJID: "20002@g.us", MessageID: "first", WaitSeconds: 5}
	var requests sync.WaitGroup
	var cancels []context.CancelFunc
	for range 32 {
		waitCtx, end := context.WithCancel(ctx)
		cancels = append(cancels, end)
		requests.Go(func() {
			_, err := q.EnsureAttachment(waitCtx, req)
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		q.waitMu.Lock()
		n := len(q.waiters[rec.AttachmentID])
		q.waitMu.Unlock()
		if n == len(cancels) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiters registered: %d", n)
		}
		time.Sleep(time.Millisecond)
	}
	requests.Go(func() {
		for range 100 {
			q.notifyWaiters(rec.AttachmentID)
		}
	})
	for _, end := range cancels {
		end()
	}
	requests.Wait()
	close(unblock)
	waitForStatus(t, q, rec.AttachmentID, "ready", 3*time.Second)
	if peak.Load() != 2 {
		t.Fatalf("worker concurrency peak=%d", peak.Load())
	}
	q.waitMu.Lock()
	defer q.waitMu.Unlock()
	if len(q.waiters) != 0 {
		t.Fatal("canceled waiters leaked")
	}
}

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestMediaHTTPRejectsRedirectAndUntrustedDestination(t *testing.T) {
	calls := 0
	client := newMediaHTTPClient(testRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://mmg.whatsapp.net/v/redirected"}},
			Request: req, Body: http.NoBody}, nil
	}))
	resp, err := client.Get("https://mmg.whatsapp.net/v/original")
	if err != nil || resp.StatusCode != 302 || calls != 1 {
		t.Fatalf("redirect was followed: calls=%d, %v", calls, err)
	}
	resp.Body.Close()
	for _, raw := range []string{"http://mmg.whatsapp.net/v/test", "https://127.0.0.1/v/test",
		"https://www.whatsapp.net/v/test", "https://untrusted.example/v/test"} {
		if _, err := client.Get(raw); !errors.Is(err, ErrUntrustedMediaURL) || calls != 1 {
			t.Fatalf("unsafe request reached transport: %s, %v, calls=%d", raw, err, calls)
		}
	}
	for _, raw := range []string{"127.0.0.1", "192.168.0.1", "169.254.1.1", "100.64.0.1", "fe80::1", "::1", "::ffff:10.0.0.1"} {
		if publicMediaIP(netip.MustParseAddr(raw).Unmap()) {
			t.Fatalf("nonpublic IP allowed: %s", raw)
		}
	}
}

func TestMediaStoreRejectsSymlinkBeforeChmodOrShardCreation(t *testing.T) {
	dir := mediaTestTempDir(t)
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, pathname := range []string{link, filepath.Join(link, "media")} {
		if _, err := NewMediaStore(pathname); !errors.Is(err, ErrUnsafeMediaPath) {
			t.Fatalf("symlink path accepted: %v", err)
		}
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("symlink target permissions changed: %v, %v", info, err)
	}
	children, err := os.ReadDir(target)
	if err != nil || len(children) != 0 {
		t.Fatalf("wrote beneath symlink: %v, %v", children, err)
	}
	if got := DetectMediaMIME([]byte("random contents"), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document"); strings.Contains(got, "officedocument") {
		t.Fatalf("unverified ZIP MIME: %s", got)
	}
}

func TestBareSenderLIDStoreCounterpartBlockedOnEnsure(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		blockRule string
	}{
		{"counterpart PN blocked", "1@s.whatsapp.net"},
		{"counterpart contact name blocked", "secretblocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := mediaTestTempDir(t)
			db, err := OpenArchiveDB(filepath.Join(dir, "messages.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := MigrateArchiveDB(ctx, db); err != nil {
				t.Fatal(err)
			}
			polPath := filepath.Join(dir, "blocklist.txt")
			if err := os.WriteFile(polPath, []byte(tc.blockRule+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			pol, err := LoadBlockPolicy(polPath)
			if err != nil {
				t.Fatal(err)
			}
			ms, err := NewMediaStore(filepath.Join(dir, "media"))
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			pn := types.NewJID("1", types.DefaultUserServer)
			lid := types.NewJID("3", types.HiddenUserServer)
			lids := &mockLIDStore{
				lidToPN: map[string]types.JID{lid.String(): pn},
				pnToLID: map[string]types.JID{pn.String(): lid},
			}
			contacts := &mockContactStore{
				contacts: map[string]types.ContactInfo{
					pn.String(): {Found: true, FullName: "SecretBlocked Person"},
				},
			}
			im := NewIdentityManager(db, &mu, lids, contacts)
			q := NewMediaQueue(MediaQueueOptions{
				DB: db, WriteMu: &mu, Store: ms, Policy: pol, Identity: im, Downloader: &fakeDownloader{},
			})

			ts := time.Now().UTC().Format(time.RFC3339Nano)
			chat := "99@g.us"
			if _, err := db.Exec(`INSERT INTO chats (jid, name, last_message_time) VALUES (?, 'Group', ?)`, chat, ts); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`
				INSERT INTO message_state (
					chat_jid, message_id, sender_jid, is_from_me, availability, original_available,
					is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me,
					original_timestamp, current_content, current_media_type, wrapper_flags,
					ephemeral_expiration_seconds, unavailable_type, first_observed_at, last_observed_at
				) VALUES (?, 'm-bare', '3', 0, 'legacy_snapshot', 1, 0, '', '', 0, 0, 0, ?, '', 'image', '{}', 0, '', ?, ?)
			`, chat, ts, ts, ts); err != nil {
				t.Fatal(err)
			}
			res, err := db.Exec(`
				INSERT INTO message_events (
					chat_jid, message_id, event_kind, source, source_stanza_id, actor_jid, is_from_me,
					event_timestamp, received_at, content_type, normalized_text, payload_json, dedupe_key, auth_pending
				) VALUES (?, 'm-bare', 'legacy_snapshot', 'migration', '', '3', 0, ?, ?, 'image', '', '{}', 'leg-bare', 0)
			`, chat, ts, ts)
			if err != nil {
				t.Fatal(err)
			}
			evID, _ := res.LastInsertId()
			if _, err := db.Exec(`UPDATE message_state SET original_event_id = ?, current_revision_event_id = ? WHERE chat_jid = ? AND message_id = 'm-bare'`, evID, evID, chat); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`
				INSERT INTO media_attachments (
					event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
					direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
					is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256, detected_mime,
					status, priority, attempts, failure_code, created_at, updated_at
				) VALUES (?, ?, 'm-bare', 0, 'image', 'image/png', 'a.png', '/v/a', 'https://mmg.whatsapp.net/v/a', ?, ?, ?, 10, 0, 0, 0, '', 0, '', '', 'pending_historical', 10, 0, '', ?, ?)
			`, evID, chat, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), ts, ts); err != nil {
				t.Fatal(err)
			}

			resp, err := q.EnsureAttachment(ctx, EnsureMediaRequest{ChatJID: chat, MessageID: "m-bare", Index: 0})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != "unavailable" || resp.FailureCode != "blocked" {
				t.Fatalf("expected unavailable/blocked for bare LIDStore-resolved sender, got %+v", resp)
			}
		})
	}
}
