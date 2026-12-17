package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
)

func newUnixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func TestMediaSocketPermissionsEnsureAndStrictContract(t *testing.T) {
	ctx := context.Background()
	// Use a short temp dir because Unix socket paths have a ~104-byte limit on macOS.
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
	pol := NewBlockPolicyFromEntries([]string{"6280000"})
	id := NewIdentityManager(db, &mu, nil, nil)
	hlth := NewHealthTracker(db, &mu)
	arch := NewArchiveStore(ArchiveStoreOptions{
		DB: db, WriteMu: &mu, Policy: pol, Identity: id, Health: hlth,
	})

	imgBytes := testPNG(t)
	sum := sha256.Sum256(imgBytes)
	key32 := bytes.Repeat([]byte{0x09}, 32)
	enc32 := bytes.Repeat([]byte{0x0a}, 32)

	// Seed a historical media attachment (pending_historical) and an incomplete one (missing_metadata)
	_, err = arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "history_sync", EventKind: "original", ChatJID: "20002@g.us", MessageID: "hist-ok",
		SourceStanzaID: "hist-ok", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC), ContentType: "image",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "image", MimeType: "image/png",
			URL:      "https://mmg.whatsapp.net/v/t62.7118-24/ok?ccb=11-4",
			MediaKey: key32, FileSHA256: sum[:], FileEncSHA256: enc32, FileLength: uint64(len(imgBytes)),
		}},
	}, "Group", NameConfidenceGroupSubject)
	if err != nil {
		t.Fatal(err)
	}
	_, err = arch.IngestNormalized(ctx, &NormalizedEvent{
		Source: "history_sync", EventKind: "original", ChatJID: "20002@g.us", MessageID: "hist-missing",
		SourceStanzaID: "hist-missing", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: time.Date(2026, 4, 2, 10, 1, 0, 0, time.UTC), ContentType: "image",
		Media: []NormalizedMedia{{
			Ordinal: 0, MediaKind: "image", MimeType: "image/png",
			// Missing URL/DirectPath & keys
		}},
	}, "Group", NameConfidenceGroupSubject)
	if err != nil {
		t.Fatal(err)
	}

	dl := &fakeDownloader{
		handler: func(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File, attempt int) error {
			_, err := file.Write(imgBytes)
			return err
		},
	}

	q := NewMediaQueue(MediaQueueOptions{
		DB: db, WriteMu: &mu, Store: ms, Downloader: dl, Policy: pol, Identity: id, Health: hlth,
		Config: MediaQueueConfig{
			Workers:          2,
			MinFreeDiskBytes: 1024,
			PollInterval:     20 * time.Millisecond,
			DiskFreeFunc:     func(string) (int64, error) { return 100 * 1024 * 1024, nil },
		},
	})
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer q.Stop()

	sockDir, err := os.MkdirTemp("/tmp", "wa-s-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "m.sock")
	srv := NewMediaSocketServer(sockPath, q, nil)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	// Verify socket permissions are 0600
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 unix socket, got mode=%v", fi.Mode())
	}

	client := newUnixHTTPClient(sockPath)

	// 1. Valid on-demand historical download over Unix socket (AC-10)
	reqBody := `{"chat_jid":"20002@g.us","message_id":"hist-ok","index":0,"wait_seconds":5}`
	resp, err := client.Post("http://unix/v1/media/ensure", "application/json", bytes.NewBufferString(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	var ens EnsureMediaResponse
	if err := json.NewDecoder(resp.Body).Decode(&ens); err != nil {
		t.Fatal(err)
	}
	if ens.Status != "ready" || ens.LocalRelPath == "" || ens.DetectedMIME != "image/png" {
		t.Fatalf("unexpected ensure response: %+v", ens)
	}

	// 2. Missing metadata returns explicit status (AC-10)
	resp2, err := client.Post("http://unix/v1/media/ensure", "application/json",
		bytes.NewBufferString(`{"chat_jid":"20002@g.us","message_id":"hist-missing","index":0,"wait_seconds":2}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var ens2 EnsureMediaResponse
	_ = json.NewDecoder(resp2.Body).Decode(&ens2)
	if ens2.Status != "missing_metadata" {
		t.Fatalf("expected missing_metadata, got %+v", ens2)
	}

	// 3. Caller-supplied URL / key / path MUST be rejected with 400 Bad Request
	respBad, err := client.Post("http://unix/v1/media/ensure", "application/json",
		bytes.NewBufferString(`{"chat_jid":"20002@g.us","message_id":"hist-ok","index":0,"url":"https://evil.example/a"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for caller-supplied url field, got %d", respBad.StatusCode)
	}

	// 4. Non-POST method rejected with 405
	respGet, err := client.Get("http://unix/v1/media/ensure")
	if err != nil {
		t.Fatal(err)
	}
	defer respGet.Body.Close()
	if respGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", respGet.StatusCode)
	}

	// 5. Blocked chat returns unavailable/blocked
	respBlk, err := client.Post("http://unix/v1/media/ensure", "application/json",
		bytes.NewBufferString(`{"chat_jid":"62800001234@s.whatsapp.net","message_id":"any","index":0}`))
	if err != nil {
		t.Fatal(err)
	}
	defer respBlk.Body.Close()
	var ensBlk EnsureMediaResponse
	_ = json.NewDecoder(respBlk.Body).Decode(&ensBlk)
	if ensBlk.Status != "unavailable" || ensBlk.FailureCode != "blocked" {
		t.Fatalf("expected blocked unavailable response, got %+v", ensBlk)
	}
}

func TestMediaSocketRejectsMismatchedPeerUID(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "wa-u-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "u.sock")
	srv := NewMediaSocketServer(sockPath, nil, nil)
	srv.expectedUID = os.Getuid() + 12345 // Force mismatch!
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	client := newUnixHTTPClient(sockPath)
	resp, err := client.Post("http://unix/v1/media/ensure", "application/json",
		bytes.NewBufferString(`{"chat_jid":"20002@g.us","message_id":"m1","index":0}`))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected peer UID mismatch connection to be closed/rejected, got status %d", resp.StatusCode)
	}
}
