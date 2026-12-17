package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

func testConversation(content string) *waE2E.Message {
	return &waE2E.Message{Conversation: proto.String(content)}
}

func TestHistoryReceiptFollowsFilteredCheckpointAndReplayResumes(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, []string{"1@s.whatsapp.net", "9@s.whatsapp.net"})
	if _, err := a.identity.RecordAliasPairStrings(ctx, "1@s.whatsapp.net", "8@lid", "sender_alt", time.Unix(3, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.identity.RecordAliasPairStrings(ctx, "9@s.whatsapp.net", "7@lid", "sender_alt", time.Unix(3, 0)); err != nil {
		t.Fatal(err)
	}
	bridge := &Bridge{identity: a.identity, policy: a.policy}
	path := filepath.Join(t.TempDir(), "history-sync.db")
	spool, err := openHistorySpool(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("spool permissions: %v, %v", fi, err)
	}
	msg := func(id, chat, sender, text string) *waHistorySync.HistorySyncMsg {
		return &waHistorySync.HistorySyncMsg{Message: &waWeb.WebMessageInfo{
			Key:     &waCommon.MessageKey{ID: proto.String(id), RemoteJID: proto.String(chat), Participant: proto.String(sender)},
			Message: testConversation(text), MessageTimestamp: proto.Uint64(1234),
		}}
	}
	const group = "4@g.us"
	var allowed []*waHistorySync.HistorySyncMsg
	for i := range 51 {
		allowed = append(allowed, msg(fmt.Sprint(i), group, "6@s.whatsapp.net", "permitted fixture"))
	}
	allowed[0].Message.Message = &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
		DirectPath: proto.String("/v/permitted-media"), URL: proto.String("https://mmg.whatsapp.net/v/permitted-media"),
		MediaKey: bytes.Repeat([]byte{42}, 32), FileSHA256: bytes.Repeat([]byte{43}, 32),
		FileEncSHA256: bytes.Repeat([]byte{44}, 32), FileLength: proto.Uint64(1024),
	}}
	blockedMsg := msg("blocked-chat", "8@lid", "8@lid", "blocked conversation content")
	blockedMsg.Message.Message = &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
		DirectPath: proto.String("/v/blocked-credential"), URL: proto.String("https://mmg.whatsapp.net/v/blocked-credential"),
		MediaKey: bytes.Repeat([]byte{99}, 32), FileSHA256: bytes.Repeat([]byte{98}, 32),
		FileEncSHA256: bytes.Repeat([]byte{97}, 32), FileLength: proto.Uint64(1024),
	}}
	allowed = append(allowed, msg("blocked-sender", group, "7@lid", "blocked sender content"))
	data := &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{
		{ID: proto.String("8@lid"), Messages: []*waHistorySync.HistorySyncMsg{blockedMsg}},
		{ID: proto.String(group), Messages: allowed},
	}}
	client := &whatsmeow.Client{}
	configureHistoryReceipts(client)
	if !client.ManualHistorySyncDownload || !client.DisableManualHistorySyncReceipt || !client.SynchronousAck {
		t.Fatal("pinned client can acknowledge history before the checkpoint")
	}
	var downloadErr error = errors.New("synthetic download failure")
	notif := &waE2E.HistorySyncNotification{DirectPath: proto.String("/v/test")}
	downloads, receipts := 0, 0
	download := func(_ context.Context, n *waE2E.HistorySyncNotification, synchronous bool) (*waHistorySync.HistorySync, error) {
		downloads++
		if !synchronous || n.GetDirectPath() != notif.GetDirectPath() {
			t.Fatal("wrong notification")
		}
		return data, downloadErr
	}
	receipt := func(_ context.Context, id types.MessageID, kind types.ReceiptType) error {
		receipts++
		if id != "history-1" || kind != types.ReceiptTypeHistorySync {
			t.Fatal("wrong receipt")
		}
		// An independent connection must observe the committed checkpoint before a receipt.
		reopened, err := openHistorySpool(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.db.Close()
		rows, err := reopened.db.Query("SELECT payload FROM history_sync_chunks ORDER BY chunk_index")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var payload string
			if err := rows.Scan(&payload); err != nil {
				t.Fatal(err)
			}
			for _, forbidden := range []string{"blocked conversation content", "blocked sender content", "8@lid", "7@lid", "blocked-credential"} {
				if strings.Contains(payload, forbidden) {
					t.Fatalf("checkpoint contains %q", forbidden)
				}
			}
			var chunk historyChunk
			if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
				t.Fatal(err)
			}
			if len(chunk.Events) > historyChunkSize {
				t.Fatal("oversized chunk")
			}
			count += len(chunk.Events)
		}
		if err := rows.Err(); err != nil || count != 51 {
			t.Fatalf("receipt before durable checkpoint: %d events, %v", count, err)
		}
		return nil
	}
	if err := spool.receive(ctx, bridge, "history-1", notif, download, receipt); !errors.Is(err, downloadErr) || receipts != 0 {
		t.Fatalf("receipt escaped a download failure: receipts=%d, err=%v", receipts, err)
	}
	downloadErr = nil
	if _, err := spool.db.Exec("CREATE TRIGGER fail_checkpoint BEFORE INSERT ON history_sync_chunks BEGIN SELECT RAISE(ABORT, 'test failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := spool.receive(ctx, bridge, "history-1", notif, download, receipt); err == nil || receipts != 0 {
		t.Fatalf("receipt escaped a failed commit: receipts=%d, err=%v", receipts, err)
	}
	if _, err := spool.db.Exec("DROP TRIGGER fail_checkpoint"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := spool.receive(ctx, bridge, "history-1", notif, download, receipt); err != nil {
			t.Fatal(err)
		}
	}
	if receipts != 2 || downloads != 3 {
		t.Fatalf("receipts=%d downloads=%d", receipts, downloads)
	}
	archiveErr := errors.New("synthetic archive outage")
	if err := spool.replay(ctx, func(_ context.Context, chunk historyChunk) error {
		if chunk.Events[0].MessageID == "50" {
			return archiveErr
		}
		return (&Bridge{archive: a}).ingestHistoryChunk(ctx, chunk)
	}); !errors.Is(err, archiveErr) {
		t.Fatalf("expected retryable failure, got %v", err)
	}
	// Verify permitted historical attachment survived replay with full metadata (AC-10: pending_historical, NOT missing_metadata).
	var attStatus, directPath string
	if err := a.db.QueryRow(`SELECT status, direct_path FROM media_attachments WHERE chat_jid = ? AND message_id = '0'`, group).Scan(&attStatus, &directPath); err != nil {
		t.Fatalf("expected replayed attachment in archive: %v", err)
	}
	if attStatus != "pending_historical" || directPath != "/v/permitted-media" {
		t.Fatalf("wanted pending_historical + /v/permitted-media, got status=%q direct_path=%q", attStatus, directPath)
	}
	spool.db.Close()

	spool, err = openHistorySpool(path)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.db.Close()
	calls := 0
	if err := spool.replay(ctx, func(_ context.Context, chunk historyChunk) error {
		calls++
		if len(chunk.Events) != 1 || chunk.Events[0].MessageID != "50" {
			t.Fatal("replay did not resume at failing chunk")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var pending int
	err = spool.db.QueryRow("SELECT count(*) FROM history_sync_chunks").Scan(&pending)
	if err != nil || calls != 1 || pending != 0 {
		t.Fatalf("replay: calls=%d pending=%d err=%v", calls, pending, err)
	}
}

func TestWhatsmeowLoggerOnlyWritesStaticMessages(t *testing.T) {
	var out bytes.Buffer
	logger := redactedWALogger{NewRedactedLogger(&out), "wa_client"}
	logger.Sub("15551115555@s.whatsapp.net").Warnf(
		"Media failed from %s: %v", "15551115555@s.whatsapp.net", "https://mmg.whatsapp.net/v/private?key=secret")
	logger.Errorf("Private message from 12345@lid and +15551115555: internal arbitrary text")
	got := out.String()
	for _, forbidden := range []string{"15551115555", "@lid", "https://", "secret", "arbitrary text"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("logs disclose %q", forbidden)
		}
	}
	if !strings.Contains(got, "whatsmeow_warning") || !strings.Contains(got, "whatsmeow_error") {
		t.Fatal("static warnings and errors missing")
	}
}

func TestHistoryDirectArchivePersistsCredentialsBeforeReceipt(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, []string{"1@s.whatsapp.net"})
	bridge := &Bridge{archive: a, identity: a.identity, policy: a.policy}
	path := filepath.Join(t.TempDir(), "history-sync.db")
	spool, err := openHistorySpool(path)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.db.Close()

	const group = "44@g.us"
	permitted := &waHistorySync.HistorySyncMsg{Message: &waWeb.WebMessageInfo{
		Key: &waCommon.MessageKey{ID: proto.String("hist-img"), RemoteJID: proto.String(group), Participant: proto.String("6@s.whatsapp.net")},
		Message: &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
			DirectPath: proto.String("/v/direct-ok"), URL: proto.String("https://mmg.whatsapp.net/v/direct-ok"),
			MediaKey: bytes.Repeat([]byte{11}, 32), FileSHA256: bytes.Repeat([]byte{12}, 32),
			FileEncSHA256: bytes.Repeat([]byte{13}, 32), FileLength: proto.Uint64(512),
		}},
		MessageTimestamp: proto.Uint64(2000),
	}}
	blocked := &waHistorySync.HistorySyncMsg{Message: &waWeb.WebMessageInfo{
		Key: &waCommon.MessageKey{ID: proto.String("hist-blk"), RemoteJID: proto.String("1@s.whatsapp.net")},
		Message: &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
			DirectPath: proto.String("/v/direct-blk"), URL: proto.String("https://mmg.whatsapp.net/v/direct-blk"),
			MediaKey: bytes.Repeat([]byte{21}, 32), FileSHA256: bytes.Repeat([]byte{22}, 32),
			FileEncSHA256: bytes.Repeat([]byte{23}, 32), FileLength: proto.Uint64(512),
		}},
		MessageTimestamp: proto.Uint64(2001),
	}}
	data := &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{
		{ID: proto.String("1@s.whatsapp.net"), Messages: []*waHistorySync.HistorySyncMsg{blocked}},
		{ID: proto.String(group), Messages: []*waHistorySync.HistorySyncMsg{permitted}},
	}}
	notif := &waE2E.HistorySyncNotification{DirectPath: proto.String("/v/h")}
	receiptCalled := false
	err = spool.receive(ctx, bridge, "hist-direct-1", notif,
		func(context.Context, *waE2E.HistorySyncNotification, bool) (*waHistorySync.HistorySync, error) {
			return data, nil
		},
		func(context.Context, types.MessageID, types.ReceiptType) error {
			receiptCalled = true
			var status, dp string
			if err := a.db.QueryRow(`SELECT status, direct_path FROM media_attachments WHERE chat_jid = ? AND message_id = 'hist-img'`, group).Scan(&status, &dp); err != nil {
				t.Fatalf("archive missing attachment before receipt: %v", err)
			}
			if status != "pending_historical" || dp != "/v/direct-ok" {
				t.Fatalf("unexpected status=%q dp=%q", status, dp)
			}
			var spooled int
			if err := spool.db.QueryRow(`SELECT count(*) FROM history_sync_chunks`).Scan(&spooled); err != nil || spooled != 0 {
				t.Fatalf("expected 0 spooled chunks on healthy archive, got %d (%v)", spooled, err)
			}
			var blkCount int
			if err := a.db.QueryRow(`SELECT count(*) FROM messages WHERE chat_jid = '1@s.whatsapp.net'`).Scan(&blkCount); err != nil || blkCount != 0 {
				t.Fatalf("blocked message leaked: %d (%v)", blkCount, err)
			}
			return nil
		})
	if err != nil || !receiptCalled {
		t.Fatalf("direct receive failed: called=%v err=%v", receiptCalled, err)
	}
}
