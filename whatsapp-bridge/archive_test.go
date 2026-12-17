package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

func newTestArchive(t *testing.T, blockEntries []string) (*ArchiveStore, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "messages.db")
	db, err := OpenArchiveDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logBuf bytes.Buffer
	pol := NewBlockPolicyFromEntries(blockEntries)
	id := NewIdentityManager(db, &mu, nil, nil)
	hlth := NewHealthTracker(db, &mu)
	store := NewArchiveStore(ArchiveStoreOptions{
		DB:       db,
		WriteMu:  &mu,
		Policy:   pol,
		Identity: id,
		Health:   hlth,
		Logger:   NewRedactedLogger(&logBuf),
	})
	return store, &logBuf
}

func TestArchiveDuplicatesAndMonotonicChatTime(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestArchive(t, nil)

	t2 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 3, 1, 11, 0, 0, 0, time.UTC)

	// Ingest newer message first
	r1, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source:         "live",
		EventKind:      "original",
		ChatJID:        "20002@g.us",
		MessageID:      "msg-2",
		SourceStanzaID: "msg-2",
		SenderJID:      "10001@s.whatsapp.net",
		EventTimestamp: t2,
		ContentType:    "text",
		NormalizedText: "original text two",
	}, "Engineering", NameConfidenceGroupSubject)
	if err != nil || r1.Duplicate || r1.Blocked {
		t.Fatalf("ingest msg-2 failed: %+v err=%v", r1, err)
	}

	// Duplicate delivery with altered text MUST NOT overwrite original (AC-2)
	rDup, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source:         "history_sync",
		EventKind:      "original",
		ChatJID:        "20002@g.us",
		MessageID:      "msg-2",
		SourceStanzaID: "msg-2",
		SenderJID:      "10001@s.whatsapp.net",
		EventTimestamp: t2,
		ContentType:    "text",
		NormalizedText: "attempted overwrite",
	}, "", NameConfidenceFallback)
	if err != nil || !rDup.Duplicate {
		t.Fatalf("expected duplicate on second delivery, got %+v err=%v", rDup, err)
	}

	// Older history message MUST NOT regress chat last_message_time or clear chat name (AC-2)
	_, err = store.IngestNormalized(ctx, &NormalizedEvent{
		Source:         "history_sync",
		EventKind:      "original",
		ChatJID:        "20002@g.us",
		MessageID:      "msg-1",
		SourceStanzaID: "msg-1",
		SenderJID:      "10001@s.whatsapp.net",
		EventTimestamp: t1,
		ContentType:    "text",
		NormalizedText: "earlier message",
	}, "", NameConfidenceFallback)
	if err != nil {
		t.Fatal(err)
	}

	var storedText, chatName, lastTS string
	if err := store.db.QueryRow(`SELECT content FROM messages WHERE id = 'msg-2'`).Scan(&storedText); err != nil {
		t.Fatal(err)
	}
	if storedText != "original text two" {
		t.Fatalf("original message was overwritten: %q", storedText)
	}
	if err := store.db.QueryRow(`SELECT name, last_message_time FROM chats WHERE jid = '20002@g.us'`).Scan(&chatName, &lastTS); err != nil {
		t.Fatal(err)
	}
	if chatName != "Engineering" {
		t.Fatalf("chat name regressed: %q", chatName)
	}
	parsedLast, err := parseSQLiteTime(lastTS)
	if err != nil || !parsedLast.Equal(t2) {
		t.Fatalf("chat last_message_time regressed: got %q want %v", lastTS, t2)
	}
}

func TestArchiveEditsRevokesAndOutOfOrderLifecycle(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestArchive(t, nil)

	t0 := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	t3 := t0.Add(3 * time.Minute)

	// 1. Original -> Edit 1 -> Edit 2 -> Revoke (AC-3)
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-life",
		SourceStanzaID: "m-life", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t0, ContentType: "text", NormalizedText: "v0 original",
	}, "Group", NameConfidenceGroupSubject); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "edit", ChatJID: "20002@g.us", MessageID: "m-life",
		SourceStanzaID: "ed-1", SenderJID: "10001@s.whatsapp.net", ActorJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t1, ContentType: "text", NormalizedText: "v1 edit",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "edit", ChatJID: "20002@g.us", MessageID: "m-life",
		SourceStanzaID: "ed-2", SenderJID: "10001@s.whatsapp.net", ActorJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t2, ContentType: "text", NormalizedText: "v2 final edit",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	// Cross-chat revoke MUST be rejected
	rej, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "revoke", RevokedKind: "sender_revoke",
		ChatJID: "20002@g.us", TargetRemoteJID: "99999@g.us", MessageID: "m-life",
		SourceStanzaID: "rev-bad", ActorJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t3, ContentType: "protocol",
	}, "", 0)
	if err != nil || !rej.Rejected {
		t.Fatalf("expected cross-chat revoke rejection, got %+v err=%v", rej, err)
	}
	// Spoofed sender revoke from non-author MUST be rejected
	rejAuthor, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "revoke", RevokedKind: "sender_revoke",
		ChatJID: "20002@g.us", TargetRemoteJID: "20002@g.us", MessageID: "m-life",
		SourceStanzaID: "rev-spoof", ActorJID: "77777@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t3, ContentType: "protocol",
	}, "", 0)
	if err != nil || !rejAuthor.Rejected {
		t.Fatalf("expected author-mismatch revoke rejection, got %+v err=%v", rejAuthor, err)
	}
	// Valid author revoke preserves all versions
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "revoke", RevokedKind: "sender_revoke",
		ChatJID: "20002@g.us", TargetRemoteJID: "20002@g.us", MessageID: "m-life",
		SourceStanzaID: "rev-ok", ActorJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t3, ContentType: "protocol",
	}, "", 0); err != nil {
		t.Fatal(err)
	}

	var isRevoked, isEdited, origAvail bool
	var editCount int
	var curContent string
	if err := store.db.QueryRow(`
		SELECT is_revoked, is_edited, original_available, edit_count, current_content
		FROM message_state WHERE chat_jid = '20002@g.us' AND message_id = 'm-life'
	`).Scan(&isRevoked, &isEdited, &origAvail, &editCount, &curContent); err != nil {
		t.Fatal(err)
	}
	if !isRevoked || !isEdited || !origAvail || editCount != 2 || curContent != "v2 final edit" {
		t.Fatalf("unexpected lifecycle state: rev=%v ed=%v orig=%v cnt=%d cur=%q", isRevoked, isEdited, origAvail, editCount, curContent)
	}

	var evCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM message_events WHERE message_id = 'm-life'`).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 4 {
		t.Fatalf("expected 4 revision events (orig+2 edits+revoke), got %d", evCount)
	}

	// 2. Revoke-before-original tombstone filled on later original without clearing revocation (AC-3)
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "revoke", RevokedKind: "sender_revoke",
		ChatJID: "20002@g.us", MessageID: "m-tomb", SourceStanzaID: "rev-tomb",
		ActorJID: "10001@s.whatsapp.net", IsGroup: true, EventTimestamp: t2, ContentType: "protocol",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "history_sync", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-tomb",
		SourceStanzaID: "m-tomb", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t0, ContentType: "text", NormalizedText: "recovered original",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`
		SELECT is_revoked, original_available, current_content
		FROM message_state WHERE message_id = 'm-tomb'
	`).Scan(&isRevoked, &origAvail, &curContent); err != nil {
		t.Fatal(err)
	}
	if !isRevoked || !origAvail || curContent != "recovered original" {
		t.Fatalf("tombstone recovery failed: rev=%v orig=%v cur=%q", isRevoked, origAvail, curContent)
	}

	// 3. Edit-before-original sets original_available=false, then later original sets true without regressing edit (AC-3)
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "edit", ChatJID: "20002@g.us", MessageID: "m-ebefore",
		SourceStanzaID: "ed-first", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t2, ContentType: "text", NormalizedText: "newer edited body",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT original_available, is_edited, current_content FROM message_state WHERE message_id = 'm-ebefore'`).Scan(&origAvail, &isEdited, &curContent); err != nil {
		t.Fatal(err)
	}
	if origAvail || isEdited || curContent != "" {
		t.Fatalf("edit-before-original state wrong: orig=%v ed=%v cur=%q", origAvail, isEdited, curContent)
	}
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "history_sync", EventKind: "original", ChatJID: "20002@g.us", MessageID: "m-ebefore",
		SourceStanzaID: "m-ebefore", SenderJID: "10001@s.whatsapp.net", IsGroup: true,
		EventTimestamp: t0, ContentType: "text", NormalizedText: "original before edit",
	}, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT original_available, is_edited, current_content FROM message_state WHERE message_id = 'm-ebefore'`).Scan(&origAvail, &isEdited, &curContent); err != nil {
		t.Fatal(err)
	}
	if !origAvail || !isEdited || curContent != "newer edited body" {
		t.Fatalf("late original regressed edit: orig=%v ed=%v cur=%q", origAvail, isEdited, curContent)
	}
}

func TestArchiveUndecryptableRecoveryDeleteForMeAndRedactedLogs(t *testing.T) {
	ctx := context.Background()
	store, logBuf := newTestArchive(t, []string{"6289999"})

	chat := types.NewJID("20002", types.GroupServer)
	sender := types.NewJID("10001", types.DefaultUserServer)
	ts := time.Date(2026, 3, 3, 9, 0, 0, 0, time.UTC)

	// AC-5: Undecryptable -> recovered on later decrypted delivery
	_, err := store.RecordUndecryptable(ctx, &events.UndecryptableMessage{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: chat, Sender: sender, IsGroup: true},
			ID:            "m-undec",
			Timestamp:     ts,
		},
		IsUnavailable:   true,
		UnavailableType: events.UnavailableTypeViewOnce,
	}, "Group")
	if err != nil {
		t.Fatal(err)
	}
	var avail, unavailType string
	if err := store.db.QueryRow(`SELECT availability, unavailable_type FROM message_state WHERE message_id = 'm-undec'`).Scan(&avail, &unavailType); err != nil {
		t.Fatal(err)
	}
	if avail != "unavailable" || unavailType != "view_once" {
		t.Fatalf("expected unavailable/view_once, got %q/%q", avail, unavailType)
	}

	// Recover with decrypted original
	if _, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: chat.String(), MessageID: "m-undec",
		SourceStanzaID: "m-undec", SenderJID: sender.String(), IsGroup: true,
		EventTimestamp: ts, ContentType: "text", NormalizedText: "recovered plaintext",
	}, "Group", NameConfidenceGroupSubject); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT availability, unavailable_type, current_content FROM message_state WHERE message_id = 'm-undec'`).Scan(&avail, &unavailType, &unavailType); err != nil {
		t.Fatal(err)
	}
	if avail != "available" {
		t.Fatalf("expected recovery to available, got %q", avail)
	}

	// DeleteForMe & DeleteChat preserve archived content
	if _, err := store.RecordDeleteForMe(ctx, &events.DeleteForMe{
		ChatJID: chat, SenderJID: sender, MessageID: "m-undec", Timestamp: ts.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDeleteChat(ctx, &events.DeleteChat{
		JID: chat, Timestamp: ts.Add(2 * time.Minute), DeleteMedia: true,
	}); err != nil {
		t.Fatal(err)
	}
	var delForMe bool
	var preservedText string
	if err := store.db.QueryRow(`SELECT deleted_for_me, current_content FROM message_state WHERE message_id = 'm-undec'`).Scan(&delForMe, &preservedText); err != nil {
		t.Fatal(err)
	}
	if !delForMe || preservedText != "recovered plaintext" {
		t.Fatalf("DeleteForMe/DeleteChat failed to preserve content: del=%v text=%q", delForMe, preservedText)
	}

	// Blocked event must write nothing AND logs must never contain personal phone numbers or text (AC-6, AC-14)
	blkRes, err := store.IngestNormalized(ctx, &NormalizedEvent{
		Source: "live", EventKind: "original", ChatJID: "62899990001@s.whatsapp.net", MessageID: "m-blk",
		SourceStanzaID: "m-blk", SenderJID: "62899990001@s.whatsapp.net",
		EventTimestamp: ts, ContentType: "text", NormalizedText: "TOP_SECRET_MESSAGE_BODY",
	}, "Blocked Contact Name", NameConfidenceContactFull)
	if err != nil || !blkRes.Blocked {
		t.Fatalf("expected blocked event, got %+v err=%v", blkRes, err)
	}
	if strings.Contains(logBuf.String(), "62899990001") || strings.Contains(logBuf.String(), "TOP_SECRET_MESSAGE_BODY") {
		t.Fatalf("PII leaked into logs: %s", logBuf.String())
	}

	snap, err := store.health.ReadHealth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.EventsBlockedTotal < 1 || snap.EventsIngestedTotal < 2 {
		t.Fatalf("unexpected health counters: %+v", snap)
	}
}
