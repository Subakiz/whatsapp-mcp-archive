package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

func TestRelativeDatabasePathsAndNoLiveRebackfill(t *testing.T) {
	t.Chdir(t.TempDir())
	ctx := context.Background()
	const path = "store/messages.db"
	db, err := OpenArchiveDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	a := NewArchiveStore(ArchiveStoreOptions{DB: db, Policy: NewBlockPolicyFromEntries(nil)})
	ev := mediaRegressionEvent("live", "original", "reopen", testPNG(t))
	if res, err := a.IngestNormalized(ctx, &ev, "", 0); err != nil || res.MediaEnqueued != 1 {
		t.Fatalf("live ingest: %+v, %v", res, err)
	}
	db.Close()

	dsn, err := buildSQLiteDSN("store/whatsapp.db", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := dsn[:5]; got != "file:" {
		t.Fatalf("bad DSN prefix %q", got)
	}
	session, err := OpenArchiveDB("store/whatsapp.db")
	if err != nil {
		t.Fatal(err)
	}
	session.Close()

	db, err = OpenArchiveDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	db.Close()
	check, err := OpenArchiveDBReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	report, err := CheckArchiveDB(ctx, check)
	if err != nil || report.MessageEventsCount != 1 || report.MediaCount != 1 {
		t.Fatalf("reopened report: %+v, %v", report, err)
	}
	var missing int
	if err := check.QueryRow("SELECT COUNT(*) FROM media_attachments WHERE status = 'missing_metadata'").Scan(&missing); err != nil || missing != 0 {
		t.Fatalf("unexpected missing attachments: %d, %v", missing, err)
	}
}

func TestCheckRejectsUnsupportedSQLitePragmas(t *testing.T) {
	for _, pragma := range []string{"foreign_keys = OFF", "journal_mode = DELETE", fmt.Sprintf("user_version = %d", CurrentSchemaVersion+1)} {
		t.Run(pragma, func(t *testing.T) {
			a, _ := newTestArchive(t, nil)
			if _, err := a.db.Exec("PRAGMA " + pragma); err != nil {
				t.Fatal(err)
			}
			if _, err := CheckArchiveDB(context.Background(), a.db); err == nil {
				t.Fatal("check accepted unsupported pragma")
			}
		})
	}
}

func TestLegacyBareGroupSenderBlockedByPrefixAndHistoricalAlias(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "messages.db")
	createLegacyFixtureDB(t, path)
	db, err := OpenArchiveDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	im := NewIdentityManager(db, nil, nil, nil)
	now := time.Now()
	if _, err := im.RecordAliasPairStrings(ctx, "80001@s.whatsapp.net", "10001@lid", "sender_alt", now); err != nil {
		t.Fatal(err)
	}
	if _, err := im.RecordAliasPairStrings(ctx, "80002@s.whatsapp.net", "10001@lid", "sender_alt", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := im.RecordName(ctx, "80001@s.whatsapp.net", "contact_full", "Archived Sender", 100, now); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"1000", "80001@s.whatsapp.net", "archived sender"} {
		q := NewMediaQueue(MediaQueueOptions{DB: db, Identity: im, Policy: NewBlockPolicyFromEntries([]string{rule})})
		resp, err := q.EnsureAttachment(ctx, EnsureMediaRequest{ChatJID: "20002@g.us", MessageID: "m2"})
		if err != nil || resp.FailureCode != "blocked" || resp.AttachmentID != 0 || resp.LocalRelPath != "" {
			t.Fatalf("legacy group media bypassed block rule %q: %+v, %v", rule, resp, err)
		}
	}
}

func TestAuthorValidationAndStaleAlias(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, nil)
	now := time.Now()
	observe := func(pn string, at time.Time) bool {
		t.Helper()
		active, err := a.identity.RecordAliasPairStrings(ctx, pn, "12345@lid", "sender_alt", at)
		if err != nil {
			t.Fatal(err)
		}
		return active
	}
	if !observe("10001@s.whatsapp.net", now) || !observe("10002@s.whatsapp.net", now.Add(time.Second)) || observe("10001@s.whatsapp.net", now) {
		t.Fatal("stale reassignment replaced active association")
	}
	ingest := func(ev NormalizedEvent, wantReject bool) {
		t.Helper()
		res, err := a.IngestNormalized(ctx, &ev, "", 0)
		if err != nil || res.Rejected != wantReject {
			t.Fatalf("%s %s: %+v, %v", ev.MessageID, ev.EventKind, res, err)
		}
	}
	orig := NormalizedEvent{Source: "live", EventKind: "original", ChatJID: "20002@g.us", MessageID: "owner",
		SenderJID: "10002@s.whatsapp.net", EventTimestamp: now, NormalizedText: "original"}
	ingest(orig, false)
	change := orig
	change.EventKind, change.SenderJID, change.ActorJID = "edit", "", "10001@s.whatsapp.net"
	ingest(change, true)
	change.ActorJID = "12345@lid"
	change.TargetParticipant = "10001@s.whatsapp.net"
	ingest(change, true)
	change.TargetParticipant = "10002@s.whatsapp.net"
	change.TargetFromMe = new(true)
	ingest(change, true)
	change.TargetFromActor = true
	ingest(change, false)
	change.EventKind, change.Source, change.ActorJID, change.TargetFromMe = "revoke", "history_sync", "10001@s.whatsapp.net", nil
	ingest(change, true)
	change.EventKind, change.TargetParticipant = "admin_revoke", "10001@s.whatsapp.net"
	ingest(change, true)
	change.TargetParticipant = "12345@lid"
	ingest(change, false)

	orig.ChatJID, orig.MessageID = "10002@s.whatsapp.net", "dm"
	ingest(orig, false)
	change = orig
	change.EventKind, change.IsFromMe = "revoke", true
	ingest(change, true)
	change.IsFromMe, change.ActorJID = false, "10001@s.whatsapp.net"
	ingest(change, true)
	change.TargetFromActor, change.TargetFromMe = true, new(true)
	change.ActorJID, change.TargetRemoteJID = "12345@lid", "10000@s.whatsapp.net"
	change.LocalAccountJIDs = []string{"10000@s.whatsapp.net"}
	ingest(change, false)
}

func TestProvisionalMutationsReconcileAgainstDeliveredOriginal(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, nil)
	mutate := func(ev NormalizedEvent) IngestResult {
		t.Helper()
		result, err := a.IngestNormalized(ctx, &ev, "", 0)
		if err != nil || result.Rejected {
			t.Fatalf("ingest: %+v, %v", result, err)
		}
		return result
	}
	original := mediaRegressionEvent("live", "original", "provisional", testPNG(t))
	wrong := original
	wrong.EventKind, wrong.SenderJID, wrong.NormalizedText = "edit", "10003@s.whatsapp.net", "wrong author"
	wrong.EventTimestamp = original.EventTimestamp.Add(2 * time.Second)
	mutate(wrong)
	wrong.EventKind, wrong.Media = "revoke", nil
	mutate(wrong)
	admin := wrong
	admin.EventKind, admin.TargetParticipant = "admin_revoke", original.SenderJID
	mutate(admin)
	var sender string
	if err := a.db.QueryRow("SELECT sender_jid FROM message_state").Scan(&sender); err != nil || sender != "" {
		t.Fatalf("provisional sender=%q, %v", sender, err)
	}
	original.NormalizedText = "delivered original"
	result := mutate(original)
	var current, revokedBy, content string
	var editCount int
	if err := a.db.QueryRow("SELECT sender_jid, revoked_by, current_content, edit_count FROM message_state").Scan(
		&current, &revokedBy, &content, &editCount); err != nil {
		t.Fatal(err)
	}
	if current != original.SenderJID || revokedBy != admin.SenderJID || content != original.NormalizedText || editCount != 0 || result.MediaEnqueued != 1 {
		t.Fatalf("reconciled state: %q %q %q edits=%d result=%+v", current, revokedBy, content, editCount, result)
	}
	var count int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM message_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("invalid mutations retained: %d events, %v", count, err)
	}
}

type failingLIDResolver struct{}

func (failingLIDResolver) GetPNForLID(context.Context, types.JID) (types.JID, error) {
	return types.EmptyJID, errors.New("synthetic resolver outage")
}
func (failingLIDResolver) GetLIDForPN(context.Context, types.JID) (types.JID, error) {
	return types.EmptyJID, errors.New("synthetic resolver outage")
}

func TestTransientPolicyLookupWithholdsLiveAckAndGroupContactDenies(t *testing.T) {
	a, logs := newTestArchive(t, []string{"blocked contact"})
	ctx := context.Background()
	ev := mediaRegressionEvent("live", "original", "policy-error", testPNG(t))
	a.identity.lids = failingLIDResolver{}
	bridge := &Bridge{archive: a, identity: a.identity, policy: a.policy, logger: NewRedactedLogger(logs)}
	live := &events.Message{Info: types.MessageInfo{
		ID: ev.MessageID, MessageSource: types.MessageSource{
			Chat: types.NewJID("20002", types.GroupServer), Sender: types.NewJID("10001", types.DefaultUserServer), IsGroup: true,
		},
	}}
	live.Message = testConversation("synthetic content")
	if bridge.HandleEvent(live) {
		t.Fatal("transient resolver error was acknowledged")
	}
	a.identity.lids = nil
	a.identity.contacts = &mockContactStore{contacts: map[string]types.ContactInfo{
		ev.SenderJID: {Found: true, FullName: "Blocked Contact"},
	}}
	if res, err := a.IngestNormalized(ctx, &ev, "", 0); err != nil || !res.Blocked {
		t.Fatalf("group sender contact name was not blocked: %+v, %v", res, err)
	}
	path := filepath.Join(t.TempDir(), "policy.txt")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadBlockPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	a.policy = policy
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if res, err := a.IngestNormalized(ctx, &ev, "", 0); err == nil || res.Blocked {
		t.Fatalf("missing policy should hold ingestion for retry: %+v, %v", res, err)
	}
}

func TestHistoryFirstLiveMediaEnrichmentAndWake(t *testing.T) {
	for _, complete := range []bool{true, false} {
		t.Run(map[bool]string{true: "historical", false: "missing_metadata"}[complete], func(t *testing.T) {
			ctx := context.Background()
			a, _ := newTestArchive(t, nil)
			live := mediaRegressionEvent("live", "original", "enrich", testPNG(t))
			historical := live
			historical.Source = "history_sync"
			historical.Media = append([]NormalizedMedia(nil), live.Media...)
			if !complete {
				historical.Media[0] = NormalizedMedia{MediaKind: "image"}
			}
			first, err := a.IngestNormalized(ctx, &historical, "", 0)
			if err != nil || first.MediaEnqueued != 0 {
				t.Fatalf("history ingest: %+v, %v", first, err)
			}
			wakes := 0
			a.SetOnMediaEnqueued(func() { wakes++ })
			next, err := a.IngestNormalized(ctx, &live, "", 0)
			if err != nil || !next.Duplicate || next.EventID != first.EventID || next.MediaEnqueued != 1 || wakes != 1 {
				t.Fatalf("live enrichment: %+v, wakes=%d, %v", next, wakes, err)
			}
			var status string
			var size, key, plain, encrypted int
			err = a.db.QueryRow(`SELECT status, file_length, length(media_key), length(file_sha256),
				length(file_enc_sha256) FROM media_attachments`).Scan(&status, &size, &key, &plain, &encrypted)
			if err != nil || status != "pending" || uint64(size) != live.Media[0].FileLength || key+plain+encrypted != 96 {
				t.Fatalf("enriched row: %s %d %d %d %d %v", status, size, key, plain, encrypted, err)
			}
		})
	}
}

func mediaRegressionEvent(source, kind, id string, payload []byte) NormalizedEvent {
	sum := sha256.Sum256(payload)
	return NormalizedEvent{
		EventKind: kind, Source: source, ChatJID: "20002@g.us", SenderJID: "10001@s.whatsapp.net",
		MessageID: id, SourceStanzaID: id, IsGroup: true, ContentType: "image",
		EventTimestamp: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
		Media: []NormalizedMedia{{MediaKind: "image", MimeType: "image/png", DirectPath: "/v/fixture",
			MediaKey: make([]byte, 32), FileSHA256: sum[:], FileEncSHA256: make([]byte, 32), FileLength: uint64(len(payload))}},
	}
}

func TestProvisionalMutationVisibilityAndAuthorization(t *testing.T) {
	for _, kind := range []string{"edit", "revoke"} {
		for _, authorized := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/authorized=%t", kind, authorized), func(t *testing.T) {
				ctx := context.Background()
				a, _ := newTestArchive(t, nil)
				original := NormalizedEvent{Source: "live", EventKind: "original", ChatJID: "8@g.us", MessageID: "target",
					SenderJID: "1@s.whatsapp.net", EventTimestamp: time.Unix(100, 0), NormalizedText: "genuine"}
				mutation := original
				mutation.EventKind, mutation.ActorJID, mutation.NormalizedText = kind, original.SenderJID, "provisional"
				mutation.EventTimestamp = original.EventTimestamp.Add(time.Second)
				if !authorized {
					mutation.ActorJID = "2@s.whatsapp.net"
				}
				inserted := ingestMediaRegression(t, a, mutation)
				var sender, content, availability, revokedBy string
				var revision sql.NullInt64
				var revoked bool
				load := func() {
					t.Helper()
					if err := a.db.QueryRowContext(ctx, `SELECT sender_jid, current_content, availability,
						current_revision_event_id, is_revoked, revoked_by FROM message_state`).Scan(
						&sender, &content, &availability, &revision, &revoked, &revokedBy); err != nil {
						t.Fatal(err)
					}
				}
				load()
				wantAvailability := "provisional_edit"
				if kind == "revoke" {
					wantAvailability = "provisional_revoked"
				}
				if sender != "" || content != "" || revision.Valid || revoked || revokedBy != "" || availability != wantAvailability {
					t.Fatalf("provisional state: sender=%q content=%q availability=%q revision=%v revoked=%t by=%q",
						sender, content, availability, revision, revoked, revokedBy)
				}
				var pending bool
				if err := a.db.QueryRow("SELECT auth_pending FROM message_events WHERE event_id = ?", inserted.EventID).Scan(&pending); err != nil || !pending {
					t.Fatalf("mutation was not staged: pending=%t, %v", pending, err)
				}
				delivered := ingestMediaRegression(t, a, original)
				load()
				wantContent, wantRevision := original.NormalizedText, delivered.EventID
				if authorized && kind == "edit" {
					wantContent, wantRevision = mutation.NormalizedText, inserted.EventID
				}
				wantRevoked := authorized && kind == "revoke"
				wantAvailability = "available"
				if wantRevoked {
					wantAvailability = "revoked"
				}
				if sender != original.SenderJID || content != wantContent || !revision.Valid || revision.Int64 != wantRevision ||
					revoked != wantRevoked || availability != wantAvailability || (wantRevoked && revokedBy != original.SenderJID) {
					t.Fatalf("reconciled state: sender=%q content=%q availability=%q revision=%v revoked=%t by=%q",
						sender, content, availability, revision, revoked, revokedBy)
				}
			})
		}
	}
}

func TestHistoryAdminStubDoesNotAttributeActorToTarget(t *testing.T) {
	ctx := context.Background()
	for _, stubFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("stub-first=%t", stubFirst), func(t *testing.T) {
			a, _ := newTestArchive(t, nil)
			chat := types.NewJID("8", types.GroupServer)
			sender := types.NewJID("1", types.DefaultUserServer)
			event := NormalizedEvent{Source: "live", EventKind: "original", ChatJID: chat.String(), MessageID: "target",
				SenderJID: sender.String(), EventTimestamp: time.Unix(100, 0), NormalizedText: "genuine"}
			stub := &waWeb.WebMessageInfo{
				Key: &waCommon.MessageKey{ID: proto.String(event.MessageID), RemoteJID: proto.String(chat.String()),
					Participant: proto.String(sender.String()), FromMe: proto.Bool(false)},
				Participant: proto.String(sender.String()), MessageTimestamp: proto.Uint64(101),
				MessageStubType: waWeb.WebMessageInfo_ADMIN_REVOKE.Enum(),
			}
			parsed := &events.Message{Info: types.MessageInfo{MessageSource: types.MessageSource{Sender: sender}}}
			norm := NormalizeHistoryWebMessage(ctx, chat, stub, parsed, nil)
			if norm.ActorJID != "" || norm.EventKind != "admin_revoke" {
				t.Fatalf("bad admin stub: %+v", norm)
			}
			if !stubFirst {
				ingestMediaRegression(t, a, event)
			}
			result := ingestMediaRegression(t, a, *norm)
			if stubFirst {
				ingestMediaRegression(t, a, event)
			}
			var originalSender, actor, by, kind string
			var revoked bool
			err := a.db.QueryRow(`SELECT ms.sender_jid, me.actor_jid, ms.revoked_by, ms.revoked_kind, ms.is_revoked
				FROM message_state ms JOIN message_events me USING (chat_jid, message_id) WHERE event_id = ?`, result.EventID).
				Scan(&originalSender, &actor, &by, &kind, &revoked)
			if err != nil || originalSender != sender.String() || actor != "" || by != "" || kind != "admin_revoke" || !revoked {
				t.Fatalf("misattributed revoke: %q %q %q %q %t, %v", originalSender, actor, by, kind, revoked, err)
			}
		})
	}
}

func TestDeliveredOriginalReplacesLegacySnapshotForDefaultMedia(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(mediaTestTempDir(t), "messages.db")
	createLegacyFixtureDB(t, path)
	legacy, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("UPDATE messages SET url = '', media_key = NULL, file_sha256 = NULL, file_enc_sha256 = NULL WHERE id = 'm2'"); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	legacy.Close()
	db, err := OpenArchiveDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	var legacyStatus string
	if err := db.QueryRow(`SELECT status FROM media_attachments WHERE message_id = 'm2'`).Scan(&legacyStatus); err != nil || legacyStatus != "missing_metadata" {
		t.Fatalf("legacy fixture: %q, %v", legacyStatus, err)
	}
	a := NewArchiveStore(ArchiveStoreOptions{DB: db, Policy: NewBlockPolicyFromEntries(nil)})
	store, err := NewMediaStore(filepath.Join(filepath.Dir(path), "media"))
	if err != nil {
		t.Fatal(err)
	}
	payload := testPNG(t)
	ev := mediaRegressionEvent("live", "original", "m2", payload)
	ev.ChatJID, ev.SenderJID = "20002@g.us", "30001@lid"
	ev.NormalizedText = "genuine caption"
	original := ingestMediaRegression(t, a, ev)
	downloader := &fakeDownloader{handler: func(_ context.Context, _ MediaDownloadRequest, file whatsmeow.File, _ int) error {
		_, err := file.Write(payload)
		return err
	}}
	q := NewMediaQueue(MediaQueueOptions{DB: db, WriteMu: a.writeMu, Store: store, Policy: a.policy, Identity: a.identity,
		Downloader: downloader, Config: MediaQueueConfig{MinFreeDiskBytes: 1, DiskFreeFunc: func(string) (int64, error) {
			return 1 << 30, nil
		}}})
	q.processJob(ctx, "fixture", claimRegressionMedia(t, q, "fixture"))
	var originalID, revisionID int64
	var sender, content string
	var available bool
	if err := db.QueryRow(`SELECT original_event_id, current_revision_event_id, sender_jid, current_content, original_available
		FROM message_state WHERE message_id = 'm2'`).Scan(&originalID, &revisionID, &sender, &content, &available); err != nil {
		t.Fatal(err)
	}
	if originalID != original.EventID || revisionID != originalID || sender != ev.SenderJID || content != ev.NormalizedText || !available {
		t.Fatalf("snapshot not upgraded: original=%d revision=%d sender=%q content=%q available=%t",
			originalID, revisionID, sender, content, available)
	}
	if response, err := q.EnsureAttachment(ctx, EnsureMediaRequest{ChatJID: ev.ChatJID, MessageID: ev.MessageID}); err != nil || response.Status != "ready" || response.RevisionID != original.EventID || response.LocalRelPath == "" {
		t.Fatalf("default attachment: %+v, %v", response, err)
	}
}

func TestHistoryEditEnrichedByCompleteLiveRedelivery(t *testing.T) {
	for _, stanza := range []string{"edit-stanza", ""} {
		t.Run("stanza="+stanza, func(t *testing.T) {
			a, _ := newTestArchive(t, nil)
			body := testPNG(t)
			original := mediaRegressionEvent("live", "original", "edited-media", body)
			original.Media = nil
			ingestMediaRegression(t, a, original)
			edit := mediaRegressionEvent("live", "edit", original.MessageID, body)
			edit.SourceStanzaID = stanza
			edit.EventTimestamp = original.EventTimestamp.Add(time.Second)
			historical := edit
			historical.Source = "history_sync"
			historical.Media = append([]NormalizedMedia(nil), edit.Media...)
			historical.Media[0].FileSHA256, historical.Media[0].DirectPath, historical.Media[0].URL = nil, "", ""
			first := ingestMediaRegression(t, a, historical)
			second := ingestMediaRegression(t, a, edit)
			if !second.Duplicate || first.EventID != second.EventID || second.MediaEnqueued != 1 {
				t.Fatalf("redelivery failed: first=%+v second=%+v", first, second)
			}
			var editCount, events int
			var status, path string
			var hash []byte
			err := a.db.QueryRow(`SELECT edit_count, (SELECT COUNT(*) FROM message_events WHERE event_kind = 'edit'),
				status, direct_path, file_sha256 FROM message_state JOIN media_attachments USING (chat_jid, message_id)
				WHERE media_attachments.event_id = ?`, first.EventID).Scan(&editCount, &events, &status, &path, &hash)
			if err != nil || editCount != 1 || events != 1 || status != "pending" ||
				path != edit.Media[0].DirectPath || !bytes.Equal(hash, edit.Media[0].FileSHA256) {
				t.Fatalf("edit enrichment: edit_count=%d events=%d status=%q path=%q hash length=%d, %v",
					editCount, events, status, path, len(hash), err)
			}
		})
	}
}

func TestLegacyUpgradeRevalidatesExistingEdits(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, nil)
	chat := "55@g.us"
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// Seed a legacy_snapshot with an ambiguous/empty sender and a newer edit by Sender A (forged/mismatched)
	// plus another message with a newer edit by Sender B (legitimate author).
	for _, id := range []string{"leg-forged", "leg-valid"} {
		if _, err := a.db.Exec(`INSERT INTO chats (jid, name, last_message_time) VALUES (?, 'Group', ?) ON CONFLICT(jid) DO NOTHING`, chat, t0.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`
			INSERT INTO message_state (
				chat_jid, message_id, sender_jid, is_from_me, availability, original_available,
				is_revoked, revoked_by, revoked_kind, is_edited, edit_count, last_edit_timestamp,
				deleted_for_me, original_timestamp, current_content, current_media_type,
				wrapper_flags, ephemeral_expiration_seconds, unavailable_type, first_observed_at, last_observed_at
			) VALUES (?, ?, 'legacy-raw', 0, 'legacy_snapshot', 1, 0, '', '', 1, 1, ?, 0, ?, 'edited text', '', '{}', 0, '', ?, ?)
		`, chat, id, t0.Add(time.Minute).Format(time.RFC3339Nano), t0.Format(time.RFC3339Nano), t0.Format(time.RFC3339Nano), t0.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		actor := "111@s.whatsapp.net" // Sender A (NOT Sender B!)
		if id == "leg-valid" {
			actor = "222@s.whatsapp.net" // Sender B (true author)
		}
		res, err := a.db.Exec(`
			INSERT INTO message_events (
				chat_jid, message_id, event_kind, source, source_stanza_id, actor_jid, is_from_me,
				event_timestamp, received_at, content_type, normalized_text, payload_json, dedupe_key, auth_pending
			) VALUES (?, ?, 'edit', 'live', ?, ?, 0, ?, ?, 'text', 'newer edit text', '{}', ?, 0)
		`, chat, id, "st-"+id, actor, t0.Add(time.Minute).Format(time.RFC3339Nano), t0.Add(time.Minute).Format(time.RFC3339Nano), "dedupe-"+id)
		if err != nil {
			t.Fatal(err)
		}
		editID, _ := res.LastInsertId()
		if _, err := a.db.Exec(`UPDATE message_state SET current_revision_event_id = ? WHERE chat_jid = ? AND message_id = ?`, editID, chat, id); err != nil {
			t.Fatal(err)
		}
	}

	// Genuine original by Sender B arrives for both messages.
	for _, id := range []string{"leg-forged", "leg-valid"} {
		if _, err := a.IngestNormalized(ctx, &NormalizedEvent{
			Source: "live", EventKind: "original", ChatJID: chat, MessageID: id, SourceStanzaID: id,
			SenderJID: "222@s.whatsapp.net", ActorJID: "222@s.whatsapp.net", IsGroup: true,
			EventTimestamp: t0, ContentType: "text", NormalizedText: "real original B",
		}, "Group", NameConfidenceGroupSubject); err != nil {
			t.Fatal(err)
		}
	}

	// leg-forged: Sender A's unauthorized edit must be removed; Sender B's original is authoritative.
	var content string
	var editCount int
	var isEdited bool
	if err := a.db.QueryRow(`SELECT current_content, edit_count, is_edited FROM message_state WHERE chat_jid = ? AND message_id = 'leg-forged'`, chat).Scan(&content, &editCount, &isEdited); err != nil {
		t.Fatal(err)
	}
	if content != "real original B" || editCount != 0 || isEdited {
		t.Fatalf("unauthorized legacy edit survived upgrade: content=%q editCount=%d isEdited=%v", content, editCount, isEdited)
	}
	var forgedEvents int
	if err := a.db.QueryRow(`SELECT count(*) FROM message_events WHERE chat_jid = ? AND message_id = 'leg-forged' AND event_kind = 'edit'`, chat).Scan(&forgedEvents); err != nil || forgedEvents != 0 {
		t.Fatalf("forged edit event still exists: %d (%v)", forgedEvents, err)
	}

	// leg-valid: Sender B's legitimate edit must be preserved after upgrade.
	if err := a.db.QueryRow(`SELECT current_content, edit_count, is_edited FROM message_state WHERE chat_jid = ? AND message_id = 'leg-valid'`, chat).Scan(&content, &editCount, &isEdited); err != nil {
		t.Fatal(err)
	}
	if content != "newer edit text" || editCount != 1 || !isEdited {
		t.Fatalf("legitimate legacy edit lost during upgrade: content=%q editCount=%d isEdited=%v", content, editCount, isEdited)
	}
}
