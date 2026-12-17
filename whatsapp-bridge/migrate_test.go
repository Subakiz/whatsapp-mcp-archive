package main

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func createLegacyFixtureDB(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+dbPath+"?_foreign_keys=on")
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	defer db.Close()

	_, err = db.Exec(`
		CREATE TABLE chats (
			jid TEXT PRIMARY KEY,
			name TEXT,
			last_message_time TIMESTAMP
		);
		CREATE TABLE messages (
			id TEXT,
			chat_jid TEXT,
			sender TEXT,
			content TEXT,
			timestamp TIMESTAMP,
			is_from_me BOOLEAN,
			media_type TEXT,
			filename TEXT,
			url TEXT,
			media_key BLOB,
			file_sha256 BLOB,
			file_enc_sha256 BLOB,
			file_length INTEGER,
			PRIMARY KEY (id, chat_jid),
			FOREIGN KEY (chat_jid) REFERENCES chats(jid)
		);
	`)
	if err != nil {
		t.Fatalf("create legacy schema: %v", err)
	}

	ts1 := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	ts2 := time.Date(2026, 1, 10, 12, 5, 0, 0, time.UTC)
	ts3 := time.Date(2026, 1, 10, 12, 10, 0, 0, time.UTC)
	ts4 := time.Date(2026, 1, 10, 12, 15, 0, 0, time.UTC)

	_, err = db.Exec(`INSERT INTO chats (jid, name, last_message_time) VALUES
		('10001@s.whatsapp.net', 'Test User A', ?),
		('20002@g.us', 'Test Group B', ?)`, ts4, ts2)
	if err != nil {
		t.Fatalf("seed chats: %v", err)
	}

	key32 := bytes.Repeat([]byte{0x11}, 32)
	sha32 := bytes.Repeat([]byte{0x22}, 32)
	enc32 := bytes.Repeat([]byte{0x33}, 32)

	// 1) Plain text message
	_, err = db.Exec(`INSERT INTO messages VALUES ('m1', '10001@s.whatsapp.net', '10001', 'hello world', ?, 0, '', '', '', NULL, NULL, NULL, 0)`, ts1)
	if err != nil {
		t.Fatalf("seed m1: %v", err)
	}
	// 2) Valid historical media candidate (must be pending_historical, NOT pending!)
	_, err = db.Exec(`INSERT INTO messages VALUES ('m2', '20002@g.us', '10001', '', ?, 0, 'image', 'photo.jpg', 'https://mmg.whatsapp.net/v/t62.7118-24/abc?ccb=11-4&oh=1&oe=2', ?, ?, ?, 12345)`, ts2, key32, sha32, enc32)
	if err != nil {
		t.Fatalf("seed m2: %v", err)
	}
	// 3) Oversized historical media candidate (> 64 MiB -> too_large)
	_, err = db.Exec(`INSERT INTO messages VALUES ('m3', '10001@s.whatsapp.net', '10001', '', ?, 0, 'video', 'huge.mp4', 'https://mmg.whatsapp.net/v/t62.7161-24/big?ccb=11-4', ?, ?, ?, ?)`, ts3, key32, sha32, enc32, DefaultMaxMediaBytes+1024)
	if err != nil {
		t.Fatalf("seed m3: %v", err)
	}
	// 4) Incomplete historical media (missing key/url -> missing_metadata)
	_, err = db.Exec(`INSERT INTO messages VALUES ('m4', '10001@s.whatsapp.net', '10001', '', ?, 0, 'document', 'old.pdf', '', NULL, NULL, NULL, 500)`, ts4)
	if err != nil {
		t.Fatalf("seed m4: %v", err)
	}
}

func TestMigrateLegacyFixtureIdempotentAndIntegrity(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "messages.db")
	createLegacyFixtureDB(t, dbPath)

	db, err := OpenArchiveDB(dbPath)
	if err != nil {
		t.Fatalf("OpenArchiveDB: %v", err)
	}
	defer db.Close()

	// Run migration twice to prove idempotency (AC-1).
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatalf("first MigrateArchiveDB failed: %v", err)
	}
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatalf("second MigrateArchiveDB failed: %v", err)
	}

	rep, err := CheckArchiveDB(ctx, db)
	if err != nil {
		t.Fatalf("CheckArchiveDB failed: %v", err)
	}
	if rep.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("expected user_version=%d, got %d", CurrentSchemaVersion, rep.SchemaVersion)
	}
	if !strings.EqualFold(rep.JournalMode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q", rep.JournalMode)
	}
	if !rep.ForeignKeysEnabled {
		t.Fatalf("expected foreign_keys enabled")
	}
	if !rep.IntegrityOK || rep.ForeignKeyViolations != 0 {
		t.Fatalf("integrity/fk check failed: %+v", rep)
	}
	if rep.ChatsCount != 2 || rep.MessagesCount != 4 {
		t.Fatalf("legacy rows altered: chats=%d messages=%d", rep.ChatsCount, rep.MessagesCount)
	}
	if rep.MessageStateCount != 4 || rep.MessageEventsCount != 4 {
		t.Fatalf("expected 4 backfilled state/event rows, got state=%d events=%d", rep.MessageStateCount, rep.MessageEventsCount)
	}
	if rep.MediaCount != 3 {
		t.Fatalf("expected 3 reconstructed media_attachments, got %d", rep.MediaCount)
	}

	// Verify legacy columns on chats and messages remain intact.
	var colCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('messages')`).Scan(&colCount); err != nil {
		t.Fatal(err)
	}
	if colCount != 13 {
		t.Fatalf("expected messages table to retain 13 columns, got %d", colCount)
	}

	// Verify historical media statuses: NEVER 'pending' on startup!
	statuses := map[string]string{}
	rows, err := db.Query(`SELECT message_id, status FROM media_attachments`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, st string
		if err := rows.Scan(&id, &st); err != nil {
			t.Fatal(err)
		}
		statuses[id] = st
	}
	if statuses["m2"] != "pending_historical" {
		t.Fatalf("expected m2 status=pending_historical, got %q", statuses["m2"])
	}
	if statuses["m3"] != "too_large" {
		t.Fatalf("expected m3 status=too_large, got %q", statuses["m3"])
	}
	if statuses["m4"] != "missing_metadata" {
		t.Fatalf("expected m4 status=missing_metadata, got %q", statuses["m4"])
	}

	// Verify legacy_snapshot availability on message_state.
	var avail string
	if err := db.QueryRow(`SELECT availability FROM message_state WHERE message_id = 'm1'`).Scan(&avail); err != nil {
		t.Fatal(err)
	}
	if avail != "legacy_snapshot" {
		t.Fatalf("expected legacy_snapshot availability, got %q", avail)
	}
}
