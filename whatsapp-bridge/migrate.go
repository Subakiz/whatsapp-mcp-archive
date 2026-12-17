package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const (
	CurrentSchemaVersion     = 3
	DefaultMaxMediaBytes     = int64(64 * 1024 * 1024)        // 64 MiB
	DefaultMediaCacheBudget  = int64(20 * 1024 * 1024 * 1024) // 20 GiB
	DefaultMinFreeDiskBytes  = int64(5 * 1024 * 1024 * 1024)  // 5 GiB
	DefaultMediaWorkerCount  = 2
	DefaultMediaTimeout      = 90 * time.Second
	DefaultMediaMaxAttempts  = 3
	DefaultMediaLeaseSeconds = 120
)

// OpenArchiveDB opens a SQLite archive database with hardened WAL/FK pragmas
// and single-writer connection pooling.
func OpenArchiveDB(dbPath string) (*sql.DB, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	dsn, err := buildSQLiteDSN(dbPath, false)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}
	// Single serialized Go writer connection ensures connection-scoped pragmas
	// (foreign_keys, busy_timeout, synchronous) hold consistently and eliminates
	// intra-process SQLITE_BUSY write contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := applySQLitePragmas(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// OpenArchiveDBReadOnly opens a SQLite archive database in read-only mode
// without mutating journal mode or schema (used by --check).
func OpenArchiveDBReadOnly(dbPath string) (*sql.DB, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("database file unavailable: %w", err)
	}
	dsn, err := buildSQLiteDSN(dbPath, true)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set read-only pragmas: %w", err)
	}
	return db, nil
}

func buildSQLiteDSN(dbPath string, readOnly bool) (string, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return "", fmt.Errorf("resolve SQLite path: %w", err)
	}
	q := url.Values{"_foreign_keys": {"on"}, "_busy_timeout": {"5000"}}
	if readOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("_txlock", "immediate")
	}
	return "file:" + (&url.URL{Path: filepath.ToSlash(absPath)}).EscapedPath() + "?" + q.Encode(), nil
}

func applySQLitePragmas(db *sql.DB) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA synchronous = FULL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return fmt.Errorf("failed to apply pragma %q: %w", p, err)
		}
	}
	return nil
}

// MigrateArchiveDB runs idempotent, transactional additive migrations up to
// CurrentSchemaVersion while preserving all existing chats and messages rows,
// columns, and primary keys.
func MigrateArchiveDB(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("db is nil")
	}
	if err := applySQLitePragmas(db); err != nil {
		return err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin migration transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var currentVersion int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&currentVersion); err != nil {
		return fmt.Errorf("failed to read PRAGMA user_version: %w", err)
	}
	if currentVersion > CurrentSchemaVersion {
		return fmt.Errorf("database user_version %d is newer than supported version %d", currentVersion, CurrentSchemaVersion)
	}

	// Ensure base legacy tables exist for fresh databases without modifying
	// existing columns or primary keys on upgraded databases.
	if _, err := tx.ExecContext(ctx, schemaBaseLegacyTables); err != nil {
		return fmt.Errorf("failed to ensure base tables: %w", err)
	}

	// Ensure additive CP1 + CP2 tables and indexes exist (idempotent).
	if _, err := tx.ExecContext(ctx, schemaAdditiveV1); err != nil {
		return fmt.Errorf("failed to apply additive schema v1: %w", err)
	}

	// Idempotent backfill of any legacy messages not yet represented in
	// message_state / message_events / media_attachments.
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if currentVersion < 1 {
		if err := backfillLegacyRowsTx(ctx, tx, nowStr); err != nil {
			return fmt.Errorf("failed to backfill legacy rows: %w", err)
		}
	}
	if currentVersion < 2 {
		if _, err := tx.ExecContext(ctx, schemaV2); err != nil {
			return fmt.Errorf("failed to apply additive schema v2: %w", err)
		}
	}
	if currentVersion < 3 {
		if _, err := tx.ExecContext(ctx, schemaV3); err != nil {
			return fmt.Errorf("failed to apply additive schema v3: %w", err)
		}
	}

	// Ensure singleton archive_health row exists and reflects schema version.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO archive_health (singleton_id, schema_version, updated_at)
		VALUES (1, ?, ?)
		ON CONFLICT(singleton_id) DO UPDATE SET
			schema_version = excluded.schema_version,
			updated_at = excluded.updated_at;
	`, CurrentSchemaVersion, nowStr); err != nil {
		return fmt.Errorf("failed to initialize archive_health: %w", err)
	}

	if currentVersion < CurrentSchemaVersion {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d;", CurrentSchemaVersion)); err != nil {
			return fmt.Errorf("failed to set user_version: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit migration transaction: %w", err)
	}
	return nil
}

func backfillLegacyRowsTx(ctx context.Context, tx *sql.Tx, nowStr string) error {
	// 1. Backfill legacy chat names into identity_names with low confidence
	// so verified contact/group updates can supersede them.
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO identity_names (jid, source, name, confidence, updated_at)
		SELECT jid, 'legacy_chat_name', name, 30, ?
		FROM chats
		WHERE name IS NOT NULL AND trim(name) != '';
	`, nowStr); err != nil {
		return fmt.Errorf("backfill identity_names: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		CREATE TEMP TABLE legacy_backfill AS
		SELECT m.* FROM messages m
		WHERE NOT EXISTS (SELECT 1 FROM message_state s WHERE s.chat_jid = m.chat_jid AND s.message_id = m.id)
		  AND NOT EXISTS (SELECT 1 FROM message_events e WHERE e.chat_jid = m.chat_jid AND e.message_id = m.id)
	`); err != nil {
		return err
	}

	// 2. Backfill message_state for existing messages not yet tracked.
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO message_state (
			chat_jid,
			message_id,
			sender_jid,
			is_from_me,
			availability,
			original_available,
			is_revoked,
			revoked_by,
			revoked_kind,
			is_edited,
			edit_count,
			deleted_for_me,
			original_timestamp,
			current_content,
			current_media_type,
			wrapper_flags,
			ephemeral_expiration_seconds,
			unavailable_type,
			first_observed_at,
			last_observed_at
		)
		SELECT
			m.chat_jid,
			m.id,
			COALESCE(m.sender, ''),
			COALESCE(m.is_from_me, 0),
			'legacy_snapshot',
			1,
			0,
			'',
			'',
			0,
			0,
			0,
			m.timestamp,
			COALESCE(m.content, ''),
			COALESCE(m.media_type, ''),
			'{}',
			0,
			'',
			COALESCE(m.timestamp, ?),
			COALESCE(m.timestamp, ?)
		FROM legacy_backfill m
		WHERE NOT EXISTS (
			SELECT 1 FROM message_state ms
			WHERE ms.chat_jid = m.chat_jid AND ms.message_id = m.id
		);
	`, nowStr, nowStr); err != nil {
		return fmt.Errorf("backfill message_state: %w", err)
	}

	// 3. Backfill message_events as legacy_snapshot for existing messages.
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO message_events (
			chat_jid,
			message_id,
			event_kind,
			source,
			source_stanza_id,
			actor_jid,
			is_from_me,
			event_timestamp,
			received_at,
			content_type,
			normalized_text,
			payload_json,
			dedupe_key
		)
		SELECT
			m.chat_jid,
			m.id,
			'legacy_snapshot',
			'migration',
			m.id,
			COALESCE(m.sender, ''),
			COALESCE(m.is_from_me, 0),
			m.timestamp,
			?,
			CASE
				WHEN COALESCE(m.media_type, '') != '' THEN lower(m.media_type)
				ELSE 'text'
			END,
			COALESCE(m.content, ''),
			'{"legacy_snapshot":true}',
			'legacy_snapshot|' || m.chat_jid || '|' || m.id
		FROM legacy_backfill m;
	`, nowStr); err != nil {
		return fmt.Errorf("backfill message_events: %w", err)
	}

	// 4. Point message_state.current_revision_event_id to the backfilled event where NULL.
	if _, err := tx.ExecContext(ctx, `
		UPDATE message_state
		SET current_revision_event_id = (
			SELECT me.event_id
			FROM message_events me
			WHERE me.chat_jid = message_state.chat_jid
			  AND me.message_id = message_state.message_id
			  AND me.event_kind = 'legacy_snapshot'
			LIMIT 1
		)
		WHERE current_revision_event_id IS NULL AND EXISTS (
			SELECT 1 FROM legacy_backfill m WHERE m.chat_jid = message_state.chat_jid AND m.id = message_state.message_id
		);
	`); err != nil {
		return fmt.Errorf("backfill current_revision_event_id: %w", err)
	}

	// 5. Reconstruct historical media_attachments candidates WITHOUT enqueueing
	// them as active 'pending' downloads (use 'pending_historical', 'too_large',
	// or 'missing_metadata' so startup never auto-downloads historical backlog).
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO media_attachments (
			event_id,
			chat_jid,
			message_id,
			ordinal,
			media_kind,
			mime_type,
			original_filename,
			direct_path,
			url,
			media_key,
			file_sha256,
			file_enc_sha256,
			file_length,
			is_view_once,
			is_ptt,
			is_animated,
			local_rel_path,
			actual_bytes,
			actual_sha256,
			detected_mime,
			status,
			priority,
			attempts,
			failure_code,
			created_at,
			updated_at
		)
		SELECT
			me.event_id,
			m.chat_jid,
			m.id,
			0,
			lower(COALESCE(m.media_type, 'document')),
			'',
			COALESCE(m.filename, ''),
			'',
			COALESCE(m.url, ''),
			m.media_key,
			m.file_sha256,
			m.file_enc_sha256,
			COALESCE(m.file_length, 0),
			0,
			0,
			0,
			'',
			0,
			'',
			'',
			CASE
				WHEN COALESCE(m.url, '') = ''
				  OR m.media_key IS NULL OR length(m.media_key) != 32
				  OR m.file_sha256 IS NULL OR length(m.file_sha256) != 32
				  OR m.file_enc_sha256 IS NULL OR length(m.file_enc_sha256) != 32
				THEN 'missing_metadata'
				WHEN COALESCE(m.file_length, 0) > ?
				THEN 'too_large'
				ELSE 'pending_historical'
			END,
			10,
			0,
			'',
			COALESCE(m.timestamp, ?),
			?
		FROM legacy_backfill m
		JOIN message_events me
		  ON me.dedupe_key = 'legacy_snapshot|' || m.chat_jid || '|' || m.id
		WHERE COALESCE(m.media_type, '') != '';
	`, DefaultMaxMediaBytes, nowStr, nowStr); err != nil {
		return fmt.Errorf("backfill media_attachments: %w", err)
	}

	_, err := tx.ExecContext(ctx, "DROP TABLE legacy_backfill")
	return err
}

// DBCheckReport summarizes database verification results for --check mode and tests.
type DBCheckReport struct {
	SchemaVersion        int    `json:"schema_version"`
	JournalMode          string `json:"journal_mode"`
	ForeignKeysEnabled   bool   `json:"foreign_keys_enabled"`
	IntegrityOK          bool   `json:"integrity_ok"`
	ForeignKeyViolations int    `json:"foreign_key_violations"`
	ChatsCount           int64  `json:"chats_count"`
	MessagesCount        int64  `json:"messages_count"`
	MessageStateCount    int64  `json:"message_state_count"`
	MessageEventsCount   int64  `json:"message_events_count"`
	MediaCount           int64  `json:"media_count"`
	AliasesCount         int64  `json:"aliases_count"`
	NamesCount           int64  `json:"names_count"`
}

// CheckArchiveDB verifies schema version, required tables, SQLite integrity_check,
// and foreign_key_check without mutating database contents.
func CheckArchiveDB(ctx context.Context, db *sql.DB) (*DBCheckReport, error) {
	if db == nil {
		return nil, fmt.Errorf("db is nil")
	}
	rep := &DBCheckReport{}

	if err := db.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&rep.SchemaVersion); err != nil {
		return nil, fmt.Errorf("check user_version: %w", err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&rep.JournalMode); err != nil {
		return nil, fmt.Errorf("check journal_mode: %w", err)
	}
	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil {
		return nil, fmt.Errorf("check foreign_keys: %w", err)
	}
	rep.ForeignKeysEnabled = fk == 1

	// PRAGMA integrity_check
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); err != nil {
		return nil, fmt.Errorf("integrity_check query failed: %w", err)
	}
	rep.IntegrityOK = strings.EqualFold(strings.TrimSpace(integrity), "ok")
	if !rep.IntegrityOK {
		return rep, fmt.Errorf("sqlite integrity_check failed: %s", integrity)
	}

	// PRAGMA foreign_key_check
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check;")
	if err != nil {
		return rep, fmt.Errorf("foreign_key_check query failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		rep.ForeignKeyViolations++
	}
	if err := rows.Err(); err != nil {
		return rep, fmt.Errorf("foreign_key_check scan error: %w", err)
	}
	if rep.ForeignKeyViolations > 0 {
		return rep, fmt.Errorf("sqlite foreign_key_check found %d violations", rep.ForeignKeyViolations)
	}

	if rep.SchemaVersion != CurrentSchemaVersion || rep.JournalMode != "wal" || !rep.ForeignKeysEnabled {
		return rep, fmt.Errorf("unexpected SQLite configuration (version=%d, expected=%d, journal=%s, foreign_keys=%d)",
			rep.SchemaVersion, CurrentSchemaVersion, rep.JournalMode, fk)
	}

	requiredTables := []string{
		"chats",
		"messages",
		"message_state",
		"message_events",
		"media_attachments",
		"identity_aliases",
		"identity_names",
		"archive_health",
		"chat_events",
	}
	for _, tbl := range requiredTables {
		var name string
		err := db.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name = ?;", tbl).Scan(&name)
		if err != nil {
			return rep, fmt.Errorf("required table %q missing: %w", tbl, err)
		}
	}

	counts := []struct {
		query string
		dst   *int64
	}{
		{"SELECT COUNT(*) FROM chats", &rep.ChatsCount},
		{"SELECT COUNT(*) FROM messages", &rep.MessagesCount},
		{"SELECT COUNT(*) FROM message_state", &rep.MessageStateCount},
		{"SELECT COUNT(*) FROM message_events", &rep.MessageEventsCount},
		{"SELECT COUNT(*) FROM media_attachments", &rep.MediaCount},
		{"SELECT COUNT(*) FROM identity_aliases", &rep.AliasesCount},
		{"SELECT COUNT(*) FROM identity_names", &rep.NamesCount},
	}
	for _, c := range counts {
		if err := db.QueryRowContext(ctx, c.query).Scan(c.dst); err != nil {
			return rep, fmt.Errorf("count query %q failed: %w", c.query, err)
		}
	}

	return rep, nil
}

const schemaBaseLegacyTables = `
CREATE TABLE IF NOT EXISTS chats (
	jid TEXT PRIMARY KEY,
	name TEXT,
	last_message_time TIMESTAMP
);

CREATE TABLE IF NOT EXISTS messages (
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
`

const schemaAdditiveV1 = `
CREATE TABLE IF NOT EXISTS message_state (
	chat_jid TEXT NOT NULL,
	message_id TEXT NOT NULL,
	sender_jid TEXT NOT NULL DEFAULT '',
	is_from_me BOOLEAN NOT NULL DEFAULT 0,
	availability TEXT NOT NULL DEFAULT 'available',
	original_available BOOLEAN NOT NULL DEFAULT 1,
	is_revoked BOOLEAN NOT NULL DEFAULT 0,
	revoked_by TEXT NOT NULL DEFAULT '',
	revoked_kind TEXT NOT NULL DEFAULT '',
	is_edited BOOLEAN NOT NULL DEFAULT 0,
	edit_count INTEGER NOT NULL DEFAULT 0,
	deleted_for_me BOOLEAN NOT NULL DEFAULT 0,
	deleted_for_me_at TIMESTAMP,
	original_timestamp TIMESTAMP,
	revoked_timestamp TIMESTAMP,
	last_edit_timestamp TIMESTAMP,
	current_revision_event_id INTEGER,
	current_content TEXT NOT NULL DEFAULT '',
	current_media_type TEXT NOT NULL DEFAULT '',
	wrapper_flags TEXT NOT NULL DEFAULT '{}',
	ephemeral_expiration_seconds INTEGER NOT NULL DEFAULT 0,
	expires_at TIMESTAMP,
	unavailable_type TEXT NOT NULL DEFAULT '',
	first_observed_at TIMESTAMP NOT NULL,
	last_observed_at TIMESTAMP NOT NULL,
	PRIMARY KEY (chat_jid, message_id),
	FOREIGN KEY (chat_jid) REFERENCES chats(jid)
);

CREATE TABLE IF NOT EXISTS message_events (
	event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	chat_jid TEXT NOT NULL,
	message_id TEXT NOT NULL,
	event_kind TEXT NOT NULL,
	source TEXT NOT NULL,
	source_stanza_id TEXT NOT NULL DEFAULT '',
	actor_jid TEXT NOT NULL DEFAULT '',
	is_from_me BOOLEAN NOT NULL DEFAULT 0,
	event_timestamp TIMESTAMP,
	received_at TIMESTAMP NOT NULL,
	content_type TEXT NOT NULL DEFAULT '',
	normalized_text TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL DEFAULT '{}',
	dedupe_key TEXT NOT NULL UNIQUE,
	FOREIGN KEY (chat_jid, message_id) REFERENCES message_state(chat_jid, message_id)
);

CREATE TABLE IF NOT EXISTS media_attachments (
	attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id INTEGER NOT NULL,
	chat_jid TEXT NOT NULL,
	message_id TEXT NOT NULL,
	ordinal INTEGER NOT NULL DEFAULT 0,
	media_kind TEXT NOT NULL,
	mime_type TEXT NOT NULL DEFAULT '',
	original_filename TEXT NOT NULL DEFAULT '',
	direct_path TEXT NOT NULL DEFAULT '',
	url TEXT NOT NULL DEFAULT '',
	media_key BLOB,
	file_sha256 BLOB,
	file_enc_sha256 BLOB,
	file_length INTEGER NOT NULL DEFAULT 0,
	is_view_once BOOLEAN NOT NULL DEFAULT 0,
	is_ptt BOOLEAN NOT NULL DEFAULT 0,
	is_animated BOOLEAN NOT NULL DEFAULT 0,
	local_rel_path TEXT NOT NULL DEFAULT '',
	actual_bytes INTEGER NOT NULL DEFAULT 0,
	actual_sha256 TEXT NOT NULL DEFAULT '',
	detected_mime TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 10,
	attempts INTEGER NOT NULL DEFAULT 0,
	next_retry_at TIMESTAMP,
	lease_owner TEXT NOT NULL DEFAULT '',
	lease_expires_at TIMESTAMP,
	failure_code TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMP NOT NULL,
	updated_at TIMESTAMP NOT NULL,
	UNIQUE (event_id, ordinal),
	FOREIGN KEY (event_id) REFERENCES message_events(event_id)
);

CREATE TABLE IF NOT EXISTS identity_aliases (
	alias_id INTEGER PRIMARY KEY AUTOINCREMENT,
	pn_jid TEXT NOT NULL,
	lid_jid TEXT NOT NULL,
	source TEXT NOT NULL,
	observed_at TIMESTAMP NOT NULL,
	updated_at TIMESTAMP NOT NULL,
	is_active BOOLEAN NOT NULL DEFAULT 1,
	conflict_state TEXT NOT NULL DEFAULT 'none'
);

CREATE TABLE IF NOT EXISTS identity_names (
	jid TEXT NOT NULL,
	source TEXT NOT NULL,
	name TEXT NOT NULL,
	confidence INTEGER NOT NULL,
	updated_at TIMESTAMP NOT NULL,
	PRIMARY KEY (jid, source)
);

CREATE TABLE IF NOT EXISTS archive_health (
	singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
	connection_state TEXT NOT NULL DEFAULT 'disconnected',
	last_connected_at TIMESTAMP,
	last_disconnected_at TIMESTAMP,
	last_offline_sync_at TIMESTAMP,
	last_commit_at TIMESTAMP,
	events_ingested_total INTEGER NOT NULL DEFAULT 0,
	events_blocked_total INTEGER NOT NULL DEFAULT 0,
	revokes_captured_total INTEGER NOT NULL DEFAULT 0,
	edits_captured_total INTEGER NOT NULL DEFAULT 0,
	undecryptable_total INTEGER NOT NULL DEFAULT 0,
	media_queue_pending INTEGER NOT NULL DEFAULT 0,
	media_queue_downloading INTEGER NOT NULL DEFAULT 0,
	media_ready_total INTEGER NOT NULL DEFAULT 0,
	media_failed_total INTEGER NOT NULL DEFAULT 0,
	media_bytes_stored INTEGER NOT NULL DEFAULT 0,
	disk_free_bytes INTEGER NOT NULL DEFAULT 0,
	storage_pressure BOOLEAN NOT NULL DEFAULT 0,
	schema_version INTEGER NOT NULL DEFAULT 1,
	updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_events (
	chat_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	chat_jid TEXT NOT NULL,
	event_kind TEXT NOT NULL,
	source TEXT NOT NULL,
	event_timestamp TIMESTAMP,
	received_at TIMESTAMP NOT NULL,
	payload_json TEXT NOT NULL DEFAULT '{}',
	dedupe_key TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_ts ON messages(chat_jid, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_message_state_chat_orig_ts ON message_state(chat_jid, original_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_message_state_revoked ON message_state(is_revoked, chat_jid);
CREATE INDEX IF NOT EXISTS idx_message_state_edited ON message_state(is_edited, chat_jid);
CREATE INDEX IF NOT EXISTS idx_message_state_sender ON message_state(sender_jid);
CREATE INDEX IF NOT EXISTS idx_message_events_msg ON message_events(chat_jid, message_id, event_id ASC);
CREATE INDEX IF NOT EXISTS idx_message_events_kind ON message_events(event_kind, chat_jid);
CREATE INDEX IF NOT EXISTS idx_media_attachments_msg ON media_attachments(chat_jid, message_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_media_attachments_queue ON media_attachments(status, priority DESC, next_retry_at ASC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_media_attachments_lease ON media_attachments(status, lease_expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_aliases_active_pn ON identity_aliases(pn_jid) WHERE is_active = 1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_aliases_active_lid ON identity_aliases(lid_jid) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_identity_aliases_pair ON identity_aliases(pn_jid, lid_jid);
CREATE INDEX IF NOT EXISTS idx_identity_names_jid_conf ON identity_names(jid, confidence DESC, updated_at DESC);
`

const schemaV2 = `
ALTER TABLE media_attachments ADD COLUMN lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE media_attachments ADD COLUMN staged_rel_path TEXT NOT NULL DEFAULT '';
ALTER TABLE message_events ADD COLUMN target_participant TEXT NOT NULL DEFAULT '';
ALTER TABLE message_events ADD COLUMN target_from_me BOOLEAN;
ALTER TABLE message_events ADD COLUMN target_from_actor BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE message_events ADD COLUMN auth_pending BOOLEAN NOT NULL DEFAULT 0;
UPDATE message_events SET auth_pending = 1
WHERE event_kind IN ('edit', 'revoke', 'admin_revoke')
  AND EXISTS (SELECT 1 FROM message_state s WHERE s.chat_jid = message_events.chat_jid
      AND s.message_id = message_events.message_id AND s.original_available = 0);
`

const schemaV3 = `
ALTER TABLE message_state ADD COLUMN original_event_id INTEGER;
UPDATE message_state SET original_event_id = (
	SELECT event_id FROM message_events me WHERE me.chat_jid = message_state.chat_jid
		AND me.message_id = message_state.message_id AND me.event_kind = 'original' LIMIT 1
) WHERE original_available = 1;
UPDATE message_state SET
	availability = CASE WHEN EXISTS (
		SELECT 1 FROM message_events me WHERE me.chat_jid = message_state.chat_jid
			AND me.message_id = message_state.message_id AND me.auth_pending = 1
			AND me.event_kind IN ('revoke', 'admin_revoke')
	) THEN 'provisional_revoked' ELSE 'provisional_edit' END,
	current_content = '', current_media_type = '', current_revision_event_id = NULL,
	is_edited = 0, edit_count = 0, last_edit_timestamp = NULL,
	is_revoked = 0, revoked_by = '', revoked_kind = '', revoked_timestamp = NULL
WHERE original_available = 0 AND EXISTS (
	SELECT 1 FROM message_events me WHERE me.chat_jid = message_state.chat_jid
		AND me.message_id = message_state.message_id AND me.auth_pending = 1
		AND me.event_kind IN ('edit', 'revoke', 'admin_revoke')
);
`
