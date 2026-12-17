package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

// IngestResult describes the outcome of archiving a single normalized event.
type IngestResult struct {
	Blocked       bool
	Skipped       bool
	Duplicate     bool
	Rejected      bool
	RejectReason  string
	EventID       int64
	MediaEnqueued int
}

// ArchiveStore serializes all SQLite writes and enforces fail-closed blocklist
// policy, anti-delete revision preservation, and media job enqueueing.
type ArchiveStore struct {
	db              *sql.DB
	writeMu         *sync.Mutex
	policy          *BlockPolicy
	identity        *IdentityManager
	health          *HealthTracker
	logger          *RedactedLogger
	maxMediaBytes   int64
	onMediaEnqueued func()
}

// ArchiveStoreOptions configures ArchiveStore.
type ArchiveStoreOptions struct {
	DB              *sql.DB
	WriteMu         *sync.Mutex
	Policy          *BlockPolicy
	Identity        *IdentityManager
	Health          *HealthTracker
	Logger          *RedactedLogger
	MaxMediaBytes   int64
	OnMediaEnqueued func()
}

func NewArchiveStore(opts ArchiveStoreOptions) *ArchiveStore {
	mu := opts.WriteMu
	if mu == nil {
		mu = &sync.Mutex{}
	}
	maxBytes := opts.MaxMediaBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMediaBytes
	}
	id := opts.Identity
	if id == nil && opts.DB != nil {
		id = NewIdentityManager(opts.DB, mu, nil, nil)
	}
	hlth := opts.Health
	if hlth == nil && opts.DB != nil {
		hlth = NewHealthTracker(opts.DB, mu)
	}
	return &ArchiveStore{
		db:              opts.DB,
		writeMu:         mu,
		policy:          opts.Policy,
		identity:        id,
		health:          hlth,
		logger:          opts.Logger,
		maxMediaBytes:   maxBytes,
		onMediaEnqueued: opts.OnMediaEnqueued,
	}
}

func (a *ArchiveStore) SetOnMediaEnqueued(fn func()) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	a.onMediaEnqueued = fn
}

// IngestNormalized commits a NormalizedEvent transactionally into the archive.
// Blocked events return Blocked=true and write nothing (caller acknowledges and discards).
func (a *ArchiveStore) IngestNormalized(ctx context.Context, ev *NormalizedEvent, chatName string, chatNameConf int) (IngestResult, error) {
	var res IngestResult
	if ev == nil || ev.SkipArchive {
		res.Skipped = true
		return res, nil
	}
	ev.ChatJID = normalizeJIDString(ev.ChatJID)
	ev.SenderJID = normalizeJIDString(ev.SenderJID)
	ev.SenderAltJID = normalizeJIDString(ev.SenderAltJID)
	ev.RecipientAlt = normalizeJIDString(ev.RecipientAlt)
	ev.ActorJID = normalizeJIDString(ev.ActorJID)
	if ev.ActorJID == "" {
		ev.ActorJID = ev.SenderJID
	}
	ev.TargetParticipant = normalizeJIDString(ev.TargetParticipant)
	ev.TargetRemoteJID = normalizeJIDString(ev.TargetRemoteJID)
	ev.IsGroup = ev.IsGroup || strings.HasSuffix(ev.ChatJID, "@g.us")
	if ev.ChatJID == "" || ev.MessageID == "" {
		res.Skipped = true
		return res, nil
	}

	// Collect all JIDs and names involved for fail-closed blocklist evaluation.
	checkJIDs := nonEmptyStrings(ev.ChatJID, ev.SenderJID, ev.SenderAltJID, ev.RecipientAlt, ev.ActorJID, ev.TargetParticipant)
	checkNames := nonEmptyStrings(chatName, ev.PushName)
	blocked, err := a.identity.IsBlocked(ctx, a.policy, checkJIDs, checkNames)
	if err != nil {
		return res, err
	}
	if blocked {
		res.Blocked = true
		_ = a.health.IncrementBlocked(ctx)
		if a.logger != nil {
			a.logger.Infof("archive", "event_blocked", map[string]any{
				"source":     ev.Source,
				"event_kind": ev.EventKind,
				"chat_hash":  RedactID(ev.ChatJID),
			})
		}
		return res, nil
	}

	if ev.EventTimestamp.IsZero() {
		ev.EventTimestamp = time.Now().UTC()
	} else {
		ev.EventTimestamp = ev.EventTimestamp.UTC()
	}
	nowUTC := time.Now().UTC()
	nowStr := nowUTC.Format(time.RFC3339Nano)
	evTSStr := ev.EventTimestamp.Format(time.RFC3339Nano)

	var wakeFn func()
	defer func() {
		if wakeFn != nil {
			wakeFn()
		}
	}()
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin archive tx: %w", err)
	}
	defer tx.Rollback()

	switch ev.EventKind {
	case "edit", "revoke", "admin_revoke":
		valid, err := a.validateTargetChat(ctx, tx, ev)
		if err != nil {
			return res, err
		}
		if !valid {
			return IngestResult{Rejected: true, RejectReason: "cross_chat_target_mismatch"}, nil
		}
	}

	// Ensure chat row exists with monotonic last_message_time and confidence-preserving name.
	chatTS := evTSStr
	if ev.EventKind == "revoke" || ev.EventKind == "admin_revoke" || ev.EventKind == "unavailable" {
		// Still ensure chat exists, without forcing a synthetic future timestamp if chat already exists.
		if err := upsertChatTx(ctx, tx, ev.ChatJID, chatName, chatNameConf, evTSStr, false); err != nil {
			return res, err
		}
	} else {
		if err := upsertChatTx(ctx, tx, ev.ChatJID, chatName, chatNameConf, chatTS, true); err != nil {
			return res, err
		}
	}

	switch ev.EventKind {
	case "original":
		res, err = a.applyOriginalTx(ctx, tx, ev, evTSStr, nowStr)
	case "edit":
		res, err = a.applyEditTx(ctx, tx, ev, evTSStr, nowStr)
	case "revoke", "admin_revoke":
		res, err = a.applyRevokeTx(ctx, tx, ev, evTSStr, nowStr)
	case "unavailable":
		res, err = a.applyUnavailableTx(ctx, tx, ev, evTSStr, nowStr, "unavailable")
	case "reaction", "poll_vote":
		res, err = a.applyInteractionTx(ctx, tx, ev, evTSStr, nowStr)
	default:
		res.Skipped = true
	}
	if err != nil {
		return res, err
	}

	if !res.Skipped && !res.Rejected && !res.Duplicate {
		var revInc, editInc, undecInc int64
		switch ev.EventKind {
		case "revoke", "admin_revoke":
			revInc = 1
		case "edit":
			editInc = 1
		case "unavailable":
			undecInc = 1
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE archive_health
			SET events_ingested_total = events_ingested_total + 1,
				revokes_captured_total = revokes_captured_total + ?,
				edits_captured_total = edits_captured_total + ?,
				undecryptable_total = undecryptable_total + ?,
				last_commit_at = ?,
				updated_at = ?
			WHERE singleton_id = 1
		`, revInc, editInc, undecInc, nowStr, nowStr); err != nil {
			return res, fmt.Errorf("update archive_health: %w", err)
		}
	}

	if res.Rejected {
		return res, nil
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit archive tx: %w", err)
	}
	if res.MediaEnqueued > 0 {
		wakeFn = a.onMediaEnqueued
	}
	return res, nil
}

func upsertChatTx(ctx context.Context, tx *sql.Tx, chatJID, name string, nameConf int, tsStr string, advanceLastMsgTime bool) error {
	name = strings.TrimSpace(name)
	if advanceLastMsgTime {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO chats (jid, name, last_message_time)
			VALUES (?, ?, ?)
			ON CONFLICT(jid) DO UPDATE SET
				name = CASE
					WHEN excluded.name != '' AND (
						chats.name IS NULL OR chats.name = ''
						OR ? >= COALESCE((SELECT MAX(confidence) FROM identity_names WHERE jid = chats.jid), 0)
					)
					THEN excluded.name
					ELSE chats.name
				END,
				last_message_time = CASE
					WHEN excluded.last_message_time IS NOT NULL AND (
						chats.last_message_time IS NULL
						OR julianday(excluded.last_message_time) > julianday(chats.last_message_time)
					)
					THEN excluded.last_message_time
					ELSE chats.last_message_time
				END
		`, chatJID, name, tsStr, nameConf)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO chats (jid, name, last_message_time)
		VALUES (?, ?, ?)
		ON CONFLICT(jid) DO UPDATE SET
			name = CASE
				WHEN excluded.name != '' AND (chats.name IS NULL OR chats.name = '')
				THEN excluded.name
				ELSE chats.name
			END
	`, chatJID, name, tsStr)
	return err
}

func (a *ArchiveStore) applyOriginalTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr, nowStr string) (IngestResult, error) {
	var res IngestResult
	mediaType := ""
	if len(ev.Media) > 0 {
		mediaType = ev.Media[0].MediaKind
	}
	var expiresAt sql.NullString
	if ev.EphemeralExpirationSeconds > 0 {
		expiresAt = sql.NullString{
			String: ev.EventTimestamp.Add(time.Duration(ev.EphemeralExpirationSeconds) * time.Second).UTC().Format(time.RFC3339Nano),
			Valid:  true,
		}
	}

	// Check existing message_state to handle out-of-order recovery cleanly.
	var existOrigAvail, previousFromMe bool
	var previousSender, availability string
	err := tx.QueryRowContext(ctx, `
		SELECT original_available, sender_jid, is_from_me, availability FROM message_state
		WHERE chat_jid = ? AND message_id = ?
	`, ev.ChatJID, ev.MessageID).Scan(&existOrigAvail, &previousSender, &previousFromMe, &availability)

	stateExists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return res, fmt.Errorf("query message_state: %w", err)
	}

	if existOrigAvail && availability != "legacy_snapshot" && previousFromMe != ev.IsFromMe {
		return IngestResult{Rejected: true, RejectReason: "original_direction_mismatch"}, nil
	}
	if existOrigAvail && availability != "legacy_snapshot" && previousSender != "" && previousSender != ev.SenderJID {
		ok, err := a.sameIdentityTx(ctx, tx, previousSender, ev.SenderJID)
		if err != nil {
			return res, err
		}
		if !ok {
			return IngestResult{Rejected: true, RejectReason: "original_author_mismatch"}, nil
		}
	}

	if !stateExists {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO message_state (
				chat_jid, message_id, sender_jid, is_from_me,
				availability, original_available, is_revoked, revoked_by, revoked_kind,
				is_edited, edit_count, deleted_for_me,
				original_timestamp, current_content, current_media_type,
				wrapper_flags, ephemeral_expiration_seconds, expires_at,
				unavailable_type, first_observed_at, last_observed_at
			) VALUES (?, ?, ?, ?, 'available', 1, 0, '', '', 0, 0, 0, ?, ?, ?, ?, ?, ?, '', ?, ?)
		`, ev.ChatJID, ev.MessageID, ev.SenderJID, ev.IsFromMe,
			evTSStr, ev.NormalizedText, mediaType,
			ev.Wrappers.JSON(), ev.EphemeralExpirationSeconds, expiresAt,
			nowStr, nowStr)
		if err != nil {
			return res, fmt.Errorf("insert message_state: %w", err)
		}
	}

	// Append original event with deterministic dedupe key.
	dedupeKey := fmt.Sprintf("original|%s|%s", ev.ChatJID, ev.MessageID)
	eventID, inserted, err := insertMessageEventTx(ctx, tx, ev, "original", evTSStr, nowStr, dedupeKey)
	if err != nil {
		return res, err
	}
	res.EventID = eventID
	res.Duplicate = !inserted

	if !existOrigAvail {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state
			SET availability = 'available', original_available = 1, original_event_id = ?, sender_jid = ?, is_from_me = ?,
				original_timestamp = ?, current_revision_event_id = ?, current_content = ?, current_media_type = ?,
				wrapper_flags = ?, ephemeral_expiration_seconds = ?, expires_at = ?, unavailable_type = '',
				is_edited = 0, edit_count = 0, last_edit_timestamp = NULL, is_revoked = 0,
				revoked_by = '', revoked_kind = '', revoked_timestamp = NULL, last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, eventID, ev.SenderJID, ev.IsFromMe, evTSStr, eventID, ev.NormalizedText, mediaType,
			ev.Wrappers.JSON(), ev.EphemeralExpirationSeconds, expiresAt, nowStr, ev.ChatJID, ev.MessageID)
		if err != nil {
			return res, err
		}
		res.MediaEnqueued, err = a.reconcileProvisionalTx(ctx, tx, ev)
		if err != nil {
			return res, err
		}
	} else if availability == "legacy_snapshot" {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state
			SET availability = 'available', original_available = 1, original_event_id = ?, sender_jid = ?, is_from_me = ?,
				original_timestamp = ?, current_revision_event_id = ?, current_content = ?, current_media_type = ?,
				wrapper_flags = ?, ephemeral_expiration_seconds = ?, expires_at = ?, unavailable_type = '',
				is_edited = 0, edit_count = 0, last_edit_timestamp = NULL, is_revoked = 0,
				revoked_by = '', revoked_kind = '', revoked_timestamp = NULL, last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, eventID, ev.SenderJID, ev.IsFromMe, evTSStr, eventID, ev.NormalizedText, mediaType,
			ev.Wrappers.JSON(), ev.EphemeralExpirationSeconds, expiresAt, nowStr, ev.ChatJID, ev.MessageID)
		if err != nil {
			return res, err
		}
		// Reauthorize all existing edit/revoke mutations against the newly delivered genuine original
		// so unauthorized legacy mutations cannot stay authoritative.
		res.MediaEnqueued, err = a.reconcileMutationsTx(ctx, tx, ev, false)
		if err != nil {
			return res, err
		}
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state SET last_observed_at = ?, original_event_id = COALESCE(original_event_id, ?),
				sender_jid = CASE WHEN sender_jid = '' THEN ? ELSE sender_jid END,
				wrapper_flags = CASE WHEN wrapper_flags = '{}' THEN ? ELSE wrapper_flags END,
				ephemeral_expiration_seconds = CASE WHEN ephemeral_expiration_seconds = 0 THEN ? ELSE ephemeral_expiration_seconds END,
				expires_at = COALESCE(expires_at, ?)
			WHERE chat_jid = ? AND message_id = ?
		`, nowStr, eventID, ev.SenderJID, ev.Wrappers.JSON(), ev.EphemeralExpirationSeconds, expiresAt, ev.ChatJID, ev.MessageID)
		if err != nil {
			return res, err
		}
	}

	// Preserve legacy messages table compatibility with safe ON CONFLICT DO NOTHING
	// plus targeted enrichment ONLY when previously empty.
	if ev.NormalizedText != "" || mediaType != "" {
		if err := upsertLegacyMessageTx(ctx, tx, ev, evTSStr); err != nil {
			return res, err
		}
	}

	// Enqueue / enrich media attachments.
	enqueued, err := a.upsertMediaAttachmentsTx(ctx, tx, eventID, ev, nowStr)
	if err != nil {
		return res, err
	}
	res.MediaEnqueued += enqueued
	return res, nil
}

func (a *ArchiveStore) applyEditTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr, nowStr string) (IngestResult, error) {
	var res IngestResult
	mediaType := ""
	if len(ev.Media) > 0 {
		mediaType = ev.Media[0].MediaKind
	}

	var existLastEdit sql.NullString
	var sender string
	var fromMe, originalAvailable bool
	err := tx.QueryRowContext(ctx, `
		SELECT last_edit_timestamp, sender_jid, is_from_me, original_available
		FROM message_state WHERE chat_jid = ? AND message_id = ?
	`, ev.ChatJID, ev.MessageID).Scan(&existLastEdit, &sender, &fromMe, &originalAvailable)
	stateExists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return res, err
	}
	if res, err := a.authorizeMutationTx(ctx, tx, ev, sender, fromMe, originalAvailable); err != nil || res.Rejected {
		return res, err
	}

	if !stateExists {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO message_state (chat_jid, message_id, availability, original_available,
				first_observed_at, last_observed_at)
			VALUES (?, ?, 'provisional_edit', 0, ?, ?)
		`, ev.ChatJID, ev.MessageID, nowStr, nowStr)
		if err != nil {
			return res, fmt.Errorf("insert provisional edit state: %w", err)
		}
	} else if !originalAvailable {
		if _, err := tx.ExecContext(ctx, `
			UPDATE message_state SET availability = CASE WHEN availability = 'provisional_revoked'
				THEN availability ELSE 'provisional_edit' END, last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, nowStr, ev.ChatJID, ev.MessageID); err != nil {
			return res, err
		}
	}

	stanza := stableEditStanza(ev.SourceStanzaID, ev.MessageID)
	revision := "stanza:" + stanza
	if stanza == "" {
		revision = fmt.Sprintf("ts:%d:%s", ev.EventTimestamp.UnixMilli(), hashEditContent(ev))
	}
	dedupeKey := fmt.Sprintf("edit|%s|%s|%s", ev.ChatJID, ev.MessageID, revision)

	eventID, inserted, err := findOrInsertEditTx(ctx, tx, ev, evTSStr, nowStr, dedupeKey, stanza, originalAvailable)
	if err != nil {
		return res, err
	}
	if !originalAvailable {
		if inserted {
			if err := markProvisionalTx(ctx, tx, eventID); err != nil {
				return res, err
			}
		} else if ev.Source == "live" {
			if _, err := tx.ExecContext(ctx, "UPDATE message_events SET source = 'live' WHERE event_id = ? AND auth_pending = 1", eventID); err != nil {
				return res, err
			}
		}
	}
	res.EventID = eventID
	res.Duplicate = !inserted

	if inserted && originalAvailable {
		shouldAdvance := !existLastEdit.Valid || existLastEdit.String == ""
		if !shouldAdvance {
			if prevTS, err := parseSQLiteTime(existLastEdit.String); err != nil || !ev.EventTimestamp.Before(prevTS) {
				shouldAdvance = true
			}
		}
		if shouldAdvance {
			_, err = tx.ExecContext(ctx, `
				UPDATE message_state
				SET is_edited = 1,
					edit_count = edit_count + 1,
					last_edit_timestamp = ?,
					current_revision_event_id = ?,
					current_content = ?,
					current_media_type = CASE WHEN ? != '' THEN ? ELSE current_media_type END,
					last_observed_at = ?
				WHERE chat_jid = ? AND message_id = ?
			`, evTSStr, eventID, ev.NormalizedText, mediaType, mediaType, nowStr, ev.ChatJID, ev.MessageID)
		} else {
			// Older out-of-order edit: record in edit_count/history, never regress newest edit!
			_, err = tx.ExecContext(ctx, `
				UPDATE message_state
				SET is_edited = 1,
					edit_count = edit_count + 1,
					last_observed_at = ?
				WHERE chat_jid = ? AND message_id = ?
			`, nowStr, ev.ChatJID, ev.MessageID)
		}
		if err != nil {
			return res, fmt.Errorf("update message_state on edit: %w", err)
		}
	}

	enqueued, err := a.upsertMediaAttachmentsTx(ctx, tx, eventID, ev, nowStr)
	if err != nil {
		return res, err
	}
	res.MediaEnqueued += enqueued
	return res, nil
}

func (a *ArchiveStore) applyRevokeTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr, nowStr string) (IngestResult, error) {
	var res IngestResult
	revKind := ev.RevokedKind
	if revKind == "" {
		revKind = "sender_revoke"
	}

	var existSender string
	var existFromMe, originalAvailable bool
	err := tx.QueryRowContext(ctx, `
		SELECT sender_jid, is_from_me, original_available FROM message_state WHERE chat_jid = ? AND message_id = ?
	`, ev.ChatJID, ev.MessageID).Scan(&existSender, &existFromMe, &originalAvailable)

	stateExists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return res, err
	}
	if res, err := a.authorizeMutationTx(ctx, tx, ev, existSender, existFromMe, originalAvailable); err != nil || res.Rejected {
		return res, err
	}

	if !stateExists {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO message_state (chat_jid, message_id, availability, original_available,
				first_observed_at, last_observed_at)
			VALUES (?, ?, 'provisional_revoked', 0, ?, ?)
		`, ev.ChatJID, ev.MessageID, nowStr, nowStr)
	} else if !originalAvailable {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state SET availability = 'provisional_revoked', last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, nowStr, ev.ChatJID, ev.MessageID)
	}
	if err != nil {
		return res, fmt.Errorf("record provisional revoke: %w", err)
	}

	dedupeKey := fmt.Sprintf("revoke|%s|%s|%s", ev.ChatJID, ev.MessageID, revKind)
	eventID, inserted, err := insertMutationEventTx(ctx, tx, ev, ev.EventKind, evTSStr, nowStr, dedupeKey, originalAvailable)
	if err != nil {
		return res, err
	}
	if inserted && !originalAvailable {
		if err := markProvisionalTx(ctx, tx, eventID); err != nil {
			return res, err
		}
	}
	if originalAvailable {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state SET is_revoked = 1,
				availability = CASE WHEN availability = 'legacy_snapshot' THEN availability ELSE 'revoked' END,
				revoked_by = CASE
					WHEN ? = 'admin_revoke' AND (revoked_kind != 'admin_revoke' OR ? != '') THEN ?
					WHEN revoked_kind != 'admin_revoke' AND revoked_by = '' THEN ?
					ELSE revoked_by END,
				revoked_kind = CASE WHEN revoked_kind = '' OR ? = 'admin_revoke' THEN ? ELSE revoked_kind END,
				revoked_timestamp = COALESCE(revoked_timestamp, ?), last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, revKind, ev.ActorJID, ev.ActorJID, ev.ActorJID, revKind, revKind, evTSStr, nowStr, ev.ChatJID, ev.MessageID)
		if err != nil {
			return res, fmt.Errorf("record authorized revoke: %w", err)
		}
	}
	res.EventID = eventID
	res.Duplicate = !inserted
	return res, nil
}

func (a *ArchiveStore) applyUnavailableTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr, nowStr, availKind string) (IngestResult, error) {
	var res IngestResult
	var existOrigAvail bool
	err := tx.QueryRowContext(ctx, `
		SELECT original_available FROM message_state WHERE chat_jid = ? AND message_id = ?
	`, ev.ChatJID, ev.MessageID).Scan(&existOrigAvail)

	stateExists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return res, err
	}

	if !stateExists {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO message_state (
				chat_jid, message_id, sender_jid, is_from_me,
				availability, original_available, is_revoked, revoked_by, revoked_kind,
				is_edited, edit_count, deleted_for_me,
				original_timestamp, current_content, current_media_type,
				wrapper_flags, ephemeral_expiration_seconds,
				unavailable_type, first_observed_at, last_observed_at
			) VALUES (?, ?, ?, ?, ?, 0, 0, '', '', 0, 0, 0, ?, '', '', ?, 0, ?, ?, ?)
		`, ev.ChatJID, ev.MessageID, ev.SenderJID, ev.IsFromMe,
			availKind, evTSStr, ev.Wrappers.JSON(), ev.UnavailableType, nowStr, nowStr)
		if err != nil {
			return res, fmt.Errorf("insert unavailable message_state: %w", err)
		}
	} else if !existOrigAvail {
		_, err = tx.ExecContext(ctx, `
			UPDATE message_state
			SET unavailable_type = CASE WHEN unavailable_type = '' THEN ? ELSE unavailable_type END,
				last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, ev.UnavailableType, nowStr, ev.ChatJID, ev.MessageID)
		if err != nil {
			return res, err
		}
	}

	dedupeKey := fmt.Sprintf("%s|%s|%s|%s|%s", availKind, ev.ChatJID, ev.MessageID, ev.UnavailableType, ev.SourceStanzaID)
	eventID, inserted, err := insertMessageEventTx(ctx, tx, ev, availKind, evTSStr, nowStr, dedupeKey)
	if err != nil {
		return res, err
	}
	res.EventID = eventID
	res.Duplicate = !inserted
	return res, nil
}

func (a *ArchiveStore) applyInteractionTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr, nowStr string) (IngestResult, error) {
	var res IngestResult
	_, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO message_state (
			chat_jid, message_id, sender_jid, is_from_me,
			availability, original_available, is_revoked, revoked_by, revoked_kind,
			is_edited, edit_count, deleted_for_me,
			original_timestamp, current_content, current_media_type,
			wrapper_flags, ephemeral_expiration_seconds,
			unavailable_type, first_observed_at, last_observed_at
		) VALUES (?, ?, ?, ?, 'available', 1, 0, '', '', 0, 0, 0, ?, ?, ?, ?, 0, '', ?, ?)
	`, ev.ChatJID, ev.MessageID, ev.SenderJID, ev.IsFromMe,
		evTSStr, ev.NormalizedText, ev.ContentType, ev.Wrappers.JSON(), nowStr, nowStr)
	if err != nil {
		return res, err
	}

	dedupeKey := fmt.Sprintf("%s|%s|%s|%s", ev.EventKind, ev.ChatJID, ev.MessageID, ev.SourceStanzaID)
	eventID, inserted, err := insertMessageEventTx(ctx, tx, ev, ev.EventKind, evTSStr, nowStr, dedupeKey)
	if err != nil {
		return res, err
	}
	res.EventID = eventID
	res.Duplicate = !inserted
	if inserted {
		_, _ = tx.ExecContext(ctx, `
			UPDATE message_state SET current_revision_event_id = COALESCE(current_revision_event_id, ?), last_observed_at = ?
			WHERE chat_jid = ? AND message_id = ?
		`, eventID, nowStr, ev.ChatJID, ev.MessageID)
	}
	return res, nil
}

// RecordUndecryptable records an *events.UndecryptableMessage metadata-only state
// that recovers cleanly if a decrypted *events.Message later arrives.
func (a *ArchiveStore) RecordUndecryptable(ctx context.Context, evt *events.UndecryptableMessage, chatName string) (IngestResult, error) {
	var res IngestResult
	if evt == nil || evt.Info.ID == "" || evt.Info.Chat.IsEmpty() {
		res.Skipped = true
		return res, nil
	}
	chatJID := evt.Info.Chat.ToNonAD().String()
	senderJID := evt.Info.Sender.ToNonAD().String()
	senderAlt := evt.Info.SenderAlt.ToNonAD().String()

	blocked, err := a.identity.IsBlocked(ctx, a.policy, nonEmptyStrings(chatJID, senderJID, senderAlt), nonEmptyStrings(chatName, evt.Info.PushName))
	if err != nil {
		return res, err
	}
	if blocked {
		res.Blocked = true
		_ = a.health.IncrementBlocked(ctx)
		return res, nil
	}

	availKind := "undecryptable"
	if evt.IsUnavailable {
		availKind = "unavailable"
	}
	unavailType := string(evt.UnavailableType)
	if unavailType == "" {
		unavailType = availKind
	}

	ts := evt.Info.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ev := &NormalizedEvent{
		Source:          "live",
		EventKind:       availKind,
		ChatJID:         chatJID,
		MessageID:       evt.Info.ID,
		SourceStanzaID:  evt.Info.ID,
		SenderJID:       senderJID,
		SenderAltJID:    senderAlt,
		ActorJID:        senderJID,
		IsFromMe:        evt.Info.IsFromMe,
		IsGroup:         evt.Info.IsGroup,
		EventTimestamp:  ts,
		ContentType:     "unavailable",
		UnavailableType: unavailType,
		Payload: map[string]any{
			"is_unavailable":    evt.IsUnavailable,
			"unavailable_type":  string(evt.UnavailableType),
			"decrypt_fail_mode": string(evt.DecryptFailMode),
		},
	}

	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	evTSStr := ts.Format(time.RFC3339Nano)

	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := upsertChatTx(ctx, tx, chatJID, chatName, NameConfidenceFallback, evTSStr, false); err != nil {
		return res, err
	}
	res, err = a.applyUnavailableTx(ctx, tx, ev, evTSStr, nowStr, availKind)
	if err != nil {
		return res, err
	}
	if !res.Duplicate {
		if _, err := tx.ExecContext(ctx, `
			UPDATE archive_health
			SET events_ingested_total = events_ingested_total + 1,
				undecryptable_total = undecryptable_total + 1,
				last_commit_at = ?,
				updated_at = ?
			WHERE singleton_id = 1
		`, nowStr, nowStr); err != nil {
			return res, err
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

// RecordDeleteForMe records a local DeleteForMe app-state event while preserving all archived content.
func (a *ArchiveStore) RecordDeleteForMe(ctx context.Context, evt *events.DeleteForMe) (IngestResult, error) {
	var res IngestResult
	if evt == nil || evt.ChatJID.IsEmpty() || evt.MessageID == "" {
		res.Skipped = true
		return res, nil
	}
	chatJID := evt.ChatJID.ToNonAD().String()
	senderJID := evt.SenderJID.ToNonAD().String()
	blocked, err := a.identity.IsBlocked(ctx, a.policy, nonEmptyStrings(chatJID, senderJID), nil)
	if err != nil {
		return res, err
	}
	if blocked {
		res.Blocked = true
		_ = a.health.IncrementBlocked(ctx)
		return res, nil
	}

	ts := evt.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	evTSStr := ts.Format(time.RFC3339Nano)
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := upsertChatTx(ctx, tx, chatJID, "", NameConfidenceFallback, evTSStr, false); err != nil {
		return res, err
	}

	// Ensure message_state exists without modifying original_available or current_content.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO message_state (
			chat_jid, message_id, sender_jid, is_from_me,
			availability, original_available, is_revoked, revoked_by, revoked_kind,
			is_edited, edit_count, deleted_for_me, deleted_for_me_at,
			current_content, current_media_type, wrapper_flags,
			ephemeral_expiration_seconds, unavailable_type, first_observed_at, last_observed_at
		) VALUES (?, ?, ?, ?, 'revoked_tombstone', 0, 0, '', '', 0, 0, 1, ?, '', '', '{}', 0, '', ?, ?)
		ON CONFLICT(chat_jid, message_id) DO UPDATE SET
			deleted_for_me = 1,
			deleted_for_me_at = COALESCE(deleted_for_me_at, excluded.deleted_for_me_at),
			last_observed_at = excluded.last_observed_at
	`, chatJID, evt.MessageID, senderJID, evt.IsFromMe, evTSStr, nowStr, nowStr)
	if err != nil {
		return res, err
	}

	ev := &NormalizedEvent{
		Source:         "app_state",
		EventKind:      "delete_for_me",
		ChatJID:        chatJID,
		MessageID:      evt.MessageID,
		SourceStanzaID: evt.MessageID,
		ActorJID:       senderJID,
		IsFromMe:       evt.IsFromMe,
		ContentType:    "protocol",
		Payload: map[string]any{
			"from_full_sync": evt.FromFullSync,
		},
	}
	dedupeKey := fmt.Sprintf("delete_for_me|%s|%s|%d", chatJID, evt.MessageID, ts.Unix())
	eventID, inserted, err := insertMessageEventTx(ctx, tx, ev, "delete_for_me", evTSStr, nowStr, dedupeKey)
	if err != nil {
		return res, err
	}
	res.EventID = eventID
	res.Duplicate = !inserted

	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

// RecordDeleteChat records a local DeleteChat observation while preserving all archived messages and media.
func (a *ArchiveStore) RecordDeleteChat(ctx context.Context, evt *events.DeleteChat) (IngestResult, error) {
	var res IngestResult
	if evt == nil || evt.JID.IsEmpty() {
		res.Skipped = true
		return res, nil
	}
	chatJID := evt.JID.ToNonAD().String()
	blocked, err := a.identity.IsBlocked(ctx, a.policy, []string{chatJID}, nil)
	if err != nil {
		return res, err
	}
	if blocked {
		res.Blocked = true
		_ = a.health.IncrementBlocked(ctx)
		return res, nil
	}

	ts := evt.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	evTSStr := ts.Format(time.RFC3339Nano)
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	payload, _ := json.Marshal(map[string]any{
		"delete_media":   evt.DeleteMedia,
		"from_full_sync": evt.FromFullSync,
	})
	dedupeKey := fmt.Sprintf("delete_chat|%s|%d", chatJID, ts.Unix())

	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	execRes, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO chat_events (chat_jid, event_kind, source, event_timestamp, received_at, payload_json, dedupe_key)
		VALUES (?, 'delete_chat', 'app_state', ?, ?, ?, ?)
	`, chatJID, evTSStr, nowStr, string(payload), dedupeKey)
	if err != nil {
		return res, err
	}
	aff, _ := execRes.RowsAffected()
	res.Duplicate = aff == 0

	// Mark existing messages up to the delete timestamp as deleted_for_me while preserving all rows.
	if _, err := tx.ExecContext(ctx, `
		UPDATE message_state
		SET deleted_for_me = 1,
			deleted_for_me_at = COALESCE(deleted_for_me_at, ?),
			last_observed_at = ?
		WHERE chat_jid = ?
		  AND (original_timestamp IS NULL OR julianday(original_timestamp) <= julianday(?))
	`, evTSStr, nowStr, chatJID, evTSStr); err != nil {
		return res, err
	}

	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

func insertMutationEventTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, kind, evTS, receivedAt, baseKey string, originalAvailable bool) (int64, bool, error) {
	if originalAvailable {
		var id int64
		err := tx.QueryRowContext(ctx, `
			SELECT event_id FROM message_events
			WHERE dedupe_key = ? AND event_kind = ? AND actor_jid = ? AND is_from_me = ? AND auth_pending = 0
		`, baseKey, kind, ev.ActorJID, ev.IsFromMe).Scan(&id)
		if err != sql.ErrNoRows {
			return id, false, err
		}
	}
	return insertMessageEventTx(ctx, tx, ev, kind, evTS, receivedAt, baseKey+mutationDedupeSuffix(ev))
}

func insertMessageEventTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, kind, evTSStr, nowStr, dedupeKey string) (int64, bool, error) {
	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO message_events (
			chat_jid, message_id, event_kind, source, source_stanza_id,
			actor_jid, is_from_me, event_timestamp, received_at,
			content_type, normalized_text, payload_json, dedupe_key, target_participant, target_from_me, target_from_actor
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.ChatJID, ev.MessageID, kind, ev.Source, ev.SourceStanzaID,
		ev.ActorJID, ev.IsFromMe, evTSStr, nowStr,
		ev.ContentType, ev.NormalizedText, ev.PayloadJSON(), dedupeKey, ev.TargetParticipant, ev.TargetFromMe, ev.TargetFromActor)
	if err != nil {
		return 0, false, fmt.Errorf("insert message_events: %w", err)
	}
	aff, _ := res.RowsAffected()
	if aff > 0 {
		id, err := res.LastInsertId()
		return id, true, err
	}
	var existingID int64
	err = tx.QueryRowContext(ctx, `SELECT event_id FROM message_events WHERE dedupe_key = ?`, dedupeKey).Scan(&existingID)
	return existingID, false, err
}

func upsertLegacyMessageTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTSStr string) error {
	var mediaType, filename, rawURL string
	var mediaKey, fileSHA, fileEncSHA []byte
	var fileLen uint64
	if len(ev.Media) > 0 {
		m := ev.Media[0]
		mediaType = m.MediaKind
		filename = m.OriginalFilename
		rawURL = m.URL
		mediaKey = m.MediaKey
		fileSHA = m.FileSHA256
		fileEncSHA = m.FileEncSHA256
		fileLen = min(m.FileLength, uint64(1<<63-1))
	}
	senderField := ev.SenderJID
	if parsed, err := types.ParseJID(ev.SenderJID); err == nil && parsed.Server == types.DefaultUserServer {
		// Preserve legacy convention for PN senders (user digits) while keeping full LID JIDs unambiguous.
		senderField = parsed.User
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO messages (
			id, chat_jid, sender, content, timestamp, is_from_me,
			media_type, filename, url, media_key, file_sha256, file_enc_sha256, file_length
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id, chat_jid) DO NOTHING
	`, ev.MessageID, ev.ChatJID, senderField, ev.NormalizedText, evTSStr, ev.IsFromMe,
		mediaType, filename, rawURL, mediaKey, fileSHA, fileEncSHA, fileLen)
	if err != nil {
		return fmt.Errorf("insert messages: %w", err)
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		// Narrowly targeted enrichment ONLY when previously empty; never overwrite existing content/sender/timestamp!
		_, err = tx.ExecContext(ctx, `
			UPDATE messages
			SET sender = COALESCE(NULLIF(sender, ''), ?),
				content = COALESCE(NULLIF(content, ''), ?),
				timestamp = COALESCE(timestamp, ?), is_from_me = COALESCE(is_from_me, ?),
				media_type = COALESCE(NULLIF(media_type, ''), ?),
				filename = COALESCE(NULLIF(filename, ''), ?),
				url = CASE WHEN COALESCE(url, '') = '' AND ? != '' THEN ? ELSE url END,
				media_key = CASE WHEN COALESCE(length(media_key), 0) = 0 AND ? IS NOT NULL THEN ? ELSE media_key END,
				file_sha256 = CASE WHEN COALESCE(length(file_sha256), 0) = 0 AND ? IS NOT NULL THEN ? ELSE file_sha256 END,
				file_enc_sha256 = CASE WHEN COALESCE(length(file_enc_sha256), 0) = 0 AND ? IS NOT NULL THEN ? ELSE file_enc_sha256 END,
				file_length = CASE WHEN COALESCE(file_length, 0) = 0 AND ? > 0 THEN ? ELSE file_length END
			WHERE id = ? AND chat_jid = ?
		`, senderField, ev.NormalizedText, evTSStr, ev.IsFromMe, mediaType, filename, rawURL, rawURL,
			mediaKey, mediaKey, fileSHA, fileSHA, fileEncSHA, fileEncSHA, fileLen, fileLen, ev.MessageID, ev.ChatJID)
		if err != nil {
			return fmt.Errorf("enrich messages metadata: %w", err)
		}
	}
	return nil
}

func (a *ArchiveStore) upsertMediaAttachmentsTx(ctx context.Context, tx *sql.Tx, eventID int64, ev *NormalizedEvent, nowStr string) (int, error) {
	if len(ev.Media) == 0 || eventID == 0 {
		return 0, nil
	}
	enqueued := 0
	var provisional bool
	if err := tx.QueryRowContext(ctx, "SELECT auth_pending FROM message_events WHERE event_id = ?", eventID).Scan(&provisional); err != nil {
		return 0, err
	}
	for _, m := range ev.Media {
		status := "pending"
		priority := 50
		if ev.Source == "history_sync" || provisional {
			status = "pending_historical"
			priority = 10
		} else if m.IsViewOnce || ev.Wrappers.IsViewOnce || ev.EphemeralExpirationSeconds > 0 {
			priority = 100
		}

		status = mediaEligibility(m, a.maxMediaBytes, status)
		// SQLite INTEGER is signed. Keep oversized lengths representable.
		length := min(m.FileLength, uint64(1<<63-1))

		res, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO media_attachments (
				event_id, chat_jid, message_id, ordinal,
				media_kind, mime_type, original_filename,
				direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
				is_view_once, is_ptt, is_animated,
				local_rel_path, actual_bytes, actual_sha256, detected_mime,
				status, priority, attempts, failure_code, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', '', ?, ?, 0, '', ?, ?)
		`, eventID, ev.ChatJID, ev.MessageID, m.Ordinal,
			m.MediaKind, m.MimeType, m.OriginalFilename,
			m.DirectPath, m.URL, m.MediaKey, m.FileSHA256, m.FileEncSHA256, length,
			m.IsViewOnce, m.IsPTT, m.IsAnimated,
			status, priority, nowStr, nowStr)
		if err != nil {
			return enqueued, fmt.Errorf("insert media_attachments: %w", err)
		}
		aff, _ := res.RowsAffected()
		if aff > 0 {
			if status == "pending" {
				enqueued++
			}
		} else {
			promoted, err := a.enrichAttachmentTx(ctx, tx, eventID, m, length, ev.Source == "live" && !provisional, priority, nowStr)
			if err != nil {
				return enqueued, err
			}
			if promoted {
				enqueued++
			}
		}
	}
	return enqueued, nil
}

func mediaEligibility(m NormalizedMedia, maxBytes int64, eligibleStatus string) string {
	if m.FileLength > uint64(maxBytes) {
		return "too_large"
	}
	_, pathErr := ResolveDownloadDirectPath(m.DirectPath, m.URL)
	if !m.HasDownloadCredentials() || pathErr != nil {
		return "missing_metadata"
	}
	return eligibleStatus
}

func (a *ArchiveStore) enrichAttachmentTx(ctx context.Context, tx *sql.Tx, eventID int64, m NormalizedMedia, length uint64, live bool, priority int, now string) (bool, error) {
	var stored NormalizedMedia
	var oldStatus string
	err := tx.QueryRowContext(ctx, `
		SELECT status, media_kind, direct_path, url, media_key, file_sha256, file_enc_sha256, max(file_length, 0)
		FROM media_attachments WHERE event_id = ? AND ordinal = ?
	`, eventID, m.Ordinal).Scan(&oldStatus, &stored.MediaKind, &stored.DirectPath, &stored.URL, &stored.MediaKey,
		&stored.FileSHA256, &stored.FileEncSHA256, &stored.FileLength)
	if err != nil || (oldStatus != "pending_historical" && oldStatus != "missing_metadata") {
		return false, err
	}
	if stored.MediaKind != m.MediaKind || (stored.FileLength > 0 && length > 0 && stored.FileLength != length) {
		return false, nil
	}
	for _, pair := range [][2][]byte{
		{stored.MediaKey, m.MediaKey}, {stored.FileSHA256, m.FileSHA256}, {stored.FileEncSHA256, m.FileEncSHA256},
	} {
		if len(pair[0]) == 32 && len(pair[1]) == 32 && !bytes.Equal(pair[0], pair[1]) {
			return false, nil
		}
	}
	updateBytes := func(field *[]byte, newValue []byte) {
		if len(*field) != 32 && len(newValue) == 32 {
			*field = newValue
		}
	}
	updateBytes(&stored.MediaKey, m.MediaKey)
	updateBytes(&stored.FileSHA256, m.FileSHA256)
	updateBytes(&stored.FileEncSHA256, m.FileEncSHA256)
	if stored.FileLength == 0 {
		stored.FileLength = length
	}
	if _, err := ResolveDownloadDirectPath(stored.DirectPath, stored.URL); err != nil || stored.DirectPath == "" {
		if direct, err := ResolveDownloadDirectPath(m.DirectPath, m.URL); err == nil {
			stored.DirectPath = direct
		}
	}
	if _, err := ValidateTrustedWhatsAppMediaURL(stored.URL); err != nil {
		if _, err := ValidateTrustedWhatsAppMediaURL(m.URL); err == nil {
			stored.URL = m.URL
		}
	}
	eligible := "pending_historical"
	if live {
		eligible = "pending"
	}
	status := mediaEligibility(stored, a.maxMediaBytes, eligible)
	_, err = tx.ExecContext(ctx, `
		UPDATE media_attachments SET direct_path = ?, url = ?, media_key = ?, file_sha256 = ?,
			file_enc_sha256 = ?, file_length = ?, status = ?, priority = max(priority, ?),
			mime_type = CASE WHEN mime_type = '' THEN ? ELSE mime_type END,
			original_filename = CASE WHEN original_filename = '' THEN ? ELSE original_filename END,
			failure_code = '', updated_at = ?
		WHERE event_id = ? AND ordinal = ?
	`, stored.DirectPath, stored.URL, stored.MediaKey, stored.FileSHA256, stored.FileEncSHA256,
		stored.FileLength, status, priority, m.MimeType, m.OriginalFilename, now, eventID, m.Ordinal)
	return status == "pending", err
}

func stableEditStanza(stanza, target string) string {
	if stanza == target {
		return ""
	}
	return stanza
}

func editMediaSignature(media []NormalizedMedia) string {
	parts := make([]string, 0, len(media))
	for _, m := range media {
		parts = append(parts, fmt.Sprintf("%d:%s", m.Ordinal, m.MediaKind))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func hashEditContent(ev *NormalizedEvent) string {
	sum := sha256.Sum256([]byte(ev.NormalizedText + "\x00" + editMediaSignature(ev.Media)))
	return hex.EncodeToString(sum[:])
}

// Match older dedupe formats and a copy that omitted its stanza ID. A known
// stanza identifies the revision even when its attachment credentials change.
func findOrInsertEditTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, evTS, now, key, stanza string, originalAvailable bool) (int64, bool, error) {
	var id int64
	// With no original, only combine observations with the same claimed actor
	// and target. An authenticated observation can match by revision alone.
	err := tx.QueryRowContext(ctx, `
			SELECT me.event_id FROM message_events me
			WHERE me.chat_jid = ? AND me.message_id = ? AND me.event_kind = 'edit' AND me.auth_pending = ?
			  AND (? OR (me.actor_jid = ? AND me.is_from_me = ? AND me.target_participant = ?
			       AND me.target_from_me IS ? AND me.target_from_actor = ?))
			  AND ((? != '' AND me.source_stanza_id = ?)
			       OR ((? = '' OR me.source_stanza_id IN ('', me.message_id))
			            AND julianday(me.event_timestamp) = julianday(?) AND me.normalized_text = ?
			            AND ? = COALESCE((SELECT group_concat(part) FROM (
			              SELECT printf('%d:%s', ordinal, media_kind) AS part
			              FROM media_attachments WHERE event_id = me.event_id ORDER BY part
			            )), '')))
			ORDER BY me.event_id LIMIT 1
		`, ev.ChatJID, ev.MessageID, !originalAvailable, originalAvailable, ev.ActorJID, ev.IsFromMe,
		ev.TargetParticipant, ev.TargetFromMe, ev.TargetFromActor, stanza, stanza, stanza, evTS, ev.NormalizedText,
		editMediaSignature(ev.Media)).Scan(&id)
	if err != sql.ErrNoRows {
		return id, false, err
	}
	if originalAvailable {
		return insertMessageEventTx(ctx, tx, ev, "edit", evTS, now, key)
	}
	return insertMutationEventTx(ctx, tx, ev, "edit", evTS, now, key, false)
}

func parseSQLiteTime(s string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable timestamp %q", s)
}

func nonEmptyStrings(vals ...string) []string {
	var out []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
