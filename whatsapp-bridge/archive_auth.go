package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"

	"go.mau.fi/whatsmeow/types"
)

func (a *ArchiveStore) sameIdentityTx(ctx context.Context, tx *sql.Tx, expected, actual string) (bool, error) {
	aliases, err := a.identity.ExpandActiveAliasesForAuth(ctx, tx, expected)
	return slices.Contains(aliases, actual), err
}

func (a *ArchiveStore) validateTargetChat(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent) (bool, error) {
	if ev.TargetRemoteJID == "" || ev.TargetRemoteJID == ev.ChatJID {
		return true, nil
	}
	if ev.IsGroup {
		return false, nil
	}
	matches, err := a.sameIdentityTx(ctx, tx, ev.ChatJID, ev.TargetRemoteJID)
	if matches || err != nil || !ev.TargetFromActor || ev.IsFromMe {
		return matches, err
	}
	// An incoming DM protocol key may name the recipient's JID as its chat.
	peer, err := a.sameIdentityTx(ctx, tx, ev.ChatJID, ev.ActorJID)
	if !peer || err != nil {
		return false, err
	}
	return slices.Contains(ev.LocalAccountJIDs, ev.TargetRemoteJID), nil
}

func (a *ArchiveStore) authorizeMutationTx(ctx context.Context, tx *sql.Tx, ev *NormalizedEvent, sender string, fromMe, originalAvailable bool) (IngestResult, error) {
	reject := func(reason string) (IngestResult, error) {
		return IngestResult{Rejected: true, RejectReason: reason}, nil
	}
	admin := ev.EventKind == "admin_revoke"
	actor, err := parseNonADJID(ev.ActorJID)
	unknownHistoryAdmin := admin && ev.Source == "history_sync" && ev.ActorJID == "" && ev.Payload["stub_type"] == "ADMIN_REVOKE"
	if !unknownHistoryAdmin && (err != nil || actor.User == "" || (actor.Server != types.DefaultUserServer && actor.Server != types.HiddenUserServer)) {
		return reject("missing_mutation_actor")
	}
	if admin && !ev.IsGroup {
		return reject("admin_revoke_outside_group")
	}
	if !originalAvailable {
		return IngestResult{}, nil
	}
	if ev.TargetFromMe != nil && !ev.TargetFromActor && *ev.TargetFromMe != fromMe {
		return reject("target_direction_mismatch")
	}
	if ev.TargetParticipant != "" {
		ok, err := a.sameIdentityTx(ctx, tx, sender, ev.TargetParticipant)
		if err != nil {
			return IngestResult{}, err
		}
		if !ok {
			return reject("target_participant_mismatch")
		}
	}
	if unknownHistoryAdmin {
		return IngestResult{}, nil
	}
	ok, err := a.sameIdentityTx(ctx, tx, sender, ev.ActorJID)
	if err != nil {
		return IngestResult{}, err
	}
	if ev.TargetFromActor && ev.TargetFromMe != nil && *ev.TargetFromMe != ok {
		return reject("target_direction_mismatch")
	}
	// Normalization only emits admin revokes from server-marked stanzas or history stubs.
	if admin {
		return IngestResult{}, nil
	}
	if ev.IsFromMe != fromMe {
		return reject("mutation_direction_mismatch")
	}
	if !ok {
		if ev.EventKind == "edit" {
			return reject("edit_author_mismatch")
		}
		return reject("revoke_author_mismatch")
	}
	return IngestResult{}, nil
}

func mutationDedupeSuffix(ev *NormalizedEvent) string {
	return fmt.Sprintf("|%s|%s|%s|%t|%t|%s", ev.ActorJID, ev.TargetParticipant, ev.TargetRemoteJID, ev.IsFromMe, ev.TargetFromActor, targetDirection(ev.TargetFromMe))
}

func targetDirection(fromMe *bool) string {
	if fromMe == nil {
		return ""
	}
	return fmt.Sprint(*fromMe)
}

func markProvisionalTx(ctx context.Context, tx *sql.Tx, eventID int64) error {
	_, err := tx.ExecContext(ctx, "UPDATE message_events SET auth_pending = 1 WHERE event_id = ?", eventID)
	return err
}

func (a *ArchiveStore) reconcileProvisionalTx(ctx context.Context, tx *sql.Tx, original *NormalizedEvent) (int, error) {
	return a.reconcileMutationsTx(ctx, tx, original, true)
}

func (a *ArchiveStore) reconcileMutationsTx(ctx context.Context, tx *sql.Tx, original *NormalizedEvent, pendingOnly bool) (int, error) {
	type mutation struct {
		ev        NormalizedEvent
		id        int64
		timestamp string
	}
	query := `
		SELECT event_id, event_kind, source, actor_jid, is_from_me, event_timestamp, target_participant, target_from_me, target_from_actor,
			payload_json
		FROM message_events WHERE chat_jid = ? AND message_id = ? AND event_kind IN ('edit', 'revoke', 'admin_revoke')
	`
	if pendingOnly {
		query += ` AND auth_pending = 1`
	}
	query += ` ORDER BY julianday(event_timestamp), event_id`
	rows, err := tx.QueryContext(ctx, query, original.ChatJID, original.MessageID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var provisional []mutation
	for rows.Next() {
		var m mutation
		m.ev.IsGroup = original.IsGroup
		var payload string
		if err := rows.Scan(&m.id, &m.ev.EventKind, &m.ev.Source, &m.ev.ActorJID, &m.ev.IsFromMe, &m.timestamp,
			&m.ev.TargetParticipant, &m.ev.TargetFromMe, &m.ev.TargetFromActor, &payload); err != nil {
			return 0, err
		}
		if m.ev.EventKind == "admin_revoke" && m.ev.ActorJID == "" && m.ev.Source == "history_sync" {
			if err := json.Unmarshal([]byte(payload), &m.ev.Payload); err != nil {
				return 0, err
			}
		}
		provisional = append(provisional, m)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	enqueued := 0
	for _, m := range provisional {
		res, err := a.authorizeMutationTx(ctx, tx, &m.ev, original.SenderJID, original.IsFromMe, true)
		if err != nil {
			return 0, err
		}
		if res.Rejected {
			if _, err := tx.ExecContext(ctx, "DELETE FROM media_attachments WHERE event_id = ?", m.id); err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM message_events WHERE event_id = ?", m.id); err != nil {
				return 0, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, "UPDATE message_events SET auth_pending = 0 WHERE event_id = ?", m.id); err != nil {
			return 0, err
		}
		if m.ev.EventKind == "edit" {
			_, err = tx.ExecContext(ctx, `
				UPDATE message_state SET is_edited = 1, edit_count = edit_count + 1, last_edit_timestamp = ?,
					current_revision_event_id = ?,
					current_content = (SELECT normalized_text FROM message_events WHERE event_id = ?),
					current_media_type = COALESCE((SELECT media_kind FROM media_attachments WHERE event_id = ? ORDER BY ordinal LIMIT 1), current_media_type)
				WHERE chat_jid = ? AND message_id = ?
			`, m.timestamp, m.id, m.id, m.id, original.ChatJID, original.MessageID)
			if err != nil {
				return 0, err
			}
			if m.ev.Source == "live" {
				result, err := tx.ExecContext(ctx, "UPDATE media_attachments SET status = 'pending' WHERE event_id = ? AND status = 'pending_historical'", m.id)
				if err != nil {
					return 0, err
				}
				count, err := result.RowsAffected()
				if err != nil {
					return 0, err
				}
				enqueued += int(count)
			}
		} else {
			kind := "sender_revoke"
			if m.ev.EventKind == "admin_revoke" {
				kind = "admin_revoke"
			} else if m.ev.Source == "history_sync" {
				kind = "history_revoke"
			}
			_, err = tx.ExecContext(ctx, `
				UPDATE message_state SET availability = 'revoked', is_revoked = 1,
					revoked_by = CASE
						WHEN ? = 'admin_revoke' AND (revoked_kind != 'admin_revoke' OR ? != '') THEN ?
						WHEN revoked_kind != 'admin_revoke' AND revoked_by = '' THEN ?
						ELSE revoked_by END,
					revoked_kind = ?,
					revoked_timestamp = COALESCE(revoked_timestamp, ?)
				WHERE chat_jid = ? AND message_id = ? AND (revoked_kind != 'admin_revoke' OR ? = 'admin_revoke')
			`, kind, m.ev.ActorJID, m.ev.ActorJID, m.ev.ActorJID, kind, m.timestamp, original.ChatJID, original.MessageID, kind)
			if err != nil {
				return 0, err
			}
		}
	}
	return enqueued, nil
}
