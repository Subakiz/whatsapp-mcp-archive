package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

const (
	NameConfidenceContactFull      = 100
	NameConfidenceGroupSubject     = 90
	NameConfidenceContactFirst     = 80
	NameConfidenceBusinessName     = 70
	NameConfidenceConversationName = 60
	NameConfidencePushName         = 40
	NameConfidenceLegacyChatName   = 30
	NameConfidenceFallback         = 10
)

// LIDResolver matches whatsmeow store.LIDStore for PN <-> LID lookups.
type LIDResolver interface {
	GetPNForLID(ctx context.Context, lid types.JID) (types.JID, error)
	GetLIDForPN(ctx context.Context, pn types.JID) (types.JID, error)
}

// ContactResolver matches whatsmeow store.ContactStore for local contact lookups.
type ContactResolver interface {
	GetContact(ctx context.Context, user types.JID) (types.ContactInfo, error)
}

// ResolvedIdentity captures verified aliases and display name metadata for a JID.
type ResolvedIdentity struct {
	InputJID    string
	PNJID       string // Empty for unresolved LIDs, groups, newsletters, etc.
	LIDJID      string
	PhoneNumber string // Verified PN user digits ONLY (never populated from an unresolved LID!)
	DisplayName string
	NameSource  string
	Confidence  int
	AllJIDs     []string
	AllNames    []string
}

// IdentityManager resolves and persists PN/LID aliases and name confidence records.
type IdentityManager struct {
	db       *sql.DB
	writeMu  *sync.Mutex
	lids     LIDResolver
	contacts ContactResolver
}

// NewIdentityManager creates an IdentityManager backed by the archive SQLite DB
// and optional whatsmeow LID/Contact stores.
func NewIdentityManager(db *sql.DB, writeMu *sync.Mutex, lids LIDResolver, contacts ContactResolver) *IdentityManager {
	if writeMu == nil {
		writeMu = &sync.Mutex{}
	}
	return &IdentityManager{
		db:       db,
		writeMu:  writeMu,
		lids:     lids,
		contacts: contacts,
	}
}

// RecordAliasPair validates that first and second form a genuine PN (@s.whatsapp.net)
// and LID (@lid) pair and persists them in identity_aliases with conflict tracking.
func (im *IdentityManager) RecordAliasPair(ctx context.Context, first, second types.JID, source string, observedAt time.Time) (bool, error) {
	pn, lid, ok := classifyPNLIDPair(first, second)
	if !ok {
		return false, nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}
	if source == "" {
		source = "unknown"
	}

	im.writeMu.Lock()
	defer im.writeMu.Unlock()

	return recordAliasPairSQL(ctx, im.db, pn.String(), lid.String(), source, observedAt)
}

// RecordAliasPairStrings parses string JIDs and persists them if they form a valid PN/LID pair.
func (im *IdentityManager) RecordAliasPairStrings(ctx context.Context, firstRaw, secondRaw, source string, observedAt time.Time) (bool, error) {
	first, err1 := parseNonADJID(firstRaw)
	second, err2 := parseNonADJID(secondRaw)
	if err1 != nil || err2 != nil {
		return false, nil
	}
	return im.RecordAliasPair(ctx, first, second, source, observedAt)
}

func classifyPNLIDPair(a, b types.JID) (pn, lid types.JID, ok bool) {
	a = a.ToNonAD()
	b = b.ToNonAD()
	if a.IsEmpty() || b.IsEmpty() || a.User == "" || b.User == "" {
		return types.EmptyJID, types.EmptyJID, false
	}
	if a.Server == types.DefaultUserServer && b.Server == types.HiddenUserServer {
		return a, b, true
	}
	if a.Server == types.HiddenUserServer && b.Server == types.DefaultUserServer {
		return b, a, true
	}
	return types.EmptyJID, types.EmptyJID, false
}

func parseNonADJID(raw string) (types.JID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return types.EmptyJID, fmt.Errorf("empty jid")
	}
	j, err := types.ParseJID(raw)
	if err != nil {
		return types.EmptyJID, err
	}
	return j.ToNonAD(), nil
}

func recordAliasPairSQL(ctx context.Context, db *sql.DB, pnJID, lidJID, source string, observedAt time.Time) (bool, error) {
	ts := observedAt.UTC().Format(time.RFC3339Nano)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Fast path: exact active pair already exists.
	var existingID int64
	var previousUpdate string
	err = tx.QueryRowContext(ctx, `
		SELECT alias_id, updated_at FROM identity_aliases
		WHERE pn_jid = ? AND lid_jid = ? AND is_active = 1
		LIMIT 1
	`, pnJID, lidJID).Scan(&existingID, &previousUpdate)
	if err == nil {
		if source == "history_mapping" || source == "conversation" || source == "lid_store" {
			return false, nil
		}
		previous, err := parseSQLiteTime(previousUpdate)
		if err != nil || !observedAt.After(previous) {
			return false, err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE identity_aliases SET updated_at = ? WHERE alias_id = ?
		`, ts, existingID)
		if err != nil {
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return false, nil
	}
	if err != sql.ErrNoRows {
		return false, err
	}

	conflicts, err := tx.QueryContext(ctx, `
		SELECT updated_at FROM identity_aliases
		WHERE pn_jid = ? OR lid_jid = ?
	`, pnJID, lidJID)
	if err != nil {
		return false, err
	}
	defer conflicts.Close()
	undatedSource := source == "history_mapping" || source == "conversation" || source == "lid_store"
	stale := false
	for conflicts.Next() {
		var updatedAt string
		if err := conflicts.Scan(&updatedAt); err != nil {
			return false, err
		}
		updated, err := parseSQLiteTime(updatedAt)
		if err != nil {
			return false, err
		}
		stale = stale || undatedSource || !observedAt.After(updated)
	}
	if err := conflicts.Err(); err != nil {
		return false, err
	}
	if stale {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO identity_aliases (pn_jid, lid_jid, source, observed_at, updated_at, is_active, conflict_state)
			SELECT ?, ?, ?, ?, ?, 0, 'stale_observation'
			WHERE NOT EXISTS (SELECT 1 FROM identity_aliases WHERE pn_jid = ? AND lid_jid = ?)
		`, pnJID, lidJID, source, ts, ts, pnJID, lidJID)
		if err != nil {
			return false, err
		}
		return false, tx.Commit()
	}

	// Deactivate any conflicting active PN or LID rows before activating new pair.
	if _, err := tx.ExecContext(ctx, `
		UPDATE identity_aliases
		SET is_active = 0, conflict_state = 'pn_reassigned', updated_at = ?
		WHERE pn_jid = ? AND is_active = 1 AND lid_jid != ?
	`, ts, pnJID, lidJID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE identity_aliases
		SET is_active = 0, conflict_state = 'lid_reassigned', updated_at = ?
		WHERE lid_jid = ? AND is_active = 1 AND pn_jid != ?
	`, ts, lidJID, pnJID); err != nil {
		return false, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO identity_aliases (pn_jid, lid_jid, source, observed_at, updated_at, is_active, conflict_state)
		VALUES (?, ?, ?, ?, ?, 1, 'none')
	`, pnJID, lidJID, source, ts, ts); err != nil {
		return false, err
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RecordName stores a name observation for a JID with its source and confidence.
func (im *IdentityManager) RecordName(ctx context.Context, jidStr, source, name string, confidence int, updatedAt time.Time) error {
	name = strings.TrimSpace(name)
	jidStr = normalizeJIDString(jidStr)
	if jidStr == "" || name == "" {
		return nil
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	} else {
		updatedAt = updatedAt.UTC()
	}

	im.writeMu.Lock()
	defer im.writeMu.Unlock()

	_, err := im.db.ExecContext(ctx, `
		INSERT INTO identity_names (jid, source, name, confidence, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(jid, source) DO UPDATE SET
			name = excluded.name,
			confidence = excluded.confidence,
			updated_at = excluded.updated_at
	`, jidStr, source, name, confidence, updatedAt.Format(time.RFC3339Nano))
	return err
}

// HarvestMessageInfo extracts PN/LID aliases and push names from a live/parsed MessageInfo.
func (im *IdentityManager) HarvestMessageInfo(ctx context.Context, info types.MessageInfo) error {
	now := info.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !info.Sender.IsEmpty() && !info.SenderAlt.IsEmpty() {
		if _, err := im.RecordAliasPair(ctx, info.Sender, info.SenderAlt, "sender_alt", now); err != nil {
			return err
		}
	}
	if !info.IsGroup && !info.Chat.IsEmpty() && !info.RecipientAlt.IsEmpty() {
		if _, err := im.RecordAliasPair(ctx, info.Chat, info.RecipientAlt, "recipient_alt", now); err != nil {
			return err
		}
	}
	if !info.Sender.IsEmpty() && strings.TrimSpace(info.PushName) != "" {
		if err := im.RecordName(ctx, info.Sender.ToNonAD().String(), "push_name", info.PushName, NameConfidencePushName, now); err != nil {
			return err
		}
	}
	return nil
}

// HarvestHistorySyncMappings extracts PN/LID mappings and pushnames from a HistorySync blob.
func (im *IdentityManager) HarvestHistorySyncMappings(ctx context.Context, data *waHistorySync.HistorySync) error {
	if data == nil {
		return nil
	}
	now := time.Now().UTC()
	for _, m := range data.GetPhoneNumberToLidMappings() {
		if m == nil {
			continue
		}
		if _, err := im.RecordAliasPairStrings(ctx, m.GetPnJID(), m.GetLidJID(), "history_mapping", now); err != nil {
			return err
		}
	}
	for _, p := range data.GetPushnames() {
		if p == nil || p.GetID() == "" || strings.TrimSpace(p.GetPushname()) == "" {
			continue
		}
		if err := im.RecordName(ctx, p.GetID(), "push_name", p.GetPushname(), NameConfidencePushName, now); err != nil {
			return err
		}
	}
	return nil
}

// HarvestConversation extracts PN/LID aliases and conversation names from a HistorySync Conversation.
func (im *IdentityManager) HarvestConversation(ctx context.Context, conv *waHistorySync.Conversation) error {
	if conv == nil {
		return nil
	}
	now := time.Now().UTC()
	convID := conv.GetID()
	pnStr := conv.GetPnJID()
	lidStr := conv.GetLidJID()

	if pnStr != "" && lidStr != "" {
		if _, err := im.RecordAliasPairStrings(ctx, pnStr, lidStr, "conversation", now); err != nil {
			return err
		}
	}
	if convID != "" && pnStr != "" && convID != pnStr {
		if _, err := im.RecordAliasPairStrings(ctx, convID, pnStr, "conversation", now); err != nil {
			return err
		}
	}
	if convID != "" && lidStr != "" && convID != lidStr {
		if _, err := im.RecordAliasPairStrings(ctx, convID, lidStr, "conversation", now); err != nil {
			return err
		}
	}

	name := strings.TrimSpace(conv.GetDisplayName())
	if name == "" {
		name = strings.TrimSpace(conv.GetName())
	}
	if name != "" && convID != "" {
		conf := NameConfidenceConversationName
		src := "conversation_name"
		if strings.HasSuffix(convID, "@g.us") {
			conf = NameConfidenceGroupSubject
			src = "group_subject"
		}
		if err := im.RecordName(ctx, convID, src, name, conf, now); err != nil {
			return err
		}
	}
	return nil
}

// HandleContactEvent updates identity_aliases and identity_names from *events.Contact.
func (im *IdentityManager) HandleContactEvent(ctx context.Context, evt *events.Contact) error {
	if evt == nil || evt.Action == nil {
		return nil
	}
	ts := evt.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	jidStr := evt.JID.ToNonAD().String()
	if pn := evt.Action.GetPnJID(); pn != "" {
		_, _ = im.RecordAliasPairStrings(ctx, jidStr, pn, "contact_action", ts)
	}
	if lid := evt.Action.GetLidJID(); lid != "" {
		_, _ = im.RecordAliasPairStrings(ctx, jidStr, lid, "contact_action", ts)
	}
	if evt.Action.GetPnJID() != "" && evt.Action.GetLidJID() != "" {
		_, _ = im.RecordAliasPairStrings(ctx, evt.Action.GetPnJID(), evt.Action.GetLidJID(), "contact_action", ts)
	}
	if fn := strings.TrimSpace(evt.Action.GetFullName()); fn != "" {
		if err := im.RecordName(ctx, jidStr, "contact_full", fn, NameConfidenceContactFull, ts); err != nil {
			return err
		}
	}
	if first := strings.TrimSpace(evt.Action.GetFirstName()); first != "" {
		if err := im.RecordName(ctx, jidStr, "contact_first", first, NameConfidenceContactFirst, ts); err != nil {
			return err
		}
	}
	return nil
}

// HandlePushNameEvent updates identity_aliases and identity_names from *events.PushName.
func (im *IdentityManager) HandlePushNameEvent(ctx context.Context, evt *events.PushName) error {
	if evt == nil {
		return nil
	}
	now := time.Now().UTC()
	if !evt.JID.IsEmpty() && !evt.JIDAlt.IsEmpty() {
		_, _ = im.RecordAliasPair(ctx, evt.JID, evt.JIDAlt, "push_name_event", now)
	}
	if strings.TrimSpace(evt.NewPushName) != "" && !evt.JID.IsEmpty() {
		return im.RecordName(ctx, evt.JID.ToNonAD().String(), "push_name", evt.NewPushName, NameConfidencePushName, now)
	}
	return nil
}

// HandleBusinessNameEvent updates identity_names from *events.BusinessName.
func (im *IdentityManager) HandleBusinessNameEvent(ctx context.Context, evt *events.BusinessName) error {
	if evt == nil || evt.JID.IsEmpty() || strings.TrimSpace(evt.NewBusinessName) == "" {
		return nil
	}
	return im.RecordName(ctx, evt.JID.ToNonAD().String(), "business_name", evt.NewBusinessName, NameConfidenceBusinessName, time.Now().UTC())
}

// HandleGroupInfoEvent updates group subject and sender aliases from *events.GroupInfo.
func (im *IdentityManager) HandleGroupInfoEvent(ctx context.Context, evt *events.GroupInfo) error {
	if evt == nil {
		return nil
	}
	ts := evt.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	if evt.Sender != nil && evt.SenderPN != nil {
		_, _ = im.RecordAliasPair(ctx, *evt.Sender, *evt.SenderPN, "group_info", ts)
	}
	if evt.Name != nil && strings.TrimSpace(evt.Name.Name) != "" && !evt.JID.IsEmpty() {
		return im.RecordName(ctx, evt.JID.ToNonAD().String(), "group_subject", evt.Name.Name, NameConfidenceGroupSubject, ts)
	}
	return nil
}

// Resolve inspects the local archive alias tables AND whatsmeow's LIDStore/Contacts
// (calling GetPNForLID ONLY for @lid and GetLIDForPN ONLY for @s.whatsapp.net).
// Unresolved LIDs NEVER populate PhoneNumber or masquerade as phone numbers.
func (im *IdentityManager) Resolve(ctx context.Context, jid types.JID) (*ResolvedIdentity, error) {
	jid = jid.ToNonAD()
	res := &ResolvedIdentity{
		InputJID: jid.String(),
	}
	if jid.IsEmpty() {
		return res, nil
	}

	now := time.Now().UTC()
	switch jid.Server {
	case types.DefaultUserServer:
		res.PNJID = jid.String()
		res.PhoneNumber = jid.User
		// 1. Check archive DB for active LID alias
		if lid, err := im.lookupActiveLID(ctx, res.PNJID); err == nil && lid != "" {
			res.LIDJID = lid
		}
		// 2. Query LIDStore ONLY for PN server
		if im.lids != nil {
			if lidJID, err := im.lids.GetLIDForPN(ctx, jid); err == nil && !lidJID.IsEmpty() && lidJID.Server == types.HiddenUserServer {
				lidNonAD := lidJID.ToNonAD()
				res.LIDJID = lidNonAD.String()
				_, _ = im.RecordAliasPair(ctx, jid, lidNonAD, "lid_store", now)
			}
		}

	case types.HiddenUserServer:
		res.LIDJID = jid.String()
		// 1. Check archive DB for active PN alias
		if pn, err := im.lookupActivePN(ctx, res.LIDJID); err == nil && pn != "" {
			res.PNJID = pn
			if parsed, err := types.ParseJID(pn); err == nil && parsed.Server == types.DefaultUserServer {
				res.PhoneNumber = parsed.User
			}
		}
		// 2. Query LIDStore ONLY for LID server
		if im.lids != nil {
			if pnJID, err := im.lids.GetPNForLID(ctx, jid); err == nil && !pnJID.IsEmpty() && pnJID.Server == types.DefaultUserServer {
				pnNonAD := pnJID.ToNonAD()
				res.PNJID = pnNonAD.String()
				res.PhoneNumber = pnNonAD.User
				_, _ = im.RecordAliasPair(ctx, pnNonAD, jid, "lid_store", now)
			}
		}
	}

	// Build deduplicated JID list for contact/name/blocklist lookup.
	seen := map[string]struct{}{}
	addJID := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			res.AllJIDs = append(res.AllJIDs, s)
		}
	}
	addJID(res.InputJID)
	addJID(res.PNJID)
	addJID(res.LIDJID)

	// Harvest local whatsmeow ContactStore names across all verified aliases.
	if im.contacts != nil {
		for _, candStr := range res.AllJIDs {
			candJID, err := types.ParseJID(candStr)
			if err != nil {
				continue
			}
			ci, err := im.contacts.GetContact(ctx, candJID)
			if err != nil || !ci.Found {
				continue
			}
			if strings.TrimSpace(ci.FullName) != "" {
				_ = im.RecordName(ctx, candStr, "contact_full", ci.FullName, NameConfidenceContactFull, now)
			}
			if strings.TrimSpace(ci.FirstName) != "" {
				_ = im.RecordName(ctx, candStr, "contact_first", ci.FirstName, NameConfidenceContactFirst, now)
			}
			if strings.TrimSpace(ci.BusinessName) != "" {
				_ = im.RecordName(ctx, candStr, "business_name", ci.BusinessName, NameConfidenceBusinessName, now)
			}
			if strings.TrimSpace(ci.PushName) != "" {
				_ = im.RecordName(ctx, candStr, "push_name", ci.PushName, NameConfidencePushName, now)
			}
		}
	}

	// Collect all stored names across verified aliases, ordered by highest confidence.
	names, bestName, bestSource, bestConf, err := im.collectNames(ctx, res.AllJIDs)
	if err != nil {
		return res, err
	}
	res.AllNames = names
	if bestName != "" {
		res.DisplayName = bestName
		res.NameSource = bestSource
		res.Confidence = bestConf
	} else {
		// Safe fallback: never label an unresolved LID as a phone number.
		switch jid.Server {
		case types.GroupServer:
			res.DisplayName = fmt.Sprintf("Group %s", jid.User)
		case types.HiddenUserServer:
			res.DisplayName = ""
		default:
			res.DisplayName = jid.User
		}
		res.NameSource = "fallback"
		res.Confidence = NameConfidenceFallback
	}

	return res, nil
}

func (im *IdentityManager) lookupActiveLID(ctx context.Context, pnJID string) (string, error) {
	var lid string
	err := im.db.QueryRowContext(ctx, `
		SELECT lid_jid FROM identity_aliases WHERE pn_jid = ? AND is_active = 1 LIMIT 1
	`, pnJID).Scan(&lid)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return lid, err
}

func (im *IdentityManager) lookupActivePN(ctx context.Context, lidJID string) (string, error) {
	var pn string
	err := im.db.QueryRowContext(ctx, `
		SELECT pn_jid FROM identity_aliases WHERE lid_jid = ? AND is_active = 1 LIMIT 1
	`, lidJID).Scan(&pn)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return pn, err
}

func (im *IdentityManager) collectNames(ctx context.Context, jids []string) (all []string, bestName, bestSource string, bestConf int, err error) {
	if len(jids) == 0 {
		return nil, "", "", 0, nil
	}
	placeholders := strings.Repeat("?,", len(jids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(jids))
	for i, j := range jids {
		args[i] = j
	}
	query := fmt.Sprintf(`
		SELECT name, source, confidence
		FROM identity_names
		WHERE jid IN (%s)
		ORDER BY confidence DESC, updated_at DESC
	`, placeholders)
	rows, err := im.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", "", 0, err
	}
	defer rows.Close()

	seen := map[string]struct{}{}
	for rows.Next() {
		var name, source string
		var conf int
		if err := rows.Scan(&name, &source, &conf); err != nil {
			return nil, "", "", 0, err
		}
		if bestName == "" && name != "" {
			bestName = name
			bestSource = source
			bestConf = conf
		}
		lower := strings.ToLower(name)
		if _, ok := seen[lower]; !ok && name != "" {
			seen[lower] = struct{}{}
			all = append(all, name)
		}
	}
	return all, bestName, bestSource, bestConf, rows.Err()
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ExpandAliasesForBlocklist follows active and historical associations for conservative denial.
func (im *IdentityManager) ExpandAliasesForBlocklist(ctx context.Context, rawJIDs ...string) ([]string, error) {
	seen := map[string]bool{}
	var expanded []string
	add := func(raw string) {
		jid := normalizeJIDString(raw)
		if jid != "" && !seen[jid] {
			seen[jid] = true
			expanded = append(expanded, jid)
		}
	}
	for _, raw := range rawJIDs {
		add(raw)
	}
	for i := 0; i < len(expanded); i++ {
		raw := expanded[i]
		jid, _ := types.ParseJID(raw)
		var alias types.JID
		var err error
		if im.lids != nil {
			switch {
			case jid.Server == types.DefaultUserServer:
				alias, err = im.lids.GetLIDForPN(ctx, jid)
			case jid.Server == types.HiddenUserServer:
				alias, err = im.lids.GetPNForLID(ctx, jid)
			case bareSenderDigits(raw):
				barePN := types.NewJID(raw, types.DefaultUserServer)
				bareLID := types.NewJID(raw, types.HiddenUserServer)
				lidForPN, lErr := im.lids.GetLIDForPN(ctx, barePN)
				if lErr != nil {
					return nil, lErr
				}
				if _, _, ok := classifyPNLIDPair(barePN, lidForPN); ok {
					add(barePN.String())
					add(lidForPN.String())
				}
				pnForLID, pErr := im.lids.GetPNForLID(ctx, bareLID)
				if pErr != nil {
					return nil, pErr
				}
				if _, _, ok := classifyPNLIDPair(pnForLID, bareLID); ok {
					add(pnForLID.String())
					add(bareLID.String())
				}
			}
		}
		if err != nil {
			return nil, err
		}
		if _, _, ok := classifyPNLIDPair(jid, alias); ok {
			add(alias.String())
		}
		if jid.Server != types.DefaultUserServer && jid.Server != types.HiddenUserServer && !bareSenderDigits(raw) {
			continue
		}
		pn, lid := raw, raw
		if bareSenderDigits(raw) {
			// A legacy value could represent either server. Expand only recorded associations.
			pn, lid = raw+"@"+types.DefaultUserServer, raw+"@"+types.HiddenUserServer
		}
		rows, err := im.db.QueryContext(ctx, `
			SELECT pn_jid, lid_jid FROM identity_aliases WHERE pn_jid = ? OR lid_jid = ?
		`, pn, lid)
		if err != nil {
			return nil, err
		}
		err = collectAliasRows(rows, add)
		if err != nil {
			return nil, err
		}
	}
	return expanded, nil
}

func bareSenderDigits(raw string) bool {
	return raw != "" && strings.Trim(raw, "0123456789") == ""
}

// ExpandActiveAliasesForAuth returns no aliases for an unresolved or ambiguous bare sender.
func (im *IdentityManager) ExpandActiveAliasesForAuth(ctx context.Context, tx *sql.Tx, raw string) ([]string, error) {
	var q sqlQuerier = im.db
	if tx != nil {
		q = tx
	}
	if bareSenderDigits(raw) {
		return im.verifiedBareAliases(ctx, q, raw)
	}
	jid, err := parseNonADJID(raw)
	if err != nil || jid.User == "" || (jid.Server != types.DefaultUserServer && jid.Server != types.HiddenUserServer) {
		return nil, nil
	}
	raw = jid.String()
	aliases := []string{raw}
	rows, err := q.QueryContext(ctx, `
		SELECT pn_jid, lid_jid FROM identity_aliases
		WHERE is_active = 1 AND conflict_state = 'none' AND (pn_jid = ? OR lid_jid = ?)
	`, raw, raw)
	if err != nil {
		return nil, err
	}
	err = collectAliasRows(rows, func(alias string) {
		other, err := parseNonADJID(alias)
		if _, _, ok := classifyPNLIDPair(jid, other); err == nil && ok {
			aliases = append(aliases, alias)
		}
	})
	return aliases, err
}

func (im *IdentityManager) verifiedBareAliases(ctx context.Context, q sqlQuerier, bare string) ([]string, error) {
	type pair struct{ pn, lid string }
	inputPN := types.NewJID(bare, types.DefaultUserServer)
	inputLID := types.NewJID(bare, types.HiddenUserServer)
	pairs := map[pair]struct{}{}
	rows, err := q.QueryContext(ctx, `
		SELECT pn_jid, lid_jid FROM identity_aliases
		WHERE is_active = 1 AND conflict_state = 'none' AND (pn_jid = ? OR lid_jid = ?)
	`, inputPN.String(), inputLID.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.pn, &p.lid); err != nil {
			rows.Close()
			return nil, err
		}
		pairs[p] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if im.lids != nil {
		lid, err := im.lids.GetLIDForPN(ctx, inputPN)
		if err != nil {
			return nil, err
		}
		pn, err := im.lids.GetPNForLID(ctx, inputLID)
		if err != nil {
			return nil, err
		}
		for _, candidate := range [][2]types.JID{{inputPN, lid}, {pn, inputLID}} {
			pn, lid, valid := classifyPNLIDPair(candidate[0], candidate[1])
			if !valid {
				continue
			}
			// An undated store mapping cannot activate an archived superseded identity.
			conflicts, err := q.QueryContext(ctx, `
				SELECT 1 FROM identity_aliases WHERE
				(is_active = 1 AND ((pn_jid = ? AND lid_jid != ?) OR (lid_jid = ? AND pn_jid != ?)))
				OR (is_active = 0 AND pn_jid = ? AND lid_jid = ? AND NOT EXISTS (
					SELECT 1 FROM identity_aliases WHERE is_active = 1 AND pn_jid = ? AND lid_jid = ?
				)) LIMIT 1
			`, pn.String(), lid.String(), lid.String(), pn.String(), pn.String(), lid.String(), pn.String(), lid.String())
			if err != nil {
				return nil, err
			}
			conflict := conflicts.Next()
			err = conflicts.Err()
			conflicts.Close()
			if err != nil {
				return nil, err
			}
			if conflict {
				return nil, nil
			}
			pairs[pair{pn.String(), lid.String()}] = struct{}{}
		}
	}
	if len(pairs) == 1 {
		for p := range pairs {
			return []string{p.pn, p.lid}, nil
		}
	}
	return nil, nil
}

func collectAliasRows(rows *sql.Rows, add func(string)) error {
	defer rows.Close()
	for rows.Next() {
		var pn, lid string
		if err := rows.Scan(&pn, &lid); err != nil {
			return err
		}
		add(pn)
		add(lid)
	}
	return rows.Err()
}

// IsBlocked separates explicit policy denials from transient lookup or policy errors.
func (im *IdentityManager) IsBlocked(ctx context.Context, policy *BlockPolicy, jids []string, extraNames []string) (bool, error) {
	if blocked, err := policy.reloadAndCheck(jids, extraNames); blocked || err != nil {
		return blocked, err
	}
	if im == nil || im.db == nil {
		return false, nil
	}
	expanded, err := im.ExpandAliasesForBlocklist(ctx, jids...)
	if err != nil {
		return false, err
	}
	if blocked, err := policy.reloadAndCheck(expanded, extraNames); blocked || err != nil {
		return blocked, err
	}
	names, _, _, _, err := im.collectNames(ctx, expanded)
	if err != nil {
		return false, err
	}
	if im.contacts != nil {
		for _, raw := range expanded {
			jid, err := parseNonADJID(raw)
			if err != nil || (jid.Server != types.DefaultUserServer && jid.Server != types.HiddenUserServer) {
				continue
			}
			contact, err := im.contacts.GetContact(ctx, jid)
			if err != nil {
				return false, err
			}
			if contact.Found {
				names = append(names, contact.FullName, contact.FirstName, contact.BusinessName, contact.PushName)
			}
		}
	}
	return policy.reloadAndCheck(expanded, append(names, extraNames...))
}
