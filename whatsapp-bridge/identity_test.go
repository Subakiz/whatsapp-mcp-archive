package main

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

type mockLIDStore struct {
	pnToLID       map[string]types.JID
	lidToPN       map[string]types.JID
	wrongServerPN int
	wrongServerLD int
}

func (m *mockLIDStore) GetPNForLID(ctx context.Context, lid types.JID) (types.JID, error) {
	if lid.Server != types.HiddenUserServer {
		m.wrongServerLD++
	}
	return m.lidToPN[lid.ToNonAD().String()], nil
}

func (m *mockLIDStore) GetLIDForPN(ctx context.Context, pn types.JID) (types.JID, error) {
	if pn.Server != types.DefaultUserServer {
		m.wrongServerPN++
	}
	return m.pnToLID[pn.ToNonAD().String()], nil
}

type mockContactStore struct {
	contacts map[string]types.ContactInfo
}

func (m *mockContactStore) GetContact(ctx context.Context, user types.JID) (types.ContactInfo, error) {
	if c, ok := m.contacts[user.ToNonAD().String()]; ok {
		return c, nil
	}
	return types.ContactInfo{Found: false}, nil
}

func TestIdentityResolutionServerGuardAndUnresolvedLID(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "messages.db")
	db, err := OpenArchiveDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}

	pn := types.NewJID("628123450001", types.DefaultUserServer)
	lid := types.NewJID("9988776655", types.HiddenUserServer)
	unresolvedLID := types.NewJID("1122334455", types.HiddenUserServer)

	lids := &mockLIDStore{
		pnToLID: map[string]types.JID{pn.String(): lid},
		lidToPN: map[string]types.JID{lid.String(): pn},
	}
	contacts := &mockContactStore{
		contacts: map[string]types.ContactInfo{
			pn.String(): {Found: true, FullName: "Verified Alice", PushName: "Ali"},
		},
	}

	var mu sync.Mutex
	im := NewIdentityManager(db, &mu, lids, contacts)

	// Resolving verified LID returns verified PN and contact full name
	res, err := im.Resolve(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if res.PNJID != pn.String() || res.PhoneNumber != "628123450001" || res.DisplayName != "Verified Alice" {
		t.Fatalf("unexpected resolved verified LID: %+v", res)
	}
	if lids.wrongServerLD != 0 || lids.wrongServerPN != 0 {
		t.Fatalf("LIDStore called with wrong JID server: pn=%d lid=%d", lids.wrongServerPN, lids.wrongServerLD)
	}

	// Resolving unresolved LID MUST NOT masquerade as a phone number (AC-7)
	unres, err := im.Resolve(ctx, unresolvedLID)
	if err != nil {
		t.Fatal(err)
	}
	if unres.PhoneNumber != "" || unres.PNJID != "" || unres.DisplayName != "" {
		t.Fatalf("unresolved LID masqueraded as phone number: %+v", unres)
	}

	// Alias conflict handling: reassigning LID to new PN deactivates old active mapping cleanly
	newPN := types.NewJID("628123459999", types.DefaultUserServer)
	inserted, err := im.RecordAliasPair(ctx, newPN, lid, "sender_alt", time.Now().UTC())
	if err != nil || !inserted {
		t.Fatalf("RecordAliasPair conflict update failed: inserted=%v err=%v", inserted, err)
	}
	var activeCount, conflictCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM identity_aliases WHERE lid_jid = ? AND is_active = 1`, lid.String()).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM identity_aliases WHERE lid_jid = ? AND is_active = 0 AND conflict_state = 'lid_reassigned'`, lid.String()).Scan(&conflictCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 1 || conflictCount != 1 {
		t.Fatalf("expected 1 active & 1 conflict row, got active=%d conflict=%d", activeCount, conflictCount)
	}
}

func TestIdentityAliasBlocklistExpansionAndHistoryHarvest(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "messages.db")
	db, err := OpenArchiveDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := MigrateArchiveDB(ctx, db); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	im := NewIdentityManager(db, &mu, nil, nil)

	// Harvest from HistorySync mappings + conversation
	hs := &waHistorySync.HistorySync{
		PhoneNumberToLidMappings: []*waHistorySync.PhoneNumberToLIDMapping{
			{
				PnJID:  proto.String("6285550001@s.whatsapp.net"),
				LidJID: proto.String("44556677@lid"),
			},
		},
	}
	if err := im.HarvestHistorySyncMappings(ctx, hs); err != nil {
		t.Fatal(err)
	}
	conv := &waHistorySync.Conversation{
		ID:          proto.String("44556677@lid"),
		DisplayName: proto.String("Blocked Person Alias"),
	}
	if err := im.HarvestConversation(ctx, conv); err != nil {
		t.Fatal(err)
	}

	// Blocklist only lists the PN prefix — querying by LID MUST be blocked (AC-6)!
	polByPN := NewBlockPolicyFromEntries([]string{"6285550001"})
	if blocked, err := im.IsBlocked(ctx, polByPN, []string{"44556677@lid"}, nil); err != nil || !blocked {
		t.Fatalf("expected LID to be blocked via PN alias")
	}

	// Blocklist only lists name substring — querying by PN MUST be blocked via alias name!
	polByName := NewBlockPolicyFromEntries([]string{"blocked person"})
	if blocked, err := im.IsBlocked(ctx, polByName, []string{"6285550001@s.whatsapp.net"}, nil); err != nil || !blocked {
		t.Fatalf("expected PN to be blocked via alias name")
	}
}

func TestStaleAliasReplayAfterBothEndpointsWereReassigned(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestArchive(t, nil)
	record := func(pn, lid string, seconds int64, want bool) {
		t.Helper()
		active, err := a.identity.RecordAliasPairStrings(ctx, pn, lid, "sender_alt", time.Unix(seconds, 0))
		if err != nil || active != want {
			t.Fatalf("%s -> %s at %d: active=%t, %v", pn, lid, seconds, active, err)
		}
	}
	record("1@s.whatsapp.net", "10@lid", 1, true)
	record("1@s.whatsapp.net", "11@lid", 2, true)
	record("2@s.whatsapp.net", "11@lid", 3, true)
	record("1@s.whatsapp.net", "10@lid", 1, false)
	var active int
	if err := a.db.QueryRow("SELECT count(*) FROM identity_aliases WHERE is_active = 1").Scan(&active); err != nil || active != 1 {
		t.Fatalf("active=%d, %v", active, err)
	}
}

func TestBareSenderRequiresOneVerifiedIdentityAcrossNamespaces(t *testing.T) {
	for _, scenario := range []struct {
		name                     string
		archive, live, ambiguous bool
		want                     bool
	}{
		{name: "archive LID", archive: true, want: true},
		{name: "live LID only", live: true, want: true},
		{name: "archive ambiguous", archive: true, ambiguous: true},
		{name: "live and archive ambiguous", live: true, ambiguous: true},
		{name: "unresolved"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := context.Background()
			a, _ := newTestArchive(t, nil)
			pn, lid := types.NewJID("1", types.DefaultUserServer), types.NewJID("3", types.HiddenUserServer)
			observe := func(pn, lid types.JID) {
				t.Helper()
				if ok, err := a.identity.RecordAliasPair(ctx, pn, lid, "sender_alt", time.Unix(3, 0)); err != nil || !ok {
					t.Fatalf("record alias: %t, %v", ok, err)
				}
			}
			if scenario.archive {
				observe(pn, lid)
			}
			if scenario.live {
				a.identity.lids = &mockLIDStore{
					pnToLID: map[string]types.JID{pn.String(): lid},
					lidToPN: map[string]types.JID{lid.String(): pn},
				}
			}
			if scenario.ambiguous {
				observe(types.NewJID("3", types.DefaultUserServer), types.NewJID("4", types.HiddenUserServer))
			}
			aliases, err := a.identity.ExpandActiveAliasesForAuth(ctx, nil, "3")
			if err != nil {
				t.Fatal(err)
			}
			if scenario.want {
				if len(aliases) != 2 || aliases[0] != pn.String() || aliases[1] != lid.String() {
					t.Fatalf("wrong verified aliases: %v", aliases)
				}
			} else if len(aliases) != 0 {
				t.Fatalf("unexpected verified aliases: %v", aliases)
			}
			q := NewMediaQueue(MediaQueueOptions{DB: a.db, Identity: a.identity, Policy: a.policy})
			denial := q.ensureDenial(ctx, 0, "9@g.us", "3")
			if scenario.want && denial != nil || !scenario.want && (denial == nil || denial.FailureCode != "unverified_sender") {
				t.Fatalf("unexpected media denial: %+v", denial)
			}
		})
	}
}
