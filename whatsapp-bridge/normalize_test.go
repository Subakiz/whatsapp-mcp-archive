package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

type stubDecryptor struct {
	secretMsg *waE2E.Message
	secretErr error
	rxn       *waE2E.ReactionMessage
	rxnErr    error
	vote      *waE2E.PollVoteMessage
	voteErr   error
}

func (s *stubDecryptor) DecryptSecretEncryptedMessage(ctx context.Context, evt *events.Message) (*waE2E.Message, error) {
	return s.secretMsg, s.secretErr
}
func (s *stubDecryptor) DecryptReaction(ctx context.Context, evt *events.Message) (*waE2E.ReactionMessage, error) {
	return s.rxn, s.rxnErr
}
func (s *stubDecryptor) DecryptPollVote(ctx context.Context, evt *events.Message) (*waE2E.PollVoteMessage, error) {
	return s.vote, s.voteErr
}

func baseEvt(id string, raw *waE2E.Message) *events.Message {
	chat := types.NewJID("20002", types.GroupServer)
	sender := types.NewJID("10001", types.DefaultUserServer)
	return &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{
				Chat:    chat,
				Sender:  sender,
				IsGroup: true,
			},
			ID:        id,
			Timestamp: time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC),
		},
		RawMessage: raw,
		Message:    raw,
	}
}

func TestUnwrapBoundedDepthAndNestedWrappers(t *testing.T) {
	// Nested: DeviceSent -> Ephemeral -> ViewOnceV2Extension -> DocumentWithCaption -> ImageMessage
	key := bytes.Repeat([]byte{0x01}, 32)
	sha := bytes.Repeat([]byte{0x02}, 32)
	enc := bytes.Repeat([]byte{0x03}, 32)

	nested := &waE2E.Message{
		DeviceSentMessage: &waE2E.DeviceSentMessage{
			DestinationJID: proto.String("10001@s.whatsapp.net"),
			Message: &waE2E.Message{
				EphemeralMessage: &waE2E.FutureProofMessage{
					Message: &waE2E.Message{
						ViewOnceMessageV2Extension: &waE2E.FutureProofMessage{
							Message: &waE2E.Message{
								DocumentWithCaptionMessage: &waE2E.FutureProofMessage{
									Message: &waE2E.Message{
										ImageMessage: &waE2E.ImageMessage{
											Caption:       proto.String("secret caption"),
											DirectPath:    proto.String("/v/t62.7118-24/abc"),
											URL:           proto.String("https://mmg.whatsapp.net/v/t62.7118-24/abc"),
											Mimetype:      proto.String("image/jpeg"),
											MediaKey:      key,
											FileSHA256:    sha,
											FileEncSHA256: enc,
											FileLength:    proto.Uint64(4096),
											ContextInfo:   &waE2E.ContextInfo{Expiration: proto.Uint32(86400)},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	ev := NormalizeLiveMessage(context.Background(), baseEvt("m-nested", nested), nil)
	if ev.SkipArchive {
		t.Fatalf("expected nested image not skipped")
	}
	if ev.ContentType != "image" || ev.NormalizedText != "secret caption" {
		t.Fatalf("unexpected content: type=%q text=%q", ev.ContentType, ev.NormalizedText)
	}
	if !ev.Wrappers.IsDeviceSent || !ev.Wrappers.IsEphemeral || !ev.Wrappers.IsViewOnce || !ev.Wrappers.IsViewOnceV2Extension || !ev.Wrappers.IsDocumentWithCaption {
		t.Fatalf("missing wrapper flags: %+v", ev.Wrappers)
	}
	if ev.EphemeralExpirationSeconds != 86400 {
		t.Fatalf("expected expiration 86400, got %d", ev.EphemeralExpirationSeconds)
	}
	if len(ev.Media) != 1 || ev.Media[0].DirectPath != "/v/t62.7118-24/abc" || !ev.Media[0].IsViewOnce {
		t.Fatalf("unexpected media metadata: %+v", ev.Media)
	}

	// Exceeding maxUnwrapDepth (20 nested Ephemeral wrappers) must stop at 16 without infinite recursion
	deep := &waE2E.Message{Conversation: proto.String("deep")}
	for i := 0; i < 20; i++ {
		deep = &waE2E.Message{EphemeralMessage: &waE2E.FutureProofMessage{Message: deep}}
	}
	_, flags, _ := UnwrapMessage(deep)
	if flags.UnwrapDepth != maxUnwrapDepth || !flags.TruncatedDepth {
		t.Fatalf("expected depth=%d truncated=true, got %+v", maxUnwrapDepth, flags)
	}
}

func TestNormalizeProtocolMessageNilTypeTrapAndRevokeAndEdit(t *testing.T) {
	// Trap 1: ProtocolMessage with Type == nil must NOT be treated as REVOKE!
	nilTypePM := &waE2E.Message{
		ProtocolMessage: &waE2E.ProtocolMessage{
			Key: &waCommon.MessageKey{ID: proto.String("target-1")},
			// Type intentionally nil
		},
	}
	evNil := NormalizeLiveMessage(context.Background(), baseEvt("stanza-nil", nilTypePM), nil)
	if !evNil.SkipArchive {
		t.Fatalf("ProtocolMessage with nil Type must be skipped, got kind=%q", evNil.EventKind)
	}

	// Explicit REVOKE
	revokeType := waE2E.ProtocolMessage_REVOKE
	revMsg := &waE2E.Message{
		ProtocolMessage: &waE2E.ProtocolMessage{
			Type: &revokeType,
			Key: &waCommon.MessageKey{
				ID:        proto.String("orig-1"),
				RemoteJID: proto.String("20002@g.us"),
			},
		},
	}
	evRev := NormalizeLiveMessage(context.Background(), baseEvt("stanza-rev", revMsg), nil)
	if evRev.EventKind != "revoke" || evRev.MessageID != "orig-1" || evRev.RevokedKind != "sender_revoke" {
		t.Fatalf("unexpected revoke normalization: %+v", evRev)
	}

	// Explicit MESSAGE_EDIT
	editType := waE2E.ProtocolMessage_MESSAGE_EDIT
	editTS := time.Date(2026, 2, 1, 10, 5, 0, 0, time.UTC).UnixMilli()
	editMsg := &waE2E.Message{
		ProtocolMessage: &waE2E.ProtocolMessage{
			Type:        &editType,
			TimestampMS: proto.Int64(editTS),
			Key: &waCommon.MessageKey{
				ID:        proto.String("orig-1"),
				RemoteJID: proto.String("20002@g.us"),
			},
			EditedMessage: &waE2E.Message{
				Conversation: proto.String("edited text"),
			},
		},
	}
	evEdit := NormalizeLiveMessage(context.Background(), baseEvt("stanza-edit", editMsg), nil)
	if evEdit.EventKind != "edit" || evEdit.MessageID != "orig-1" || evEdit.SourceStanzaID != "stanza-edit" || evEdit.NormalizedText != "edited text" {
		t.Fatalf("unexpected edit normalization: %+v", evEdit)
	}
	if evEdit.EventTimestamp.UnixMilli() != editTS {
		t.Fatalf("expected edit timestamp %d, got %d", editTS, evEdit.EventTimestamp.UnixMilli())
	}
}

func TestNormalizeHistoryEditQuirkAndRevokeStubs(t *testing.T) {
	chatJID := types.NewJID("20002", types.GroupServer)
	editType := waE2E.ProtocolMessage_MESSAGE_EDIT
	rawEdit := &waE2E.Message{
		EditedMessage: &waE2E.FutureProofMessage{
			Message: &waE2E.Message{
				ProtocolMessage: &waE2E.ProtocolMessage{
					Type:        &editType,
					TimestampMS: proto.Int64(time.Date(2026, 2, 1, 11, 0, 0, 0, time.UTC).UnixMilli()),
					Key: &waCommon.MessageKey{
						ID:        proto.String("orig-hist-1"),
						RemoteJID: proto.String("20002@g.us"),
					},
					EditedMessage: &waE2E.Message{
						Conversation: proto.String("history edited version"),
					},
				},
			},
		},
	}
	webMsg := &waWeb.WebMessageInfo{
		Key: &waCommon.MessageKey{
			ID:          proto.String("edit-stanza-99"),
			RemoteJID:   proto.String("20002@g.us"),
			Participant: proto.String("10001@s.whatsapp.net"),
		},
		MessageTimestamp: proto.Uint64(uint64(time.Date(2026, 2, 1, 11, 0, 0, 0, time.UTC).Unix())),
		Message:          rawEdit,
	}
	// Simulate whatsmeow ParseWebMessage rewrite quirk where parsedEvt.Info.ID & parsedEvt.Message were rewritten!
	parsedEvt := &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{
				Chat:    chatJID,
				Sender:  types.NewJID("10001", types.DefaultUserServer),
				IsGroup: true,
			},
			ID:        "orig-hist-1",
			Timestamp: time.Date(2026, 2, 1, 11, 0, 0, 0, time.UTC),
		},
		RawMessage:   rawEdit,
		Message:      &waE2E.Message{Conversation: proto.String("history edited version")},
		SourceWebMsg: webMsg,
	}

	ev := NormalizeHistoryWebMessage(context.Background(), chatJID, webMsg, parsedEvt, nil)
	if ev.EventKind != "edit" || ev.MessageID != "orig-hist-1" || ev.SourceStanzaID != "edit-stanza-99" || ev.NormalizedText != "history edited version" {
		t.Fatalf("history edit quirk not handled properly: %+v", ev)
	}

	// History REVOKE stub with nil Message
	stubRev := waWeb.WebMessageInfo_REVOKE
	revWeb := &waWeb.WebMessageInfo{
		Key: &waCommon.MessageKey{
			ID:        proto.String("revoked-hist-2"),
			RemoteJID: proto.String("20002@g.us"),
		},
		MessageTimestamp: proto.Uint64(uint64(time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC).Unix())),
		MessageStubType:  &stubRev,
	}
	evStub := NormalizeHistoryWebMessage(context.Background(), chatJID, revWeb, nil, nil)
	if evStub.EventKind != "revoke" || evStub.MessageID != "revoked-hist-2" || evStub.RevokedKind != "history_revoke" {
		t.Fatalf("history revoke stub not preserved: %+v", evStub)
	}

	// History ADMIN_REVOKE stub
	stubAdmin := waWeb.WebMessageInfo_ADMIN_REVOKE
	adminWeb := &waWeb.WebMessageInfo{
		Key: &waCommon.MessageKey{
			ID:        proto.String("revoked-hist-3"),
			RemoteJID: proto.String("20002@g.us"),
		},
		MessageTimestamp:      proto.Uint64(uint64(time.Date(2026, 2, 1, 12, 5, 0, 0, time.UTC).Unix())),
		MessageStubType:       &stubAdmin,
		MessageStubParameters: []string{"99999@s.whatsapp.net"},
	}
	evAdmin := NormalizeHistoryWebMessage(context.Background(), chatJID, adminWeb, nil, nil)
	if evAdmin.EventKind != "admin_revoke" || evAdmin.RevokedKind != "admin_revoke" || evAdmin.ActorJID != "99999@s.whatsapp.net" {
		t.Fatalf("history admin_revoke stub not preserved: %+v", evAdmin)
	}
}

func TestNormalizeAllContentTypesAndSecretEncrypted(t *testing.T) {
	ctx := context.Background()

	// Sticker (LottieSticker wrapper)
	st := NormalizeLiveMessage(ctx, baseEvt("m-st", &waE2E.Message{
		LottieStickerMessage: &waE2E.FutureProofMessage{
			Message: &waE2E.Message{
				StickerMessage: &waE2E.StickerMessage{
					Mimetype:   proto.String("image/webp"),
					IsAnimated: proto.Bool(true),
					DirectPath: proto.String("/v/sticker"),
				},
			},
		},
	}), nil)
	if st.ContentType != "sticker" || !st.Wrappers.IsLottieSticker || len(st.Media) != 1 || !st.Media[0].IsAnimated {
		t.Fatalf("sticker failed: %+v", st)
	}

	// Voice note (PTT)
	ptt := NormalizeLiveMessage(ctx, baseEvt("m-ptt", &waE2E.Message{
		AudioMessage: &waE2E.AudioMessage{
			PTT:        proto.Bool(true),
			Mimetype:   proto.String("audio/ogg; codecs=opus"),
			DirectPath: proto.String("/v/ptt"),
		},
	}), nil)
	if ptt.ContentType != "ptt" || len(ptt.Media) != 1 || !ptt.Media[0].IsPTT {
		t.Fatalf("ptt failed: %+v", ptt)
	}

	// Location + LiveLocation
	loc := NormalizeLiveMessage(ctx, baseEvt("m-loc", &waE2E.Message{
		LocationMessage: &waE2E.LocationMessage{
			DegreesLatitude:  proto.Float64(-6.2),
			DegreesLongitude: proto.Float64(106.8),
			Name:             proto.String("Jakarta"),
		},
	}), nil)
	if loc.ContentType != "location" || !strings.Contains(loc.NormalizedText, "Jakarta") {
		t.Fatalf("location failed: %+v", loc)
	}

	// Contact + ContactsArray
	ct := NormalizeLiveMessage(ctx, baseEvt("m-ct", &waE2E.Message{
		ContactsArrayMessage: &waE2E.ContactsArrayMessage{
			DisplayName: proto.String("Team"),
			Contacts: []*waE2E.ContactMessage{
				{DisplayName: proto.String("Alice"), Vcard: proto.String("BEGIN:VCARD\nEND:VCARD")},
				{DisplayName: proto.String("Bob"), Vcard: proto.String("BEGIN:VCARD\nEND:VCARD")},
			},
		},
	}), nil)
	if ct.ContentType != "contacts" || !strings.Contains(ct.NormalizedText, "2") {
		t.Fatalf("contacts array failed: %+v", ct)
	}

	// Poll V4 (FutureProofMessage wrapper!) and V3
	pollV4 := NormalizeLiveMessage(ctx, baseEvt("m-poll4", &waE2E.Message{
		PollCreationMessageV4: &waE2E.FutureProofMessage{
			Message: &waE2E.Message{
				PollCreationMessageV3: &waE2E.PollCreationMessage{
					Name: proto.String("Lunch?"),
					Options: []*waE2E.PollCreationMessage_Option{
						{OptionName: proto.String("Ramen")},
						{OptionName: proto.String("Sushi")},
					},
				},
			},
		},
	}), nil)
	if pollV4.ContentType != "poll" || !strings.Contains(pollV4.NormalizedText, "Ramen") || !strings.Contains(pollV4.NormalizedText, "Sushi") {
		t.Fatalf("poll V4 failed: %+v", pollV4)
	}

	// Reaction
	rxn := NormalizeLiveMessage(ctx, baseEvt("m-rxn", &waE2E.Message{
		ReactionMessage: &waE2E.ReactionMessage{
			Key:  &waCommon.MessageKey{ID: proto.String("orig-9")},
			Text: proto.String("👍"),
		},
	}), nil)
	if rxn.EventKind != "reaction" || rxn.ContentType != "reaction" || rxn.Payload["emoji"] != "👍" {
		t.Fatalf("reaction failed: %+v", rxn)
	}

	// SecretEncryptedMessage_MESSAGE_EDIT — decrypted success & failure fallback
	encEditType := waE2E.SecretEncryptedMessage_MESSAGE_EDIT
	semRaw := &waE2E.Message{
		SecretEncryptedMessage: &waE2E.SecretEncryptedMessage{
			SecretEncType:    &encEditType,
			TargetMessageKey: &waCommon.MessageKey{ID: proto.String("orig-sec-1"), RemoteJID: proto.String("20002@g.us")},
		},
	}
	okDec := &stubDecryptor{
		secretMsg: &waE2E.Message{Conversation: proto.String("decrypted secret edit")},
	}
	evSecOK := NormalizeLiveMessage(ctx, baseEvt("stanza-sec-ok", semRaw), okDec)
	if evSecOK.EventKind != "edit" || evSecOK.MessageID != "orig-sec-1" || evSecOK.NormalizedText != "decrypted secret edit" {
		t.Fatalf("secret edit decrypt failed: %+v", evSecOK)
	}

	failDec := &stubDecryptor{secretErr: errors.New("missing key")}
	evSecFail := NormalizeLiveMessage(ctx, baseEvt("stanza-sec-fail", semRaw), failDec)
	if evSecFail.EventKind != "unavailable" || evSecFail.UnavailableType != "secret_encrypted" {
		t.Fatalf("secret edit decrypt failure should record unavailable: %+v", evSecFail)
	}
}
