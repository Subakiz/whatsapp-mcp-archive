package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

const (
	maxUnwrapDepth      = 16
	maxPayloadJSONBytes = 16 * 1024
	maxVCardSummaryLen  = 2048
)

// SecretDecryptor abstracts whatsmeow decryption helpers for secret-encrypted
// edits, encrypted reactions, and poll votes so normalization is unit-testable.
type SecretDecryptor interface {
	DecryptSecretEncryptedMessage(ctx context.Context, evt *events.Message) (*waE2E.Message, error)
	DecryptReaction(ctx context.Context, evt *events.Message) (*waE2E.ReactionMessage, error)
	DecryptPollVote(ctx context.Context, evt *events.Message) (*waE2E.PollVoteMessage, error)
}

// WrapperFlags records every wrapper layer traversed during recursive unwrapping.
type WrapperFlags struct {
	IsDeviceSent          bool `json:"is_device_sent,omitempty"`
	IsEphemeral           bool `json:"is_ephemeral,omitempty"`
	IsViewOnce            bool `json:"is_view_once,omitempty"`
	IsViewOnceV2          bool `json:"is_view_once_v2,omitempty"`
	IsViewOnceV2Extension bool `json:"is_view_once_v2_ext,omitempty"`
	IsDocumentWithCaption bool `json:"is_document_with_caption,omitempty"`
	IsEditedWrapper       bool `json:"is_edited_wrapper,omitempty"`
	IsLottieSticker       bool `json:"is_lottie_sticker,omitempty"`
	IsBotInvoke           bool `json:"is_bot_invoke,omitempty"`
	UnwrapDepth           int  `json:"unwrap_depth,omitempty"`
	TruncatedDepth        bool `json:"truncated_depth,omitempty"`
}

func (w WrapperFlags) JSON() string {
	b, err := json.Marshal(w)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// NormalizedMedia holds full attachment download metadata extracted from a message.
type NormalizedMedia struct {
	Ordinal          int
	MediaKind        string // image, video, ptv, audio, ptt, document, sticker
	MimeType         string
	OriginalFilename string
	DirectPath       string
	URL              string
	MediaKey         []byte
	FileSHA256       []byte
	FileEncSHA256    []byte
	FileLength       uint64
	IsViewOnce       bool
	IsPTT            bool
	IsAnimated       bool
}

// HasDownloadCredentials reports whether the minimum metadata needed for
// whatsmeow decryption/download is present.
func (m NormalizedMedia) HasDownloadCredentials() bool {
	if m.DirectPath == "" && m.URL == "" {
		return false
	}
	if len(m.MediaKey) != 32 || len(m.FileSHA256) != 32 || len(m.FileEncSHA256) != 32 {
		return false
	}
	return true
}

// NormalizedEvent is the single canonical representation emitted by both live
// *events.Message and *events.HistorySync pipelines before policy/archive commit.
type NormalizedEvent struct {
	Source         string // "live", "history_sync"
	EventKind      string // "original", "edit", "revoke", "admin_revoke", "reaction", "poll_vote", "unavailable"
	RevokedKind    string // "", "sender_revoke", "admin_revoke", "history_revoke"
	ChatJID        string
	MessageID      string // Target message ID for edits/revokes; own ID for originals
	SourceStanzaID string // Envelope stanza ID
	SenderJID      string
	SenderAltJID   string
	RecipientAlt   string
	ActorJID       string
	PushName       string
	IsFromMe       bool
	IsGroup        bool

	// TargetKey validation fields for revokes/edits
	TargetRemoteJID   string
	TargetParticipant string
	TargetFromMe      *bool
	TargetFromActor   bool // Protocol keys express ownership from the sender's perspective.
	LocalAccountJIDs  []string

	EventTimestamp time.Time
	ContentType    string // text, image, video, ptv, audio, ptt, document, sticker, location, live_location, contact, contacts, poll, reaction, poll_vote, protocol, unavailable, unknown
	NormalizedText string
	Payload        map[string]any
	Media          []NormalizedMedia
	Wrappers       WrapperFlags

	EphemeralExpirationSeconds uint32
	UnavailableType            string
	UnavailableReason          string
	SkipArchive                bool // True for empty protocol/system noise that carries no user content or state change
}

// PayloadJSON returns bounded deterministic JSON for storage in message_events.payload_json.
func (e *NormalizedEvent) PayloadJSON() string {
	if len(e.Payload) == 0 {
		return "{}"
	}
	b, err := json.Marshal(e.Payload)
	if err != nil {
		return "{}"
	}
	if len(b) <= maxPayloadJSONBytes {
		return string(b)
	}
	truncated := map[string]any{
		"truncated": true,
		"kind":      e.ContentType,
	}
	tb, _ := json.Marshal(truncated)
	return string(tb)
}

// UnwrapMessage recursively unwraps WhatsApp container messages up to maxUnwrapDepth (16).
// It never mutates the input protobuf and returns the innermost message plus accumulated flags.
func UnwrapMessage(raw *waE2E.Message) (*waE2E.Message, WrapperFlags, string) {
	var flags WrapperFlags
	var destJID string
	cur := raw
	for depth := 0; depth < maxUnwrapDepth && cur != nil; depth++ {
		var next *waE2E.Message
		switch {
		case cur.GetDeviceSentMessage().GetMessage() != nil:
			flags.IsDeviceSent = true
			if destJID == "" {
				destJID = cur.GetDeviceSentMessage().GetDestinationJID()
			}
			next = cur.GetDeviceSentMessage().GetMessage()
		case cur.GetBotInvokeMessage().GetMessage() != nil:
			flags.IsBotInvoke = true
			next = cur.GetBotInvokeMessage().GetMessage()
		case cur.GetEphemeralMessage().GetMessage() != nil:
			flags.IsEphemeral = true
			next = cur.GetEphemeralMessage().GetMessage()
		case cur.GetViewOnceMessage().GetMessage() != nil:
			flags.IsViewOnce = true
			next = cur.GetViewOnceMessage().GetMessage()
		case cur.GetViewOnceMessageV2().GetMessage() != nil:
			flags.IsViewOnce = true
			flags.IsViewOnceV2 = true
			next = cur.GetViewOnceMessageV2().GetMessage()
		case cur.GetViewOnceMessageV2Extension().GetMessage() != nil:
			flags.IsViewOnce = true
			flags.IsViewOnceV2 = true
			flags.IsViewOnceV2Extension = true
			next = cur.GetViewOnceMessageV2Extension().GetMessage()
		case cur.GetDocumentWithCaptionMessage().GetMessage() != nil:
			flags.IsDocumentWithCaption = true
			next = cur.GetDocumentWithCaptionMessage().GetMessage()
		case cur.GetEditedMessage().GetMessage() != nil:
			flags.IsEditedWrapper = true
			next = cur.GetEditedMessage().GetMessage()
		case cur.GetLottieStickerMessage().GetMessage() != nil:
			flags.IsLottieSticker = true
			next = cur.GetLottieStickerMessage().GetMessage()
		case cur.GetPollCreationMessageV4().GetMessage() != nil:
			next = cur.GetPollCreationMessageV4().GetMessage()
		}
		if next == nil {
			break
		}
		cur = next
		flags.UnwrapDepth = depth + 1
		if flags.UnwrapDepth == maxUnwrapDepth {
			if hasAnyWrapper(cur) {
				flags.TruncatedDepth = true
			}
		}
	}
	return cur, flags, destJID
}

func hasAnyWrapper(m *waE2E.Message) bool {
	if m == nil {
		return false
	}
	return m.GetDeviceSentMessage().GetMessage() != nil ||
		m.GetBotInvokeMessage().GetMessage() != nil ||
		m.GetEphemeralMessage().GetMessage() != nil ||
		m.GetViewOnceMessage().GetMessage() != nil ||
		m.GetViewOnceMessageV2().GetMessage() != nil ||
		m.GetViewOnceMessageV2Extension().GetMessage() != nil ||
		m.GetDocumentWithCaptionMessage().GetMessage() != nil ||
		m.GetEditedMessage().GetMessage() != nil ||
		m.GetLottieStickerMessage().GetMessage() != nil ||
		m.GetPollCreationMessageV4().GetMessage() != nil
}

// NormalizeLiveMessage normalizes a real-time *events.Message into a NormalizedEvent.
func NormalizeLiveMessage(ctx context.Context, evt *events.Message, decryptor SecretDecryptor) *NormalizedEvent {
	return normalizeEventMessage(ctx, evt, decryptor, "live", "")
}

// NormalizeHistoryWebMessage normalizes a history sync WebMessageInfo safely.
// It inspects stub types (REVOKE / ADMIN_REVOKE) and RawMessage + original web key
// BEFORE relying on whatsmeow's ParseWebMessage rewrite of history edits.
func NormalizeHistoryWebMessage(
	ctx context.Context,
	chatJID types.JID,
	webMsg *waWeb.WebMessageInfo,
	parsedEvt *events.Message,
	decryptor SecretDecryptor,
) *NormalizedEvent {
	if webMsg == nil {
		return &NormalizedEvent{SkipArchive: true}
	}
	origKey := webMsg.GetKey()
	origStanzaID := origKey.GetID()
	chatStr := chatJID.ToNonAD().String()
	if chatStr == "" && origKey != nil {
		chatStr = origKey.GetRemoteJID()
	}

	ts := time.Unix(0, 0).UTC()
	if rawTS := webMsg.GetMessageTimestamp(); rawTS != 0 {
		ts = time.Unix(int64(rawTS), 0).UTC()
	} else if parsedEvt != nil && !parsedEvt.Info.Timestamp.IsZero() {
		ts = parsedEvt.Info.Timestamp.UTC()
	}

	// 1. Check history revocation stubs first (even when webMsg.Message is nil).
	switch webMsg.GetMessageStubType() {
	case waWeb.WebMessageInfo_REVOKE, waWeb.WebMessageInfo_ADMIN_REVOKE:
		if origStanzaID == "" || chatStr == "" {
			return &NormalizedEvent{SkipArchive: true}
		}
		evKind := "revoke"
		revKind := "history_revoke"
		actor := ""
		if parsedEvt != nil && !parsedEvt.Info.Sender.IsEmpty() {
			actor = parsedEvt.Info.Sender.ToNonAD().String()
		} else if p := webMsg.GetParticipant(); p != "" {
			actor = normalizeJIDString(p)
		} else if origKey.GetParticipant() != "" {
			actor = normalizeJIDString(origKey.GetParticipant())
		}
		if webMsg.GetMessageStubType() == waWeb.WebMessageInfo_ADMIN_REVOKE {
			evKind = "admin_revoke"
			revKind = "admin_revoke"
			actor = "" // The key participant identifies the target, not the administrator.
			if params := webMsg.GetMessageStubParameters(); len(params) > 0 && params[0] != "" {
				actor = normalizeJIDString(params[0])
			}
		}
		fromMe := origKey.GetFromMe()
		if actor == "" && evKind == "revoke" && !fromMe && chatJID.Server != types.GroupServer {
			actor = chatStr
		}
		return &NormalizedEvent{
			Source:            "history_sync",
			EventKind:         evKind,
			RevokedKind:       revKind,
			ChatJID:           chatStr,
			MessageID:         origStanzaID,
			SourceStanzaID:    origStanzaID,
			SenderJID:         actor,
			ActorJID:          actor,
			IsFromMe:          fromMe,
			IsGroup:           chatJID.Server == types.GroupServer || strings.HasSuffix(chatStr, "@g.us"),
			TargetRemoteJID:   origKey.GetRemoteJID(),
			TargetParticipant: origKey.GetParticipant(),
			TargetFromMe:      origKey.FromMe,
			EventTimestamp:    ts,
			ContentType:       "protocol",
			Payload: map[string]any{
				"stub_type": webMsg.GetMessageStubType().String(),
			},
		}
	}

	// 2. If ParseWebMessage succeeded, run unified normalization while explicitly
	// passing origStanzaID and ensuring RawMessage (unmodified) is inspected first.
	if parsedEvt != nil {
		if parsedEvt.Info.Timestamp.IsZero() {
			parsedEvt.Info.Timestamp = ts
		}
		if parsedEvt.RawMessage == nil {
			parsedEvt.RawMessage = webMsg.GetMessage()
		}
		return normalizeEventMessage(ctx, parsedEvt, decryptor, "history_sync", origStanzaID)
	}

	// 3. Fallback when ParseWebMessage returned an error (e.g. missing sender on stub/own msg).
	if webMsg.GetMessage() == nil || origStanzaID == "" || chatStr == "" {
		return &NormalizedEvent{SkipArchive: true}
	}
	synth := &events.Message{
		RawMessage:   webMsg.GetMessage(),
		Message:      webMsg.GetMessage(),
		SourceWebMsg: webMsg,
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{
				Chat:     chatJID,
				IsFromMe: origKey.GetFromMe(),
				IsGroup:  chatJID.Server == types.GroupServer,
			},
			ID:        origStanzaID,
			PushName:  webMsg.GetPushName(),
			Timestamp: ts,
		},
	}
	if p := webMsg.GetParticipant(); p != "" {
		if pj, err := types.ParseJID(p); err == nil {
			synth.Info.Sender = pj
		}
	} else if origKey.GetParticipant() != "" {
		if pj, err := types.ParseJID(origKey.GetParticipant()); err == nil {
			synth.Info.Sender = pj
		}
	} else if !origKey.GetFromMe() {
		synth.Info.Sender = chatJID
	}
	return normalizeEventMessage(ctx, synth, decryptor, "history_sync", origStanzaID)
}

func normalizeEventMessage(
	ctx context.Context,
	evt *events.Message,
	decryptor SecretDecryptor,
	source string,
	overrideStanzaID string,
) *NormalizedEvent {
	if evt == nil {
		return &NormalizedEvent{SkipArchive: true}
	}

	chatJID := evt.Info.Chat.ToNonAD().String()
	senderJID := evt.Info.Sender.ToNonAD().String()
	senderAlt := evt.Info.SenderAlt.ToNonAD().String()
	recipientAlt := evt.Info.RecipientAlt.ToNonAD().String()
	stanzaID := evt.Info.ID
	if overrideStanzaID != "" {
		stanzaID = overrideStanzaID
	}
	ts := evt.Info.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	out := &NormalizedEvent{
		Source:         source,
		EventKind:      "original",
		ChatJID:        chatJID,
		MessageID:      stanzaID,
		SourceStanzaID: stanzaID,
		SenderJID:      senderJID,
		SenderAltJID:   senderAlt,
		RecipientAlt:   recipientAlt,
		ActorJID:       senderJID,
		PushName:       strings.TrimSpace(evt.Info.PushName),
		IsFromMe:       evt.Info.IsFromMe,
		IsGroup:        evt.Info.IsGroup || evt.Info.Chat.Server == types.GroupServer,
		EventTimestamp: ts,
		Payload:        map[string]any{},
	}

	raw := evt.RawMessage
	if raw == nil {
		raw = evt.Message
	}
	if raw == nil {
		out.SkipArchive = true
		return out
	}

	inner, flags, _ := UnwrapMessage(raw)
	// Preserve any wrapper flags already identified by whatsmeow.
	if evt.IsEphemeral {
		flags.IsEphemeral = true
	}
	if evt.IsViewOnce {
		flags.IsViewOnce = true
	}
	if evt.IsViewOnceV2 {
		flags.IsViewOnce = true
		flags.IsViewOnceV2 = true
	}
	if evt.IsViewOnceV2Extension {
		flags.IsViewOnce = true
		flags.IsViewOnceV2 = true
		flags.IsViewOnceV2Extension = true
	}
	if evt.IsDocumentWithCaption {
		flags.IsDocumentWithCaption = true
	}
	if evt.IsLottieSticker {
		flags.IsLottieSticker = true
	}
	if evt.IsBotInvoke {
		flags.IsBotInvoke = true
	}
	if evt.IsEdit {
		flags.IsEditedWrapper = true
	}
	out.Wrappers = flags

	if inner == nil {
		out.SkipArchive = true
		return out
	}

	// 1. ProtocolMessage: handle REVOKE and MESSAGE_EDIT safely (Trap 1: guard nil Type!).
	if pm := inner.GetProtocolMessage(); pm != nil {
		return normalizeProtocolMessage(out, evt, pm)
	}

	// 2. SecretEncryptedMessage: decrypt via whatsmeow if possible, else honest unavailable state.
	if sem := inner.GetSecretEncryptedMessage(); sem != nil {
		return normalizeSecretEncryptedMessage(ctx, out, evt, sem, decryptor)
	}

	// 3. Encrypted reaction (community announcement groups)
	if er := inner.GetEncReactionMessage(); er != nil {
		if decryptor != nil {
			// Ensure evt.Message points to unwrapped message containing EncReactionMessage.
			decEvt := *evt
			decEvt.Message = inner
			if rxn, err := decryptor.DecryptReaction(ctx, &decEvt); err == nil && rxn != nil {
				extractReaction(out, rxn)
				return out
			}
		}
		targetKey := er.GetTargetMessageKey()
		out.EventKind = "unavailable"
		out.ContentType = "reaction"
		out.UnavailableType = "encrypted_reaction"
		out.UnavailableReason = "decrypt_failed"
		if targetKey != nil && targetKey.GetID() != "" {
			out.Payload["target_message_id"] = targetKey.GetID()
		}
		return out
	}

	// 4. PollUpdateMessage (encrypted vote)
	if pu := inner.GetPollUpdateMessage(); pu != nil {
		targetKey := pu.GetPollCreationMessageKey()
		out.EventKind = "poll_vote"
		out.ContentType = "poll_vote"
		if targetKey != nil && targetKey.GetID() != "" {
			out.Payload["target_message_id"] = targetKey.GetID()
		}
		if decryptor != nil {
			decEvt := *evt
			decEvt.Message = inner
			if vote, err := decryptor.DecryptPollVote(ctx, &decEvt); err == nil && vote != nil {
				hashes := make([]string, 0, len(vote.GetSelectedOptions()))
				for _, opt := range vote.GetSelectedOptions() {
					hashes = append(hashes, hex.EncodeToString(opt))
				}
				out.Payload["selected_option_hashes"] = hashes
				out.NormalizedText = fmt.Sprintf("[poll vote: %d option(s)]", len(hashes))
				return out
			}
		}
		out.Payload["decrypted"] = false
		out.NormalizedText = "[poll vote: encrypted]"
		return out
	}

	// 5. Ordinary user content (text, media, location, contact, poll, reaction).
	extractContent(out, inner)
	return out
}

func normalizeProtocolMessage(out *NormalizedEvent, evt *events.Message, pm *waE2E.ProtocolMessage) *NormalizedEvent {
	// Trap 1: ProtocolMessage.GetType() defaults to ProtocolMessage_REVOKE when pm.Type == nil!
	if pm == nil || pm.Type == nil {
		out.SkipArchive = true
		return out
	}

	key := pm.GetKey()
	switch *pm.Type {
	case waE2E.ProtocolMessage_REVOKE:
		if key == nil || strings.TrimSpace(key.GetID()) == "" {
			out.SkipArchive = true
			return out
		}
		out.EventKind = "revoke"
		out.RevokedKind = "sender_revoke"
		if evt.Info.Edit == types.EditAttributeAdminRevoke {
			out.EventKind = "admin_revoke"
			out.RevokedKind = "admin_revoke"
		}
		out.MessageID = key.GetID()
		out.ContentType = "protocol"
		applyTargetKey(out, key)
		out.TargetFromActor = true
		out.Payload["protocol_type"] = "REVOKE"
		out.Payload["revoked_kind"] = out.RevokedKind
		return out

	case waE2E.ProtocolMessage_MESSAGE_EDIT:
		if key == nil || strings.TrimSpace(key.GetID()) == "" {
			out.SkipArchive = true
			return out
		}
		out.EventKind = "edit"
		out.MessageID = key.GetID()
		applyTargetKey(out, key)
		out.TargetFromActor = true
		if tsMS := pm.GetTimestampMS(); tsMS > 0 {
			out.EventTimestamp = time.UnixMilli(tsMS).UTC()
		}
		editedRaw := pm.GetEditedMessage()
		if editedRaw == nil {
			out.EventKind = "unavailable"
			out.ContentType = "unavailable"
			out.UnavailableType = "empty_edit"
			out.UnavailableReason = "missing_edited_payload"
			return out
		}
		editedInner, editFlags, _ := UnwrapMessage(editedRaw)
		mergeWrapperFlags(&out.Wrappers, editFlags)
		extractContent(out, editedInner)
		out.Payload["protocol_type"] = "MESSAGE_EDIT"
		out.SkipArchive = false
		return out

	default:
		// History sync notifications, app state key shares, disappearing mode
		// settings, etc. are not user message revisions.
		out.SkipArchive = true
		return out
	}
}

func normalizeSecretEncryptedMessage(
	ctx context.Context,
	out *NormalizedEvent,
	evt *events.Message,
	sem *waE2E.SecretEncryptedMessage,
	decryptor SecretDecryptor,
) *NormalizedEvent {
	targetKey := sem.GetTargetMessageKey()
	isEdit := sem.SecretEncType != nil && *sem.SecretEncType == waE2E.SecretEncryptedMessage_MESSAGE_EDIT

	if isEdit && targetKey != nil && strings.TrimSpace(targetKey.GetID()) != "" {
		out.MessageID = targetKey.GetID()
		applyTargetKey(out, targetKey)
		out.TargetFromActor = true
	}

	if decryptor != nil {
		decEvt := *evt
		decEvt.Message = &waE2E.Message{SecretEncryptedMessage: sem}
		decrypted, err := decryptor.DecryptSecretEncryptedMessage(ctx, &decEvt)
		if err == nil && decrypted != nil {
			inner, decFlags, _ := UnwrapMessage(decrypted)
			mergeWrapperFlags(&out.Wrappers, decFlags)
			if isEdit {
				out.EventKind = "edit"
				if pm := inner.GetProtocolMessage(); pm != nil && pm.Type != nil && *pm.Type == waE2E.ProtocolMessage_MESSAGE_EDIT {
					if tsMS := pm.GetTimestampMS(); tsMS > 0 {
						out.EventTimestamp = time.UnixMilli(tsMS).UTC()
					}
					if pm.GetEditedMessage() != nil {
						edInner, edFlags, _ := UnwrapMessage(pm.GetEditedMessage())
						mergeWrapperFlags(&out.Wrappers, edFlags)
						extractContent(out, edInner)
						out.Payload["secret_encrypted"] = true
						out.SkipArchive = false
						return out
					}
				}
				extractContent(out, inner)
				out.Payload["secret_encrypted"] = true
				out.SkipArchive = false
				return out
			}
			extractContent(out, inner)
			out.Payload["secret_encrypted"] = true
			return out
		}
	}

	// Could not decrypt: record honest unavailable state.
	out.EventKind = "unavailable"
	out.ContentType = "unavailable"
	out.UnavailableType = "secret_encrypted"
	out.UnavailableReason = "decrypt_failed"
	if sem.SecretEncType != nil {
		out.Payload["secret_enc_type"] = sem.SecretEncType.String()
	}
	if isEdit {
		out.Payload["intended_event_kind"] = "edit"
	}
	return out
}

func applyTargetKey(out *NormalizedEvent, key *waCommon.MessageKey) {
	if key == nil {
		return
	}
	out.TargetRemoteJID = normalizeJIDString(key.GetRemoteJID())
	out.TargetParticipant = normalizeJIDString(key.GetParticipant())
	if key.FromMe != nil {
		fm := *key.FromMe
		out.TargetFromMe = &fm
	}
}

func mergeWrapperFlags(dst *WrapperFlags, src WrapperFlags) {
	dst.IsDeviceSent = dst.IsDeviceSent || src.IsDeviceSent
	dst.IsEphemeral = dst.IsEphemeral || src.IsEphemeral
	dst.IsViewOnce = dst.IsViewOnce || src.IsViewOnce
	dst.IsViewOnceV2 = dst.IsViewOnceV2 || src.IsViewOnceV2
	dst.IsViewOnceV2Extension = dst.IsViewOnceV2Extension || src.IsViewOnceV2Extension
	dst.IsDocumentWithCaption = dst.IsDocumentWithCaption || src.IsDocumentWithCaption
	dst.IsEditedWrapper = dst.IsEditedWrapper || src.IsEditedWrapper
	dst.IsLottieSticker = dst.IsLottieSticker || src.IsLottieSticker
	dst.IsBotInvoke = dst.IsBotInvoke || src.IsBotInvoke
	if src.UnwrapDepth > dst.UnwrapDepth {
		dst.UnwrapDepth = src.UnwrapDepth
	}
	dst.TruncatedDepth = dst.TruncatedDepth || src.TruncatedDepth
}

func extractContent(out *NormalizedEvent, msg *waE2E.Message) {
	if msg == nil {
		out.SkipArchive = true
		return
	}

	// Plain text conversation
	if txt := msg.GetConversation(); txt != "" {
		out.ContentType = "text"
		out.NormalizedText = txt
		return
	}

	// Extended text
	if ext := msg.GetExtendedTextMessage(); ext != nil {
		out.ContentType = "text"
		out.NormalizedText = ext.GetText()
		extractContextExpiration(out, ext.GetContextInfo())
		if title := ext.GetTitle(); title != "" {
			out.Payload["link_title"] = title
		}
		if matched := ext.GetMatchedText(); matched != "" {
			out.Payload["matched_url"] = matched
		}
		if out.NormalizedText == "" {
			out.SkipArchive = true
		}
		return
	}

	// Image
	if img := msg.GetImageMessage(); img != nil {
		viewOnce := img.GetViewOnce() || out.Wrappers.IsViewOnce
		if viewOnce {
			out.Wrappers.IsViewOnce = true
		}
		out.ContentType = "image"
		out.NormalizedText = img.GetCaption()
		extractContextExpiration(out, img.GetContextInfo())
		if img.GetCaption() != "" {
			out.Payload["caption"] = img.GetCaption()
		}
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        "image",
			MimeType:         img.GetMimetype(),
			OriginalFilename: defaultMediaFilename("image", img.GetMimetype(), out.EventTimestamp),
			DirectPath:       img.GetDirectPath(),
			URL:              img.GetURL(),
			MediaKey:         cloneBytes(img.GetMediaKey()),
			FileSHA256:       cloneBytes(img.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(img.GetFileEncSHA256()),
			FileLength:       img.GetFileLength(),
			IsViewOnce:       viewOnce,
		})
		return
	}

	// Video
	if vid := msg.GetVideoMessage(); vid != nil {
		viewOnce := vid.GetViewOnce() || out.Wrappers.IsViewOnce
		if viewOnce {
			out.Wrappers.IsViewOnce = true
		}
		out.ContentType = "video"
		out.NormalizedText = vid.GetCaption()
		extractContextExpiration(out, vid.GetContextInfo())
		if vid.GetCaption() != "" {
			out.Payload["caption"] = vid.GetCaption()
		}
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        "video",
			MimeType:         vid.GetMimetype(),
			OriginalFilename: defaultMediaFilename("video", vid.GetMimetype(), out.EventTimestamp),
			DirectPath:       vid.GetDirectPath(),
			URL:              vid.GetURL(),
			MediaKey:         cloneBytes(vid.GetMediaKey()),
			FileSHA256:       cloneBytes(vid.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(vid.GetFileEncSHA256()),
			FileLength:       vid.GetFileLength(),
			IsViewOnce:       viewOnce,
		})
		return
	}

	// PTV (video note / instant video)
	if ptv := msg.GetPtvMessage(); ptv != nil {
		viewOnce := ptv.GetViewOnce() || out.Wrappers.IsViewOnce
		if viewOnce {
			out.Wrappers.IsViewOnce = true
		}
		out.ContentType = "ptv"
		out.NormalizedText = ptv.GetCaption()
		extractContextExpiration(out, ptv.GetContextInfo())
		if ptv.GetCaption() != "" {
			out.Payload["caption"] = ptv.GetCaption()
		}
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        "ptv",
			MimeType:         ptv.GetMimetype(),
			OriginalFilename: defaultMediaFilename("ptv", ptv.GetMimetype(), out.EventTimestamp),
			DirectPath:       ptv.GetDirectPath(),
			URL:              ptv.GetURL(),
			MediaKey:         cloneBytes(ptv.GetMediaKey()),
			FileSHA256:       cloneBytes(ptv.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(ptv.GetFileEncSHA256()),
			FileLength:       ptv.GetFileLength(),
			IsViewOnce:       viewOnce,
		})
		return
	}

	// Audio / Voice Note (PTT)
	if aud := msg.GetAudioMessage(); aud != nil {
		viewOnce := aud.GetViewOnce() || out.Wrappers.IsViewOnce
		if viewOnce {
			out.Wrappers.IsViewOnce = true
		}
		kind := "audio"
		if aud.GetPTT() {
			kind = "ptt"
		}
		out.ContentType = kind
		extractContextExpiration(out, aud.GetContextInfo())
		out.Payload["ptt"] = aud.GetPTT()
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        kind,
			MimeType:         aud.GetMimetype(),
			OriginalFilename: defaultMediaFilename(kind, aud.GetMimetype(), out.EventTimestamp),
			DirectPath:       aud.GetDirectPath(),
			URL:              aud.GetURL(),
			MediaKey:         cloneBytes(aud.GetMediaKey()),
			FileSHA256:       cloneBytes(aud.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(aud.GetFileEncSHA256()),
			FileLength:       aud.GetFileLength(),
			IsViewOnce:       viewOnce,
			IsPTT:            aud.GetPTT(),
		})
		return
	}

	// Document
	if doc := msg.GetDocumentMessage(); doc != nil {
		out.ContentType = "document"
		out.NormalizedText = doc.GetCaption()
		extractContextExpiration(out, doc.GetContextInfo())
		origName := doc.GetFileName()
		if origName == "" {
			origName = doc.GetTitle()
		}
		if origName == "" {
			origName = defaultMediaFilename("document", doc.GetMimetype(), out.EventTimestamp)
		}
		if doc.GetCaption() != "" {
			out.Payload["caption"] = doc.GetCaption()
		}
		if doc.GetTitle() != "" {
			out.Payload["title"] = doc.GetTitle()
		}
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        "document",
			MimeType:         doc.GetMimetype(),
			OriginalFilename: origName,
			DirectPath:       doc.GetDirectPath(),
			URL:              doc.GetURL(),
			MediaKey:         cloneBytes(doc.GetMediaKey()),
			FileSHA256:       cloneBytes(doc.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(doc.GetFileEncSHA256()),
			FileLength:       doc.GetFileLength(),
			IsViewOnce:       out.Wrappers.IsViewOnce,
		})
		return
	}

	// Sticker
	if st := msg.GetStickerMessage(); st != nil {
		out.ContentType = "sticker"
		extractContextExpiration(out, st.GetContextInfo())
		out.Payload["is_animated"] = st.GetIsAnimated()
		out.Media = append(out.Media, NormalizedMedia{
			Ordinal:          0,
			MediaKind:        "sticker",
			MimeType:         st.GetMimetype(),
			OriginalFilename: defaultMediaFilename("sticker", st.GetMimetype(), out.EventTimestamp),
			DirectPath:       st.GetDirectPath(),
			URL:              st.GetURL(),
			MediaKey:         cloneBytes(st.GetMediaKey()),
			FileSHA256:       cloneBytes(st.GetFileSHA256()),
			FileEncSHA256:    cloneBytes(st.GetFileEncSHA256()),
			FileLength:       st.GetFileLength(),
			IsViewOnce:       out.Wrappers.IsViewOnce,
			IsAnimated:       st.GetIsAnimated(),
		})
		return
	}

	// Location
	if loc := msg.GetLocationMessage(); loc != nil {
		out.ContentType = "location"
		extractContextExpiration(out, loc.GetContextInfo())
		out.Payload["latitude"] = loc.GetDegreesLatitude()
		out.Payload["longitude"] = loc.GetDegreesLongitude()
		if loc.GetName() != "" {
			out.Payload["name"] = loc.GetName()
		}
		if loc.GetAddress() != "" {
			out.Payload["address"] = loc.GetAddress()
		}
		if loc.GetURL() != "" {
			out.Payload["url"] = loc.GetURL()
		}
		if loc.GetComment() != "" {
			out.Payload["comment"] = loc.GetComment()
		}
		parts := []string{fmt.Sprintf("[location: %.6f, %.6f]", loc.GetDegreesLatitude(), loc.GetDegreesLongitude())}
		if loc.GetName() != "" {
			parts = append(parts, loc.GetName())
		}
		if loc.GetAddress() != "" {
			parts = append(parts, loc.GetAddress())
		}
		if loc.GetComment() != "" {
			parts = append(parts, loc.GetComment())
		}
		out.NormalizedText = strings.Join(parts, " ")
		return
	}

	// Live Location
	if live := msg.GetLiveLocationMessage(); live != nil {
		out.ContentType = "live_location"
		extractContextExpiration(out, live.GetContextInfo())
		out.Payload["latitude"] = live.GetDegreesLatitude()
		out.Payload["longitude"] = live.GetDegreesLongitude()
		out.Payload["accuracy_meters"] = live.GetAccuracyInMeters()
		out.Payload["sequence_number"] = live.GetSequenceNumber()
		if live.GetCaption() != "" {
			out.Payload["caption"] = live.GetCaption()
		}
		txt := fmt.Sprintf("[live location: %.6f, %.6f]", live.GetDegreesLatitude(), live.GetDegreesLongitude())
		if live.GetCaption() != "" {
			txt += " " + live.GetCaption()
		}
		out.NormalizedText = txt
		return
	}

	// Single Contact
	if c := msg.GetContactMessage(); c != nil {
		out.ContentType = "contact"
		extractContextExpiration(out, c.GetContextInfo())
		out.Payload["display_name"] = c.GetDisplayName()
		vcard := c.GetVcard()
		if len(vcard) > maxVCardSummaryLen {
			vcard = vcard[:maxVCardSummaryLen]
			out.Payload["vcard_truncated"] = true
		}
		out.Payload["vcard"] = vcard
		out.NormalizedText = fmt.Sprintf("[contact: %s]", c.GetDisplayName())
		return
	}

	// Contacts Array
	if ca := msg.GetContactsArrayMessage(); ca != nil {
		out.ContentType = "contacts"
		extractContextExpiration(out, ca.GetContextInfo())
		names := make([]string, 0, len(ca.GetContacts()))
		entries := make([]map[string]string, 0, len(ca.GetContacts()))
		for _, c := range ca.GetContacts() {
			if c == nil {
				continue
			}
			dn := c.GetDisplayName()
			names = append(names, dn)
			vc := c.GetVcard()
			if len(vc) > 512 {
				vc = vc[:512]
			}
			entries = append(entries, map[string]string{
				"display_name": dn,
				"vcard":        vc,
			})
		}
		out.Payload["display_name"] = ca.GetDisplayName()
		out.Payload["contacts"] = entries
		out.Payload["count"] = len(entries)
		label := ca.GetDisplayName()
		if label == "" {
			label = strings.Join(names, ", ")
		}
		out.NormalizedText = fmt.Sprintf("[contacts (%d): %s]", len(entries), label)
		return
	}

	// Poll creation V1, V2, V3, V5, V6 (V4 FutureProofMessage already unwrapped above)
	if poll := getPollCreationMessage(msg); poll != nil {
		out.ContentType = "poll"
		extractContextExpiration(out, poll.GetContextInfo())
		opts := make([]string, 0, len(poll.GetOptions()))
		for _, o := range poll.GetOptions() {
			if o != nil {
				opts = append(opts, o.GetOptionName())
			}
		}
		out.Payload["name"] = poll.GetName()
		out.Payload["options"] = opts
		out.Payload["selectable_options_count"] = poll.GetSelectableOptionsCount()
		out.NormalizedText = fmt.Sprintf("[poll: %s | options: %s]", poll.GetName(), strings.Join(opts, ", "))
		return
	}

	// Reaction
	if rxn := msg.GetReactionMessage(); rxn != nil {
		extractReaction(out, rxn)
		return
	}

	// Unrecognized / empty system message
	out.SkipArchive = true
}

func extractReaction(out *NormalizedEvent, rxn *waE2E.ReactionMessage) {
	out.EventKind = "reaction"
	out.ContentType = "reaction"
	emoji := rxn.GetText()
	targetID := ""
	if k := rxn.GetKey(); k != nil {
		targetID = k.GetID()
		applyTargetKey(out, k)
	}
	out.Payload["emoji"] = emoji
	out.Payload["target_message_id"] = targetID
	if tsMS := rxn.GetSenderTimestampMS(); tsMS > 0 {
		out.Payload["sender_timestamp_ms"] = tsMS
	}
	if emoji == "" {
		out.NormalizedText = fmt.Sprintf("[reaction removed on %s]", targetID)
	} else {
		out.NormalizedText = fmt.Sprintf("[reaction %s on %s]", emoji, targetID)
	}
}

func getPollCreationMessage(msg *waE2E.Message) *waE2E.PollCreationMessage {
	if msg == nil {
		return nil
	}
	if p := msg.GetPollCreationMessage(); p != nil {
		return p
	}
	if p := msg.GetPollCreationMessageV2(); p != nil {
		return p
	}
	if p := msg.GetPollCreationMessageV3(); p != nil {
		return p
	}
	if p := msg.GetPollCreationMessageV5(); p != nil {
		return p
	}
	if p := msg.GetPollCreationMessageV6(); p != nil {
		return p
	}
	return nil
}

func extractContextExpiration(out *NormalizedEvent, ci *waE2E.ContextInfo) {
	if ci == nil {
		return
	}
	if exp := ci.GetExpiration(); exp > 0 {
		out.EphemeralExpirationSeconds = exp
		out.Wrappers.IsEphemeral = true
	}
}

func defaultMediaFilename(kind, mimeType string, ts time.Time) string {
	stamp := ts.UTC().Format("20060102_150405")
	ext := SafeExtensionForMIME(kind, mimeType)
	return fmt.Sprintf("%s_%s%s", kind, stamp, ext)
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func normalizeJIDString(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if jid, err := types.ParseJID(raw); err == nil && !jid.IsEmpty() {
		return jid.ToNonAD().String()
	}
	return raw
}
