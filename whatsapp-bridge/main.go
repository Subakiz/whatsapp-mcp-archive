package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/mdp/qrterminal"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// Bridge coordinates receive-only WhatsApp event ingestion, identity resolution,
// durable archiving, health tracking, and bounded media capture.
type Bridge struct {
	client    *whatsmeow.Client
	decryptor SecretDecryptor
	archive   *ArchiveStore
	identity  *IdentityManager
	health    *HealthTracker
	policy    *BlockPolicy
	logger    *RedactedLogger
	history   *historySpool
}

// HandleEvent is registered via AddEventHandlerWithSuccessStatus with SynchronousAck.
// It returns true once an event is durably committed to SQLite (or explicitly blocked/discarded),
// and false on transient database failures so whatsmeow does not prematurely ack lost data.
func (b *Bridge) HandleEvent(evt any) bool {
	ctx := context.Background()

	switch v := evt.(type) {
	case *events.Message:
		return b.handleLiveMessage(ctx, v)

	case *events.HistorySync:
		return b.handleHistorySync(ctx, v)

	case *events.UndecryptableMessage:
		if err := b.identity.HarvestMessageInfo(ctx, v.Info); err != nil {
			b.logger.Warnf("bridge", "harvest_identity_failed", map[string]any{"event_kind": "undecryptable"})
			return false
		}
		chatName, _ := b.resolveLocalChatName(ctx, v.Info.Chat)
		if _, err := b.archive.RecordUndecryptable(ctx, v, chatName); err != nil {
			b.logger.Errorf("bridge", "record_undecryptable_failed", map[string]any{"chat_hash": RedactID(v.Info.Chat.String())})
			return false
		}
		return true

	case *events.DeleteForMe:
		if _, err := b.archive.RecordDeleteForMe(ctx, v); err != nil {
			b.logger.Errorf("bridge", "record_delete_for_me_failed", map[string]any{"chat_hash": RedactID(v.ChatJID.String())})
			return false
		}
		return true

	case *events.DeleteChat:
		if _, err := b.archive.RecordDeleteChat(ctx, v); err != nil {
			b.logger.Errorf("bridge", "record_delete_chat_failed", map[string]any{"chat_hash": RedactID(v.JID.String())})
			return false
		}
		return true

	case *events.Contact:
		if err := b.identity.HandleContactEvent(ctx, v); err != nil {
			b.logger.Warnf("bridge", "contact_update_failed", map[string]any{"jid_hash": RedactID(v.JID.String())})
			return false
		}
		return true

	case *events.PushName:
		if err := b.identity.HandlePushNameEvent(ctx, v); err != nil {
			b.logger.Warnf("bridge", "pushname_update_failed", map[string]any{"jid_hash": RedactID(v.JID.String())})
			return false
		}
		return true

	case *events.BusinessName:
		if err := b.identity.HandleBusinessNameEvent(ctx, v); err != nil {
			b.logger.Warnf("bridge", "businessname_update_failed", map[string]any{"jid_hash": RedactID(v.JID.String())})
			return false
		}
		return true

	case *events.GroupInfo:
		if err := b.identity.HandleGroupInfoEvent(ctx, v); err != nil {
			b.logger.Warnf("bridge", "groupinfo_update_failed", map[string]any{"chat_hash": RedactID(v.JID.String())})
			return false
		}
		return true

	case *events.Connected:
		_ = b.health.SetConnectionState(ctx, "connected")
		b.logger.Infof("bridge", "connected", nil)
		return true

	case *events.Disconnected:
		_ = b.health.SetConnectionState(ctx, "disconnected")
		b.logger.Warnf("bridge", "disconnected", nil)
		return true

	case *events.LoggedOut:
		_ = b.health.SetConnectionState(ctx, "logged_out")
		b.logger.Warnf("bridge", "logged_out", map[string]any{"on_connect": v.OnConnect, "reason": int(v.Reason)})
		return true

	case *events.StreamReplaced:
		_ = b.health.SetConnectionState(ctx, "stream_replaced")
		b.logger.Warnf("bridge", "stream_replaced", nil)
		return true

	case *events.OfflineSyncCompleted:
		_ = b.health.RecordOfflineSyncCompleted(ctx)
		b.logger.Infof("bridge", "offline_sync_completed", map[string]any{"count": v.Count})
		return true

	default:
		return true
	}
}

func (b *Bridge) handleLiveMessage(ctx context.Context, evt *events.Message) bool {
	if evt == nil {
		return true
	}

	if b.history != nil && evt.Info.IsFromMe {
		notification := evt.Message.GetProtocolMessage().GetHistorySyncNotification()
		if notification == nil {
			notification = evt.RawMessage.GetProtocolMessage().GetHistorySyncNotification()
		}
		if notification != nil {
			err := b.history.receive(ctx, b, evt.Info.ID, notification, b.client.DownloadHistorySync, b.client.SendProtocolMessageReceipt)
			if err != nil {
				b.logger.Errorf("bridge", "history_checkpoint_failed", nil)
			}
			return err == nil
		}
	}

	// Harvest PN/LID aliases and push name before blocklist/archive evaluation.
	if err := b.identity.HarvestMessageInfo(ctx, evt.Info); err != nil {
		b.logger.Warnf("bridge", "harvest_identity_failed", map[string]any{"source": "live"})
		return false
	}

	// Resolve local chat name ONLY (no network GetGroupInfo fetches inside ingestion handlers).
	chatName, chatConf := b.resolveLocalChatName(ctx, evt.Info.Chat)

	norm := NormalizeLiveMessage(ctx, evt, b.decryptor)
	b.setLocalAccountJIDs(norm)
	res, err := b.archive.IngestNormalized(ctx, norm, chatName, chatConf)
	if err != nil {
		b.logger.Errorf("bridge", "ingest_live_failed", map[string]any{
			"chat_hash":  RedactID(evt.Info.Chat.String()),
			"event_kind": norm.EventKind,
		})
		return false
	}

	if !res.Blocked && !res.Skipped && !res.Duplicate && !res.Rejected {
		b.logger.Infof("bridge", "event_archived", map[string]any{
			"source":         "live",
			"event_kind":     norm.EventKind,
			"content_type":   norm.ContentType,
			"chat_hash":      RedactID(norm.ChatJID),
			"media_enqueued": res.MediaEnqueued,
		})
	}
	return true
}

func (b *Bridge) handleHistorySync(ctx context.Context, hs *events.HistorySync) bool {
	if hs == nil || hs.Data == nil {
		return true
	}

	if b.history == nil {
		return false
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(hs.Data)
	if err == nil {
		err = b.history.checkpoint(ctx, b, sha256.Sum256(payload), hs.Data, 0)
	}
	if err != nil {
		b.logger.Errorf("bridge", "history_checkpoint_failed", nil)
	}
	return err == nil
}

func (b *Bridge) prepareHistoryChunks(ctx context.Context, data *waHistorySync.HistorySync) ([]historyChunk, error) {
	if err := b.identity.HarvestHistorySyncMappings(ctx, data); err != nil {
		return nil, err
	}
	convs := data.GetConversations()
	// Check against aliases found anywhere in the batch, including later conversations.
	for _, conv := range convs {
		if err := b.identity.HarvestConversation(ctx, conv); err != nil {
			return nil, err
		}
	}
	var chunks []historyChunk
	for _, conv := range convs {
		if conv == nil || conv.GetID() == "" {
			continue
		}
		chatJID, err := types.ParseJID(conv.GetID())
		if err != nil {
			continue
		}
		chatJID = chatJID.ToNonAD()

		chatName := strings.TrimSpace(conv.GetDisplayName())
		if chatName == "" {
			chatName = strings.TrimSpace(conv.GetName())
		}
		chatConf := NameConfidenceConversationName
		if chatJID.Server == types.GroupServer {
			chatConf = NameConfidenceGroupSubject
		}
		if chatName == "" {
			chatName, chatConf = b.resolveLocalChatName(ctx, chatJID)
		}

		// Early conversation-level blocklist check across all aliases & names.
		blocked, err := b.identity.IsBlocked(ctx, b.policy, nonEmptyStrings(chatJID.String(), conv.GetPnJID(), conv.GetLidJID()), nonEmptyStrings(chatName))
		if err != nil {
			return nil, err
		}
		if blocked {
			continue
		}

		chunk := historyChunk{ChatName: chatName, ChatConf: chatConf}
		msgs := conv.GetMessages()
		for _, histMsg := range msgs {
			if histMsg == nil || histMsg.GetMessage() == nil {
				continue
			}
			webMsg := histMsg.GetMessage()

			var parsed *events.Message
			if b.client != nil {
				if p, err := b.client.ParseWebMessage(chatJID, webMsg); err == nil {
					parsed = p
				}
			}
			if parsed != nil {
				if err := b.identity.HarvestMessageInfo(ctx, parsed.Info); err != nil {
					return nil, err
				}
			}

			norm := NormalizeHistoryWebMessage(ctx, chatJID, webMsg, parsed, b.decryptor)
			b.setLocalAccountJIDs(norm)
			if norm.SkipArchive || norm.MessageID == "" {
				continue
			}
			jids := nonEmptyStrings(norm.ChatJID, norm.SenderJID, norm.SenderAltJID, norm.RecipientAlt,
				norm.ActorJID, norm.TargetParticipant, norm.TargetRemoteJID,
				webMsg.GetParticipant(), webMsg.GetKey().GetParticipant(), webMsg.GetOriginalSelfAuthorUserJIDString())
			blocked, err := b.identity.IsBlocked(ctx, b.policy, jids, nonEmptyStrings(chatName, norm.PushName))
			if err != nil {
				return nil, err
			}
			if blocked {
				continue
			}
			chunk.Events = append(chunk.Events, norm)
			if len(chunk.Events) == historyChunkSize {
				chunks = append(chunks, chunk)
				chunk.Events = nil
			}
		}
		if len(chunk.Events) > 0 {
			chunks = append(chunks, chunk)
		}
	}
	return chunks, nil
}

func (b *Bridge) ingestHistoryChunk(ctx context.Context, chunk historyChunk) error {
	for _, event := range chunk.Events {
		if _, err := b.archive.IngestNormalized(ctx, event, chunk.ChatName, chunk.ChatConf); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bridge) setLocalAccountJIDs(ev *NormalizedEvent) {
	if b.client != nil && ev.TargetFromActor && !ev.IsGroup && !ev.IsFromMe {
		ev.LocalAccountJIDs = nonEmptyStrings(
			b.client.Store.GetJID().ToNonAD().String(),
			b.client.Store.GetLID().ToNonAD().String(),
		)
	}
}

func (b *Bridge) resolveLocalChatName(ctx context.Context, jid types.JID) (string, int) {
	if jid.IsEmpty() {
		return "", NameConfidenceFallback
	}
	res, err := b.identity.Resolve(ctx, jid)
	if err != nil || res == nil {
		return "", NameConfidenceFallback
	}
	return res.DisplayName, res.Confidence
}

func ensureStoreDirectory(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return mkdirMediaPath(absolute)
}

func runMigrateOnly(ctx context.Context, dbPath string) error {
	db, err := OpenArchiveDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := MigrateArchiveDB(ctx, db); err != nil {
		return err
	}
	rep, err := CheckArchiveDB(ctx, db)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"mode":   "migrate-only",
		"status": "ok",
		"report": rep,
	})
}

func runCheckMode(ctx context.Context, dbPath, blocklistPath string) error {
	pol, polErr := LoadBlockPolicy(blocklistPath)
	if polErr != nil {
		return fmt.Errorf("blocklist check failed (fail-closed): %w", polErr)
	}

	db, err := OpenArchiveDBReadOnly(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	rep, err := CheckArchiveDB(ctx, db)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"mode":            "check",
		"status":          "ok",
		"blocklist_ready": pol.IsReady(),
		"blocklist_rules": pol.EntryCount(),
		"report":          rep,
	})
}

func main() {
	ApplyRestrictiveUmask()

	storeDirFlag := flag.String("store-dir", "store", "Directory containing SQLite databases, media cache, and media.sock")
	dbPathFlag := flag.String("db", "", "Explicit path to messages.db (defaults to <store-dir>/messages.db)")
	blocklistFlag := flag.String("blocklist", "blocklist.txt", "Path to blocklist policy file")
	migrateOnly := flag.Bool("migrate-only", false, "Run idempotent additive SQLite migration and exit without connecting")
	checkOnly := flag.Bool("check", false, "Verify SQLite schema, integrity, foreign keys, and blocklist read-only and exit")
	mediaWorkers := flag.Int("media-workers", DefaultMediaWorkerCount, "Number of bounded media download workers")
	maxMediaMiB := flag.Int64("max-media-mib", DefaultMaxMediaBytes/(1024*1024), "Maximum attachment size in MiB")
	cacheBudgetGiB := flag.Int64("media-budget-gib", DefaultMediaCacheBudget/(1024*1024*1024), "Maximum media cache budget in GiB")
	minFreeGiB := flag.Int64("min-free-gib", DefaultMinFreeDiskBytes/(1024*1024*1024), "Minimum free disk space in GiB")
	flag.Parse()

	storeDir := *storeDirFlag
	dbPath := *dbPathFlag
	if dbPath == "" {
		dbPath = filepath.Join(storeDir, "messages.db")
	}

	ctx := context.Background()

	if *migrateOnly {
		if err := runMigrateOnly(ctx, dbPath); err != nil {
			fmt.Fprintf(os.Stderr, "migrate-only failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *checkOnly {
		if err := runCheckMode(ctx, dbPath, *blocklistFlag); err != nil {
			fmt.Fprintf(os.Stderr, "check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	logger := NewRedactedLogger(os.Stdout)
	logger.Infof("main", "bridge_starting", map[string]any{"schema_version": CurrentSchemaVersion})

	// Fail-closed blocklist policy MUST load cleanly before connecting to WhatsApp.
	policy, err := LoadBlockPolicy(*blocklistFlag)
	if err != nil {
		logger.Errorf("main", "blocklist_load_failed", map[string]any{"err_code": "blocklist_unavailable"})
		os.Exit(1)
	}
	logger.Infof("main", "blocklist_loaded", map[string]any{"rules": policy.EntryCount()})

	if err := ensureStoreDirectory(storeDir); err != nil {
		logger.Errorf("main", "store_dir_failed", map[string]any{"err_code": "mkdir_failed"})
		os.Exit(1)
	}
	if err := os.Chmod(storeDir, 0700); err != nil {
		logger.Errorf("main", "store_permissions_failed", nil)
		os.Exit(1)
	}
	processLock, err := lockBridgeProcess(storeDir)
	if err != nil {
		logger.Errorf("main", "store_lock_failed", nil)
		os.Exit(1)
	}
	defer processLock.Close()

	// Open and migrate messages.db with WAL, FK, synchronous=FULL.
	archiveDB, err := OpenArchiveDB(dbPath)
	if err != nil {
		logger.Errorf("main", "archive_db_open_failed", map[string]any{"err_code": "db_open_failed"})
		os.Exit(1)
	}
	defer archiveDB.Close()

	if err := MigrateArchiveDB(ctx, archiveDB); err != nil {
		logger.Errorf("main", "archive_db_migrate_failed", map[string]any{"err_code": "db_migrate_failed"})
		os.Exit(1)
	}

	// Initialize safe media store under <store-dir>/media.
	mediaStore, err := NewMediaStore(filepath.Join(storeDir, "media"))
	if err != nil {
		logger.Errorf("main", "media_store_init_failed", map[string]any{"err_code": "media_store_failed"})
		os.Exit(1)
	}

	// Open whatsmeow session database with WARN-level logging (no content dumps).
	waSessionPath := filepath.Join(storeDir, "whatsapp.db")
	sessionDSN, err := buildSQLiteDSN(waSessionPath, false)
	if err != nil {
		logger.Errorf("main", "session_db_path_failed", nil)
		os.Exit(1)
	}
	dbLog := redactedWALogger{logger, "wa_database"}
	container, err := sqlstore.New(ctx, "sqlite3", sessionDSN, dbLog)
	if err != nil {
		logger.Errorf("main", "session_db_open_failed", map[string]any{"err_code": "session_db_failed"})
		os.Exit(1)
	}

	deviceStore, err := container.GetFirstDevice(ctx)
	if err != nil {
		if err == sql.ErrNoRows {
			deviceStore = container.NewDevice()
			logger.Infof("main", "device_created", nil)
		} else {
			logger.Errorf("main", "device_load_failed", map[string]any{"err_code": "device_failed"})
			os.Exit(1)
		}
	}

	waClientLog := redactedWALogger{logger, "wa_client"}
	client := whatsmeow.NewClient(deviceStore, waClientLog)
	if client == nil {
		logger.Errorf("main", "client_init_failed", map[string]any{"err_code": "client_nil"})
		os.Exit(1)
	}
	// Strictly receive-only + durable synchronous acks; NEVER persist plaintext before blocklist via DecryptedEventBuffer.
	configureHistoryReceipts(client)
	client.EnableDecryptedEventBuffer = false
	client.SetMediaHTTPClient(newMediaHTTPClient(nil))

	history, err := openHistorySpool(filepath.Join(storeDir, "history-sync.db"))
	if err != nil {
		logger.Errorf("main", "history_spool_open_failed", nil)
		os.Exit(1)
	}
	defer history.db.Close()

	var writeMu sync.Mutex
	health := NewHealthTracker(archiveDB, &writeMu)
	identity := NewIdentityManager(archiveDB, &writeMu, client.Store.LIDs, client.Store.Contacts)

	maxMediaBytes := *maxMediaMiB * 1024 * 1024
	cacheBudgetBytes := *cacheBudgetGiB * 1024 * 1024 * 1024
	minFreeBytes := *minFreeGiB * 1024 * 1024 * 1024

	mediaQueue := NewMediaQueue(MediaQueueOptions{
		DB:          archiveDB,
		ProcessLock: processLock,
		WriteMu:     &writeMu,
		Store:       mediaStore,
		Downloader:  NewWhatsmeowMediaDownloader(client),
		Policy:      policy,
		Identity:    identity,
		Health:      health,
		Logger:      logger,
		Config: MediaQueueConfig{
			Workers:          *mediaWorkers,
			MaxFileBytes:     maxMediaBytes,
			CacheBudgetBytes: cacheBudgetBytes,
			MinFreeDiskBytes: minFreeBytes,
			DownloadTimeout:  DefaultMediaTimeout,
			MaxAttempts:      DefaultMediaMaxAttempts,
			LeaseDuration:    DefaultMediaLeaseSeconds * time.Second,
		},
	})

	archiveStore := NewArchiveStore(ArchiveStoreOptions{
		DB:              archiveDB,
		WriteMu:         &writeMu,
		Policy:          policy,
		Identity:        identity,
		Health:          health,
		Logger:          logger,
		MaxMediaBytes:   maxMediaBytes,
		OnMediaEnqueued: mediaQueue.Wake,
	})

	bridge := &Bridge{
		client:    client,
		decryptor: client,
		archive:   archiveStore,
		identity:  identity,
		health:    health,
		policy:    policy,
		logger:    logger,
		history:   history,
	}

	// Register unified event pipeline with success-status acknowledgment.
	client.AddEventHandlerWithSuccessStatus(bridge.HandleEvent)

	// Start bounded media workers & private Unix-domain socket before connecting.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	historyDone := make(chan struct{})
	go func() {
		defer close(historyDone)
		history.run(runCtx, bridge)
	}()
	defer func() {
		cancelRun()
		<-historyDone
	}()

	if err := mediaQueue.Start(runCtx); err != nil {
		logger.Errorf("main", "media_queue_start_failed", map[string]any{"err_code": "queue_start_failed"})
		os.Exit(1)
	}
	defer mediaQueue.Stop()

	sockPath := filepath.Join(storeDir, "media.sock")
	mediaSock := NewMediaSocketServer(sockPath, mediaQueue, logger)
	if err := mediaSock.Start(); err != nil {
		logger.Errorf("main", "media_socket_start_failed", map[string]any{"err_code": "socket_start_failed"})
		os.Exit(1)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = mediaSock.Close(shutCtx)
	}()

	// Connect to WhatsApp (QR login if unpaired, direct connect if already paired).
	if client.Store.ID == nil {
		qrChan, _ := client.GetQRChannel(runCtx)
		if err := client.Connect(); err != nil {
			logger.Errorf("main", "connect_failed", map[string]any{"err_code": "connect_error"})
			os.Exit(1)
		}
		paired := false
		for evt := range qrChan {
			if evt.Event == "code" {
				fmt.Fprintln(os.Stderr, "\nScan this QR code with your WhatsApp app:")
				qrterminal.GenerateHalfBlock(evt.Code, qrterminal.L, os.Stderr)
			} else if evt.Event == "success" {
				paired = true
				break
			}
		}
		if !paired {
			logger.Errorf("main", "qr_pairing_failed", map[string]any{"err_code": "qr_failed"})
			os.Exit(1)
		}
	} else {
		if err := client.Connect(); err != nil {
			logger.Errorf("main", "connect_failed", map[string]any{"err_code": "connect_error"})
			os.Exit(1)
		}
	}

	logger.Infof("main", "bridge_running", map[string]any{
		"mode":          "receive_only",
		"media_workers": *mediaWorkers,
	})

	exitChan := make(chan os.Signal, 1)
	signal.Notify(exitChan, syscall.SIGINT, syscall.SIGTERM)
	<-exitChan

	logger.Infof("main", "bridge_stopping", nil)
	cancelRun()
	client.Disconnect()
	_ = health.SetConnectionState(context.Background(), "disconnected")
}
