package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func osRemove(path string) error {
	return os.Remove(path)
}

// MediaSocketServer serves POST /v1/media/ensure strictly over a private 0600
// Unix-domain socket with same-UID peer credential verification (never TCP).
type MediaSocketServer struct {
	sockPath    string
	queue       *MediaQueue
	logger      *RedactedLogger
	expectedUID int

	listener net.Listener
	server   *http.Server
}

func NewMediaSocketServer(sockPath string, queue *MediaQueue, logger *RedactedLogger) *MediaSocketServer {
	return &MediaSocketServer{
		sockPath:    sockPath,
		queue:       queue,
		logger:      logger,
		expectedUID: os.Getuid(),
	}
}

// Start binds the private Unix-domain socket with 0600 permissions and starts serving.
func (s *MediaSocketServer) Start() error {
	if s.sockPath == "" {
		return fmt.Errorf("socket path is empty")
	}
	dir := filepath.Dir(s.sockPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create socket parent dir: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("chmod socket parent dir: %w", err)
	}

	// Remove stale socket file ONLY if it is actually a Unix socket.
	if fi, err := os.Lstat(s.sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to overwrite non-socket file at %s", s.sockPath)
		}
		if err := os.Remove(s.sockPath); err != nil {
			return fmt.Errorf("remove stale socket: %w", err)
		}
	}

	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return fmt.Errorf("listen unix socket: %w", err)
	}
	if err := os.Chmod(s.sockPath, 0600); err != nil {
		ln.Close()
		_ = os.Remove(s.sockPath)
		return fmt.Errorf("chmod unix socket 0600: %w", err)
	}

	s.listener = &peerCredListener{
		Listener:    ln,
		expectedUID: s.expectedUID,
		logger:      s.logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/media/ensure", s.handleEnsure)

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		if err := s.server.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			if s.logger != nil {
				s.logger.Errorf("media_socket", "serve_error", map[string]any{"err_code": "unix_serve_error"})
			}
		}
	}()
	return nil
}

// Close gracefully shuts down the Unix socket server and removes the socket file.
func (s *MediaSocketServer) Close(ctx context.Context) error {
	var err error
	if s.server != nil {
		err = s.server.Shutdown(ctx)
	}
	if s.sockPath != "" {
		if fi, statErr := os.Lstat(s.sockPath); statErr == nil && fi.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(s.sockPath)
		}
	}
	return err
}

// The JSON body accepts chat_jid, message_id, revision_id, and index.
// Optional wait_seconds defaults to 0 and is capped at 5 seconds.
func (s *MediaSocketServer) handleEnsure(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method_not_allowed"})
		return
	}

	var req EnsureMediaRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 8192))
	dec.DisallowUnknownFields() // Reject caller-supplied URLs, keys, paths, or arbitrary fields!
	if err := dec.Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request_body"})
		return
	}
	// Reject trailing garbage after first JSON object.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request_body"})
		return
	}

	if req.ChatJID == "" || req.MessageID == "" || req.Index < 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing_required_fields"})
		return
	}

	resp, err := s.queue.EnsureAttachment(r.Context(), req)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal_error"})
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// peerCredListener enforces same-UID peer credentials on every accepted Unix connection.
type peerCredListener struct {
	net.Listener
	expectedUID int
	logger      *RedactedLogger
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uconn, ok := conn.(*net.UnixConn)
		if !ok {
			conn.Close()
			continue
		}
		if err := verifyUnixPeerUID(uconn, l.expectedUID); err != nil {
			conn.Close()
			if l.logger != nil {
				l.logger.Warnf("media_socket", "peer_uid_rejected", map[string]any{"reason": "uid_mismatch"})
			}
			continue
		}
		return uconn, nil
	}
}
