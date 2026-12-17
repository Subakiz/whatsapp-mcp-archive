package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
)

var (
	ErrUntrustedMediaURL = errors.New("untrusted or invalid WhatsApp media URL")
	ErrUnsupportedMedia  = errors.New("unsupported media kind")
)

// MediaDownloadRequest carries the persisted archive metadata for one attachment.
type MediaDownloadRequest struct {
	AttachmentID  int64
	MediaKind     string
	DirectPath    string
	URL           string
	MediaKey      []byte
	FileSHA256    []byte
	FileEncSHA256 []byte
	FileLength    int64
}

// MediaDownloader downloads and decrypts one attachment into the provided bounded File.
type MediaDownloader interface {
	DownloadToFile(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File) error
}

// WhatsmeowMediaDownloader adapts *whatsmeow.Client to MediaDownloader using
// the receive-only DownloadMediaWithPathToFile API.
type WhatsmeowMediaDownloader struct {
	client *whatsmeow.Client
}

func NewWhatsmeowMediaDownloader(client *whatsmeow.Client) *WhatsmeowMediaDownloader {
	return &WhatsmeowMediaDownloader{client: client}
}

func (d *WhatsmeowMediaDownloader) DownloadToFile(ctx context.Context, req MediaDownloadRequest, file whatsmeow.File) error {
	if d == nil || d.client == nil {
		return whatsmeow.ErrClientIsNil
	}
	waType, mmsType, err := WhatsAppMediaType(req.MediaKind)
	if err != nil {
		return err
	}
	directPath, err := ResolveDownloadDirectPath(req.DirectPath, req.URL)
	if err != nil {
		return err
	}
	if len(req.MediaKey) != 32 || len(req.FileSHA256) != 32 || len(req.FileEncSHA256) != 32 {
		return whatsmeow.ErrNoURLPresent
	}
	return d.client.DownloadMediaWithPathToFile(
		ctx,
		directPath,
		req.FileEncSHA256,
		req.FileSHA256,
		req.MediaKey,
		waType,
		mmsType,
		false,
		file,
	)
}

// WhatsAppMediaType maps archive media kinds to whatsmeow encryption MediaType
// and MMS type. Stickers explicitly use whatsmeow.MediaImage per WhatsApp spec.
func WhatsAppMediaType(mediaKind string) (whatsmeow.MediaType, string, error) {
	switch strings.ToLower(strings.TrimSpace(mediaKind)) {
	case "image", "sticker":
		return whatsmeow.MediaImage, "image", nil
	case "video", "ptv":
		return whatsmeow.MediaVideo, "video", nil
	case "audio", "ptt":
		return whatsmeow.MediaAudio, "audio", nil
	case "document":
		return whatsmeow.MediaDocument, "document", nil
	default:
		return "", "", fmt.Errorf("%w: %s", ErrUnsupportedMedia, mediaKind)
	}
}

// ResolveDownloadDirectPath returns a safe directPath for whatsmeow download:
// prefers stored DirectPath if valid, otherwise validates and extracts directPath
// from a trusted WhatsApp HTTPS legacy URL.
func ResolveDownloadDirectPath(directPath, legacyURL string) (string, error) {
	if dp := strings.TrimSpace(directPath); dp != "" {
		if err := validateDirectPath(dp); err != nil {
			return "", err
		}
		return dp, nil
	}
	return ValidateTrustedWhatsAppMediaURL(legacyURL)
}

// ValidateTrustedWhatsAppMediaURL strictly validates legacy WhatsApp media URLs
// against trusted HTTPS WhatsApp CDN hosts only (no HTTP, no IP/loopback/private
// hosts, no arbitrary domains, no userinfo, no custom ports, no path traversal)
// and returns the extracted directPath suitable for whatsmeow DownloadMediaWithPathToFile.
func ValidateTrustedWhatsAppMediaURL(rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", fmt.Errorf("%w: empty url", ErrUntrustedMediaURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("%w: parse error", ErrUntrustedMediaURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("%w: non-https scheme", ErrUntrustedMediaURL)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: userinfo forbidden", ErrUntrustedMediaURL)
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", fmt.Errorf("%w: custom port forbidden", ErrUntrustedMediaURL)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !IsTrustedWhatsAppMediaHost(host) {
		return "", fmt.Errorf("%w: untrusted host", ErrUntrustedMediaURL)
	}

	dp := u.EscapedPath()
	if u.RawQuery != "" {
		dp += "?" + u.RawQuery
	}
	if err := validateDirectPath(dp); err != nil {
		return "", err
	}
	return dp, nil
}

// IsTrustedWhatsAppMediaHost reports whether host is an allowed WhatsApp media CDN hostname.
func IsTrustedWhatsAppMediaHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\@:") {
		return false
	}
	// Reject any IP literals (IPv4 or IPv6, loopback, private, link-local, etc.)
	if net.ParseIP(host) != nil {
		return false
	}
	// Validate DNS label syntax strictly.
	labels := strings.Split(host, ".")
	if len(labels) < 3 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}

	if strings.HasSuffix(host, ".cdn.whatsapp.net") && len(labels) >= 4 {
		return true
	}
	if !strings.HasSuffix(host, ".whatsapp.net") || len(labels) != 3 {
		return false
	}
	label := labels[0]
	return label == "mmg" || label == "media" || label == "static" ||
		strings.HasPrefix(label, "mmg-") || strings.HasPrefix(label, "media-")
}

// mediaTransport validates each request before handing it to the HTTPS transport.
type mediaTransport struct {
	base http.RoundTripper
}

func (m mediaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if _, err := ValidateTrustedWhatsAppMediaURL(req.URL.String()); err != nil {
		return nil, err
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return nil, ErrUntrustedMediaURL
	}
	return m.base.RoundTrip(req)
}

func newMediaHTTPClient(base http.RoundTripper) *http.Client {
	if base == nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		base = &http.Transport{
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil || port != "443" || !IsTrustedWhatsAppMediaHost(strings.TrimSuffix(strings.ToLower(host), ".")) {
					return nil, ErrUntrustedMediaURL
				}
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				var dialErr error = ErrUntrustedMediaURL
				for _, ip := range ips {
					ip = ip.Unmap()
					if !publicMediaIP(ip) {
						continue
					}
					// Connect to the vetted address directly. TLS still verifies the original hostname.
					conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
					dialErr = err
				}
				return nil, dialErr
			},
		}
	}
	return &http.Client{
		Transport:     mediaTransport{base: base},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       DefaultMediaTimeout,
	}
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func publicMediaIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierNAT.Contains(ip)
}

func validateDirectPath(dp string) error {
	if dp == "" || !strings.HasPrefix(dp, "/") || strings.HasPrefix(dp, "//") {
		return fmt.Errorf("%w: invalid direct path", ErrUntrustedMediaURL)
	}
	if strings.ContainsAny(dp, "\r\n\x00\\") || strings.Contains(dp, "..") {
		return fmt.Errorf("%w: unsafe direct path characters", ErrUntrustedMediaURL)
	}
	return nil
}

// ClassifyDownloadError maps a download/verification error into an explicit
// archive status, sanitized failure code (never containing URLs/keys), and
// whether the job should be retried.
func ClassifyDownloadError(err error) (status string, code string, retryable bool) {
	if err == nil {
		return "ready", "", false
	}
	switch {
	case errors.Is(err, ErrMediaTooLarge):
		return "too_large", "exceeds_max_size", false
	case errors.Is(err, ErrIntegrityFailed),
		errors.Is(err, whatsmeow.ErrInvalidMediaSHA256),
		errors.Is(err, whatsmeow.ErrInvalidMediaEncSHA256),
		errors.Is(err, whatsmeow.ErrInvalidUnencryptedMediaSHA256),
		errors.Is(err, whatsmeow.ErrInvalidMediaHMAC):
		return "integrity_failed", "integrity_mismatch", false
	case errors.Is(err, ErrUnsafeMediaPath):
		return "integrity_failed", "unsafe_path", false
	case errors.Is(err, ErrEmptyMediaFile):
		return "integrity_failed", "empty_file", false
	case errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith403):
		return "expired", "http_403", false
	case errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith404):
		return "expired", "http_404", false
	case errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith410):
		return "expired", "http_410", false
	case errors.Is(err, whatsmeow.ErrNoURLPresent),
		errors.Is(err, ErrUntrustedMediaURL),
		errors.Is(err, ErrUnsupportedMedia):
		return "missing_metadata", "missing_or_untrusted_metadata", false
	case errors.Is(err, context.DeadlineExceeded):
		return "retry_wait", "download_timeout", true
	case errors.Is(err, context.Canceled):
		return "pending", "interrupted", true
	default:
		var httpErr whatsmeow.DownloadHTTPError
		if errors.As(err, &httpErr) && httpErr.Response != nil {
			sc := httpErr.Response.StatusCode
			if sc == 403 || sc == 404 || sc == 410 {
				return "expired", fmt.Sprintf("http_%d", sc), false
			}
			if sc >= 400 && sc < 500 && sc != 429 {
				return "failed", fmt.Sprintf("http_%d", sc), false
			}
			return "retry_wait", fmt.Sprintf("http_%d", sc), true
		}
		return "retry_wait", "download_error", true
	}
}
