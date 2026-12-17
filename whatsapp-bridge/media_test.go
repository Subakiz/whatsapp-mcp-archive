package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.mau.fi/whatsmeow"
)

func TestValidateTrustedWhatsAppMediaURLAndMediaTypes(t *testing.T) {
	// Valid trusted WhatsApp hosts
	valid := []struct {
		url      string
		wantPath string
	}{
		{
			url:      "https://mmg.whatsapp.net/v/t62.7118-24/123_abc.enc?ccb=11-4&oh=aa&oe=bb",
			wantPath: "/v/t62.7118-24/123_abc.enc?ccb=11-4&oh=aa&oe=bb",
		},
		{
			url:      "https://media-cgk1-2.cdn.whatsapp.net/o1/v/t62.7119-24/xyz?ccb=11-4",
			wantPath: "/o1/v/t62.7119-24/xyz?ccb=11-4",
		},
		{
			url:      "https://mmg-fna.whatsapp.net/d/f/test.enc?ccb=11-4",
			wantPath: "/d/f/test.enc?ccb=11-4",
		},
	}
	for _, tc := range valid {
		got, err := ValidateTrustedWhatsAppMediaURL(tc.url)
		if err != nil {
			t.Fatalf("expected valid URL %q, got err: %v", tc.url, err)
		}
		if got != tc.wantPath {
			t.Fatalf("expected direct path %q, got %q", tc.wantPath, got)
		}
	}

	// Untrusted / SSRF / traversal / non-HTTPS URLs must be rejected
	invalid := []string{
		"",
		"http://mmg.whatsapp.net/v/t62/abc",
		"https://127.0.0.1/v/t62/abc",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/v/t62/abc",
		"https://localhost/v/t62/abc",
		"https://evil.example.com/v/t62/abc",
		"https://mmg.whatsapp.net.evil.com/v/t62/abc",
		"https://user:pass@mmg.whatsapp.net/v/t62/abc",
		"https://mmg.whatsapp.net:8443/v/t62/abc",
		"https://mmg.whatsapp.net/v/../etc/passwd",
		"file:///etc/passwd",
	}
	for _, raw := range invalid {
		if _, err := ValidateTrustedWhatsAppMediaURL(raw); err == nil {
			t.Fatalf("expected untrusted URL %q to be rejected", raw)
		}
	}

	// Stickers MUST use whatsmeow.MediaImage!
	waType, mms, err := WhatsAppMediaType("sticker")
	if err != nil || waType != whatsmeow.MediaImage || mms != "image" {
		t.Fatalf("sticker must map to whatsmeow.MediaImage, got type=%q mms=%q err=%v", waType, mms, err)
	}
}

func TestMediaStoreBoundedFileVerifyPublishAndSafety(t *testing.T) {
	root := filepath.Join(mediaTestTempDir(t), "media")
	ms, err := NewMediaStore(root)
	if err != nil {
		t.Fatal(err)
	}

	// 1. BoundedFile strictly rejects writes exceeding maxBytes (AC-9)
	bf, stageOver, err := ms.CreateStagingFile(16)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bf.Write(make([]byte, 10)); err != nil {
		t.Fatalf("write within cap failed: %v", err)
	}
	if _, err := bf.Write(make([]byte, 10)); !errors.Is(err, ErrMediaTooLarge) {
		t.Fatalf("expected ErrMediaTooLarge on Write overflow, got %v", err)
	}
	if _, err := bf.WriteAt(make([]byte, 8), 12); !errors.Is(err, ErrMediaTooLarge) {
		t.Fatalf("expected ErrMediaTooLarge on WriteAt overflow, got %v", err)
	}
	// Seek back to 0 and overwrite within cap works (needed by whatsmeow retries)
	if _, err := bf.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := bf.Write(make([]byte, 12)); err != nil {
		t.Fatalf("seek+write within cap failed: %v", err)
	}
	if err := bf.Truncate(8); err != nil {
		t.Fatalf("truncate failed: %v", err)
	}
	_ = bf.Close()
	_ = os.Remove(stageOver)

	// 2. Bad SHA-256 must fail with ErrIntegrityFailed and clean up staged file (AC-9)
	pngBytes := []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("A", 32))
	goodSum := sha256.Sum256(pngBytes)
	badSum := make([]byte, 32)
	badSum[0] = 0xFF

	bf2, stageBad, err := ms.CreateStagingFile(1024)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = bf2.Write(pngBytes)
	_ = bf2.Close()
	if _, err := ms.VerifyAndPublish(stageBad, 1024, badSum, "image", "image/png"); !errors.Is(err, ErrIntegrityFailed) {
		t.Fatalf("expected ErrIntegrityFailed for bad hash, got %v", err)
	}
	if _, statErr := os.Stat(stageBad); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed staging file to be removed")
	}

	// 3. Valid publish writes 0600 file under ab/cd/<rand>.png and ignores unsafe original filenames
	bf3, stageOK, err := ms.CreateStagingFile(1024)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = bf3.Write(pngBytes)
	_ = bf3.Close()
	pub, err := ms.VerifyAndPublish(stageOK, 1024, goodSum[:], "document", "application/octet-stream")
	if err != nil {
		t.Fatalf("VerifyAndPublish failed: %v", err)
	}
	if !strings.HasSuffix(pub.RelPath, ".png") || pub.DetectedMIME != "image/png" {
		t.Fatalf("expected magic-byte PNG detection, got rel=%q mime=%q", pub.RelPath, pub.DetectedMIME)
	}
	fi, err := os.Stat(pub.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 file mode, got %o", perm)
	}

	// 4. Traversal & symlink rejection (AC-9)
	if _, err := ms.ResolveSafeRelativePath(pub.RelPath); err != nil {
		t.Fatalf("expected published path to resolve safely: %v", err)
	}
	unsafePaths := []string{
		"../secret.txt",
		"/etc/passwd",
		".partial/temp.part",
		"ab/../../etc/passwd",
		"ab\\cd\\file.png",
	}
	for _, p := range unsafePaths {
		if _, err := ms.ResolveSafeRelativePath(p); err == nil {
			t.Fatalf("expected unsafe path %q to be rejected", p)
		}
	}

	// Symlink inside media root pointing outside must be rejected
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(root, "aa", "bb")
	if err := os.MkdirAll(symDir, 0700); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(symDir, "evil.png")
	if err := os.Symlink(outsideFile, symLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.ResolveSafeRelativePath("aa/bb/evil.png"); !errors.Is(err, ErrUnsafeMediaPath) {
		t.Fatalf("expected symlink to be rejected with ErrUnsafeMediaPath, got %v", err)
	}
}

func mediaTestTempDir(t *testing.T) string {
	t.Helper()
	// macOS exposes its temporary directory through the system /var symlink.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := png.Encode(&out, image.NewNRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestMediaContainerClassificationIgnoresClaimedKindAndMIME(t *testing.T) {
	box := func(name string, data []byte) []byte {
		header := make([]byte, 8)
		binary.BigEndian.PutUint32(header, uint32(len(header)+len(data)))
		copy(header[4:], name)
		return append(header, data...)
	}
	track := func(handler string) []byte {
		payload := append(make([]byte, 8), handler...)
		return box("trak", box("mdia", box("hdlr", payload)))
	}
	zipData := func(entries ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		zw := zip.NewWriter(&out)
		for _, name := range entries {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("<fixture/>")); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	audioBrand := box("ftyp", []byte("M4A \x00\x00\x00\x00isom"))
	videoBrand := box("ftyp", []byte("M4V \x00\x00\x00\x00mp42"))
	genericBrand := box("ftyp", []byte("isom\x00\x00\x00\x00mp42"))
	audioBrandWithTrack := append(append([]byte(nil), audioBrand...), box("moov", track("soun"))...)
	audioTrack := append(append([]byte(nil), genericBrand...), box("moov", track("soun"))...)
	videoTracks := append(append([]byte(nil), audioBrand...), box("moov", append(track("soun"), track("vide")...))...)
	const docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	for _, tc := range []struct {
		name                 string
		data                 []byte
		kind, declared, mime string
	}{
		{"audio brand with audio track", audioBrandWithTrack, "audio", "audio/mp4", "audio/mp4"},
		{"brand-only trackless audio container rejected", audioBrand, "audio", "audio/mp4", ""},
		{"brand-only trackless video container rejected", videoBrand, "video", "video/mp4", ""},
		{"audio handler after large mdat", append(append([]byte(nil), genericBrand...), append(box("mdat", make([]byte, 2048)), box("moov", track("soun"))...)...), "audio", "audio/mp4", "audio/mp4"},
		{"video despite audio brand", videoTracks, "video", "video/mp4", "video/mp4"},
		{"video disguised as audio", videoTracks, "audio", "audio/mp4", ""},
		{"audio disguised as video", audioTrack, "video", "video/mp4", ""},
		{"ambiguous common brand", genericBrand, "audio", "audio/mp4", ""},
		{"document zip with office structure", zipData("[Content_Types].xml", "word/document.xml"), "document", "application/zip", docx},
		{"generic zip despite claimed office MIME", zipData("readme.txt"), "document", docx, "application/zip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms, err := NewMediaStore(filepath.Join(mediaTestTempDir(t), "media"))
			if err != nil {
				t.Fatal(err)
			}
			file, stage, err := ms.CreateStagingFile(4096)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(tc.data); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			result, err := ms.VerifyAndPublish(stage, 4096, nil, tc.kind, tc.declared)
			if tc.mime == "" {
				if !errors.Is(err, ErrIntegrityFailed) || result != nil {
					t.Fatalf("wanted integrity_failed, got %+v, %v", result, err)
				}
			} else if err != nil || result.DetectedMIME != tc.mime {
				t.Fatalf("wanted %s, got %+v, %v", tc.mime, result, err)
			}
		})
	}
}

func TestMediaPublicationRejectsSwappedStagingSymlink(t *testing.T) {
	root := mediaTestTempDir(t)
	ms, err := NewMediaStore(filepath.Join(root, "media"))
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	f, stage, err := ms.CreateStagingFile(4096)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(testPNG(t)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var destination string
	result, err := ms.verifyAndPublish(stage, 4096, nil, "image", "", func(pub PublishResult) error {
		destination = pub.AbsPath
		if err := os.Remove(stage); err != nil {
			return err
		}
		return os.Symlink(outside, stage)
	})
	if !errors.Is(err, ErrUnsafeMediaPath) || result != nil {
		t.Fatalf("swapped staging accepted: %+v, %v", result, err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsafe publication remains: %v", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "untouched" {
		t.Fatalf("outside target changed: %q, %v", got, err)
	}
}
