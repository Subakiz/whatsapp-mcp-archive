package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	ErrMediaTooLarge   = errors.New("media exceeds maximum allowed size")
	ErrIntegrityFailed = errors.New("media integrity verification failed")
	ErrUnsafeMediaPath = errors.New("unsafe media path or symlink detected")
	ErrEmptyMediaFile  = errors.New("media file is empty")
)

// MediaStore manages safe staging, verification, and atomic publication of
// archived media files under <root>/ab/cd/<random-id><ext> with 0600/0700 perms.
type MediaStore struct {
	rootDir string
}

// NewMediaStore creates and opens each component relative to its parent so a
// swapped symlink cannot redirect creation or permission changes.
func NewMediaStore(rootDir string) (*MediaStore, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, fmt.Errorf("media root directory is empty")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	root, err := openMediaDirectory(absRoot, true)
	if err != nil {
		return nil, fmt.Errorf("create media root: %w", err)
	}
	defer root.Close()
	if err := root.Chmod(0700); err != nil {
		return nil, err
	}
	partial, err := openMediaChildDirectory(root, ".partial", true)
	if err != nil {
		return nil, err
	}
	defer partial.Close()
	if err := partial.Chmod(0700); err != nil {
		return nil, err
	}
	return &MediaStore{rootDir: absRoot}, nil
}

func (ms *MediaStore) RootDir() string {
	return ms.rootDir
}

// ApplyRestrictiveUmask sets umask 077 for the bridge process.
func ApplyRestrictiveUmask() {
	syscall.Umask(0o077)
}

func openMediaDirectory(path string, create bool) (*os.File, error) {
	dir, err := os.Open(string(filepath.Separator))
	if err != nil || path == string(filepath.Separator) {
		return dir, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		next, err := openMediaChildDirectory(dir, component, create)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func openMediaChildDirectory(dir *os.File, component string, create bool) (*os.File, error) {
	if create {
		err := unix.Mkdirat(int(dir.Fd()), component, 0700)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
	}
	return openMediaChild(dir, component, unix.O_RDONLY|unix.O_DIRECTORY, 0)
}

func openMediaChild(dir *os.File, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return nil, ErrUnsafeMediaPath
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func mkdirMediaPath(path string) error {
	dir, err := openMediaDirectory(path, true)
	if err != nil {
		return err
	}
	return dir.Close()
}

func (ms *MediaStore) openPartialDirectory() (*os.File, error) {
	root, err := openMediaDirectory(ms.rootDir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openMediaChildDirectory(root, ".partial", false)
}

// CleanupPartials removes abandoned staging files at startup.
func (ms *MediaStore) CleanupPartials() (int, error) {
	dir, err := ms.openPartialDirectory()
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, name := range names {
		if err := unix.Unlinkat(int(dir.Fd()), name, 0); err == nil {
			removed++
		}
	}
	return removed, nil
}

// CreateStagingFile opens a new 0600 file with a strict streaming size cap.
func (ms *MediaStore) CreateStagingFile(maxStreamBytes int64) (*BoundedFile, string, error) {
	dir, err := ms.openPartialDirectory()
	if err != nil {
		return nil, "", err
	}
	defer dir.Close()
	id, err := randomHexID(16)
	if err != nil {
		return nil, "", err
	}
	name := id + ".part"
	f, err := openMediaChild(dir, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, 0600)
	if err != nil {
		return nil, "", fmt.Errorf("create staging file: %w", err)
	}
	return NewBoundedFile(f, maxStreamBytes), filepath.Join(ms.rootDir, ".partial", name), nil
}

func (ms *MediaStore) removeStage(path string) error {
	if filepath.Dir(path) != filepath.Join(ms.rootDir, ".partial") {
		return ErrUnsafeMediaPath
	}
	dir, err := ms.openPartialDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.Unlinkat(int(dir.Fd()), filepath.Base(path), 0)
}

// PublishResult describes an atomically published, verified media file.
type PublishResult struct {
	RelPath      string
	AbsPath      string
	ActualBytes  int64
	ActualSHA256 string
	DetectedMIME string
}

// VerifyAndPublish verifies file size, optional expected SHA-256, and magic-byte
// MIME classification, then atomically renames the staged file into
// <root>/ab/cd/<random-id><safe-ext> with 0600 permissions.
// On any error, the staged file is removed and nothing is published.
func (ms *MediaStore) VerifyAndPublish(stagePath string, maxPlaintextBytes int64, expectedSHA256 []byte, mediaKind, declaredMIME string) (*PublishResult, error) {
	return ms.verifyAndPublish(stagePath, maxPlaintextBytes, expectedSHA256, mediaKind, declaredMIME, nil)
}

func (ms *MediaStore) verifyAndPublish(stagePath string, maxPlaintextBytes int64, expectedSHA256 []byte, mediaKind, _ string, beforeRename func(PublishResult) error) (*PublishResult, error) {
	if filepath.Dir(stagePath) != filepath.Join(ms.rootDir, ".partial") {
		return nil, ErrUnsafeMediaPath
	}
	stageName := filepath.Base(stagePath)
	root, err := openMediaDirectory(ms.rootDir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	partial, err := openMediaChildDirectory(root, ".partial", false)
	if err != nil {
		return nil, err
	}
	defer partial.Close()
	defer unix.Unlinkat(int(partial.Fd()), stageName, 0)

	f, err := openMediaChild(partial, stageName, unix.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged file for verification: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat staged file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrUnsafeMediaPath
	}
	if fi.Size() <= 0 {
		return nil, ErrEmptyMediaFile
	}
	if maxPlaintextBytes > 0 && fi.Size() > maxPlaintextBytes {
		return nil, ErrMediaTooLarge
	}

	// Stream hash + sniff magic header bytes in one pass.
	hasher := sha256.New()
	var header [512]byte
	hn, readErr := io.ReadFull(f, header[:])
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("read staged header: %w", readErr)
	}
	if hn > 0 {
		hasher.Write(header[:hn])
	}
	rem, copyErr := io.Copy(hasher, f)
	if copyErr != nil {
		return nil, fmt.Errorf("hash staged file: %w", copyErr)
	}
	actualSize := int64(hn) + rem
	if actualSize <= 0 {
		return nil, ErrEmptyMediaFile
	}
	if maxPlaintextBytes > 0 && actualSize > maxPlaintextBytes {
		return nil, ErrMediaTooLarge
	}

	sum := hasher.Sum(nil)
	if len(expectedSHA256) == 32 && subtle.ConstantTimeCompare(sum, expectedSHA256) != 1 {
		return nil, ErrIntegrityFailed
	}

	detectedMIME := detectMediaMIME(f, actualSize, header[:hn])
	if !compatibleMediaMIME(mediaKind, detectedMIME) {
		return nil, ErrIntegrityFailed
	}
	if err := f.Chmod(0600); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("fsync staged file: %w", err)
	}
	ext := SafeExtensionForMIME(mediaKind, detectedMIME)
	randID, err := randomHexID(16)
	if err != nil {
		return nil, err
	}
	dir1, dir2 := randID[0:2], randID[2:4]
	parent, err := openMediaChildDirectory(root, dir1, true)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	shard, err := openMediaChildDirectory(parent, dir2, true)
	if err != nil {
		return nil, err
	}
	defer shard.Close()

	fileName := randID + ext
	relDest := filepath.ToSlash(filepath.Join(dir1, dir2, fileName))
	result := PublishResult{
		RelPath: relDest, AbsPath: filepath.Join(ms.rootDir, relDest), ActualBytes: actualSize,
		ActualSHA256: hex.EncodeToString(sum), DetectedMIME: detectedMIME,
	}
	if beforeRename != nil {
		if err := beforeRename(result); err != nil {
			return nil, err
		}
	}
	if err := unix.Renameat(int(partial.Fd()), stageName, int(shard.Fd()), fileName); err != nil {
		return nil, fmt.Errorf("atomic rename media file: %w", err)
	}
	// Check the final directory entry against the verified descriptor. Opening
	// a swapped symlink is prohibited even if it points inside the media root.
	published, err := openMediaChild(shard, fileName, unix.O_RDONLY, 0)
	if err == nil {
		var current os.FileInfo
		current, err = published.Stat()
		published.Close()
		if err == nil && !os.SameFile(fi, current) {
			err = ErrUnsafeMediaPath
		}
	}
	if err != nil {
		_ = unix.Unlinkat(int(shard.Fd()), fileName, 0)
		return nil, err
	}
	for _, dir := range []*os.File{shard, parent, root} {
		if err := dir.Sync(); err != nil {
			return &result, err
		}
	}
	return &result, nil
}

func (ms *MediaStore) openPublishedParent(relPath string) (*os.File, string, error) {
	if relPath == "" || strings.ContainsAny(relPath, "\x00\\") || filepath.IsAbs(relPath) {
		return nil, "", ErrUnsafeMediaPath
	}
	parts := strings.Split(relPath, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || part == ".partial" {
			return nil, "", ErrUnsafeMediaPath
		}
	}
	root, err := openMediaDirectory(ms.rootDir, false)
	if err != nil {
		return nil, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := openMediaChildDirectory(root, part, false)
		root.Close()
		if err != nil {
			return nil, "", err
		}
		root = next
	}
	return root, parts[len(parts)-1], nil
}

// ResolveSafeRelativePath checks that the response names a regular cache file.
// The pathname can be changed after this check, so filesystem operations use
// their own directory-relative, no-follow access.
func (ms *MediaStore) ResolveSafeRelativePath(relPath string) (string, error) {
	dir, name, err := ms.openPublishedParent(relPath)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	f, err := openMediaChild(dir, name, unix.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", ErrUnsafeMediaPath
	}
	return filepath.Join(ms.rootDir, relPath), nil
}

func (ms *MediaStore) removePublished(relPath string) error {
	dir, name, err := ms.openPublishedParent(relPath)
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.Unlinkat(int(dir.Fd()), name, 0)
}

func DetectMediaMIME(header []byte, _, _ string) string {
	return detectMediaMIME(bytes.NewReader(header), int64(len(header)), header)
}

func detectMediaMIME(file io.ReaderAt, size int64, header []byte) string {
	switch {
	case len(header) >= 12 && string(header[:4]) == "RIFF" && string(header[8:12]) == "WEBP":
		return "image/webp"
	case bytes.HasPrefix(header, []byte("OggS")):
		return "audio/ogg"
	case bytes.HasPrefix(header, []byte("%PDF-")):
		return "application/pdf"
	case bytes.HasPrefix(header, []byte("#!AMR\n")):
		return "audio/amr"
	case bytes.HasPrefix(header, []byte("PK\x05\x06")):
		return classifyOfficeZIP(file, size)
	case len(header) >= 12 && string(header[4:8]) == "ftyp":
		return classifyMP4(file, size)
	case bytes.HasPrefix(header, []byte("MZ")), bytes.HasPrefix(header, []byte("\x7fELF")),
		bytes.HasPrefix(header, []byte("#!")), bytes.HasPrefix(header, []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(header, []byte{0xfe, 0xed, 0xfa, 0xcf}), bytes.HasPrefix(header, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(header, []byte{0xfe, 0xed, 0xfa, 0xce}), bytes.HasPrefix(header, []byte{0xca, 0xfe, 0xba, 0xbe}), len(header) == 0:
		return ""
	}
	mime := normalizeMIME(http.DetectContentType(header))
	if mime == "application/zip" {
		return classifyOfficeZIP(file, size)
	}
	return mime
}

type mp4Tracks struct {
	heic, audio, video bool
}

func classifyMP4(file io.ReaderAt, size int64) string {
	budget := 4096
	var tracks mp4Tracks
	if !scanMP4Boxes(file, 0, size, "", &budget, &tracks) {
		return "application/octet-stream"
	}
	switch {
	case tracks.video:
		return "video/mp4"
	case tracks.audio:
		return "audio/mp4"
	case tracks.heic:
		return "image/heic"
	default:
		return "application/octet-stream"
	}
}

func scanMP4Boxes(file io.ReaderAt, offset, end int64, parent string, budget *int, tracks *mp4Tracks) bool {
	for offset < end {
		if *budget == 0 || end-offset < 8 {
			return false
		}
		*budget--
		var box [16]byte
		if _, err := file.ReadAt(box[:8], offset); err != nil {
			return false
		}
		kind := string(box[4:8])
		length, head := int64(binary.BigEndian.Uint32(box[:4])), int64(8)
		switch length {
		case 0:
			length = end - offset
		case 1:
			if end-offset < 16 {
				return false
			}
			if _, err := file.ReadAt(box[8:16], offset+8); err != nil {
				return false
			}
			length, head = int64(binary.BigEndian.Uint64(box[8:16])), 16
		}
		if length < head || length > end-offset {
			return false
		}
		data, next := offset+head, offset+length
		switch {
		case parent == "" && kind == "ftyp":
			if next-data < 8 || next-data > 1024 || (next-data)%4 != 0 {
				return false
			}
			brands := make([]byte, next-data)
			if _, err := file.ReadAt(brands, data); err != nil {
				return false
			}
			for i := 0; i < len(brands); i += 4 {
				if i == 4 { // Minor version.
					continue
				}
				switch string(brands[i : i+4]) {
				case "heic", "heix", "mif1":
					tracks.heic = true
				}
			}
		case (parent == "" && kind == "moov") || (parent == "moov" && kind == "trak") ||
			(parent == "trak" && kind == "mdia"):
			if !scanMP4Boxes(file, data, next, kind, budget, tracks) {
				return false
			}
		case parent == "mdia" && kind == "hdlr":
			var handler [12]byte
			if next-data < int64(len(handler)) {
				return false
			}
			if _, err := file.ReadAt(handler[:], data); err != nil {
				return false
			}
			switch string(handler[8:12]) {
			case "vide":
				tracks.video = true
			case "soun":
				tracks.audio = true
			}
		}
		offset = next
	}
	return true
}

const zipEntryLimit = 2000

func classifyOfficeZIP(file io.ReaderAt, size int64) string {
	if !boundedZIPDirectory(file, size) {
		return "application/zip"
	}
	zr, err := zip.NewReader(file, size)
	if err != nil || len(zr.File) > zipEntryLimit {
		return "application/zip"
	}
	var manifest bool
	var mime string
	for _, entry := range zr.File {
		if !entry.Mode().IsRegular() {
			continue
		}
		var candidate string
		switch entry.Name {
		case "[Content_Types].xml":
			manifest = true
		case "word/document.xml":
			candidate = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
		case "xl/workbook.xml":
			candidate = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
		case "ppt/presentation.xml":
			candidate = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
		}
		if candidate != "" {
			if mime != "" {
				return "application/zip"
			}
			mime = candidate
		}
	}
	if manifest && mime != "" {
		return mime
	}
	return "application/zip"
}

// Validate the actual central-directory entry count before archive/zip allocates
// and reads it. ZIP64 and multi-disk archives remain generic ZIP.
func boundedZIPDirectory(file io.ReaderAt, size int64) bool {
	tail := make([]byte, min(size, 22+65535))
	if _, err := file.ReadAt(tail, size-int64(len(tail))); err != nil {
		return false
	}
	end := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if end < 0 || len(tail)-end < 22 {
		return false
	}
	record := tail[end:]
	entries := int(binary.LittleEndian.Uint16(record[10:12]))
	if entries > zipEntryLimit || binary.LittleEndian.Uint32(record[4:8]) != 0 ||
		int(binary.LittleEndian.Uint16(record[8:10])) != entries ||
		int(binary.LittleEndian.Uint16(record[20:22])) != len(record)-22 {
		return false
	}
	offset := int64(binary.LittleEndian.Uint32(record[16:20]))
	limit := size - int64(len(record))
	if offset+int64(binary.LittleEndian.Uint32(record[12:16])) != limit {
		return false
	}
	for range entries {
		var entry [46]byte
		if limit-offset < int64(len(entry)) {
			return false
		}
		if _, err := file.ReadAt(entry[:], offset); err != nil || string(entry[:4]) != "PK\x01\x02" {
			return false
		}
		offset += int64(len(entry)) + int64(binary.LittleEndian.Uint16(entry[28:30])) +
			int64(binary.LittleEndian.Uint16(entry[30:32])) + int64(binary.LittleEndian.Uint16(entry[32:34]))
	}
	return offset == limit
}

func compatibleMediaMIME(kind, mime string) bool {
	switch kind {
	case "image", "sticker":
		return mime == "image/jpeg" || mime == "image/png" || mime == "image/webp" || mime == "image/gif"
	case "audio", "ptt":
		return strings.HasPrefix(mime, "audio/") || mime == "application/ogg"
	case "video", "ptv":
		return strings.HasPrefix(mime, "video/")
	case "document":
		switch mime {
		case "application/pdf", "application/zip", "text/plain",
			"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
			"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
			"application/vnd.openxmlformats-officedocument.presentationml.presentation":
			return true
		}
		return strings.HasPrefix(mime, "image/") || strings.HasPrefix(mime, "audio/") || strings.HasPrefix(mime, "video/")
	default:
		return false
	}
}

func normalizeMIME(m string) string {
	m = strings.TrimSpace(strings.ToLower(m))
	if idx := strings.IndexByte(m, ';'); idx >= 0 {
		m = strings.TrimSpace(m[:idx])
	}
	return m
}

// SafeExtensionForMIME maps MIME types and media kinds to a fixed allowlist of
// safe lowercase file extensions, ignoring untrusted user filenames.
func SafeExtensionForMIME(mediaKind, mimeType string) string {
	m := normalizeMIME(mimeType)
	switch m {
	case "image/jpeg", "image/jpg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/webp":
		return ".webp"
	case "image/gif":
		return ".gif"
	case "image/heic", "image/heif":
		return ".heic"
	case "video/mp4":
		return ".mp4"
	case "video/quicktime":
		return ".mov"
	case "video/webm":
		return ".webm"
	case "audio/ogg", "application/ogg":
		return ".ogg"
	case "audio/mpeg", "audio/mp3":
		return ".mp3"
	case "audio/mp4", "audio/m4a", "audio/x-m4a":
		return ".m4a"
	case "audio/aac":
		return ".aac"
	case "audio/amr":
		return ".amr"
	case "audio/wav", "audio/x-wav":
		return ".wav"
	case "application/pdf":
		return ".pdf"
	case "text/plain":
		return ".txt"
	case "text/csv":
		return ".csv"
	case "application/json":
		return ".json"
	case "application/zip":
		return ".zip"
	case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
		return ".docx"
	case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
		return ".xlsx"
	case "application/vnd.openxmlformats-officedocument.presentationml.presentation":
		return ".pptx"
	}

	switch strings.ToLower(mediaKind) {
	case "image":
		return ".jpg"
	case "sticker":
		return ".webp"
	case "video", "ptv":
		return ".mp4"
	case "audio", "ptt":
		return ".ogg"
	default:
		return ".bin"
	}
}

func randomHexID(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// BoundedFile wraps *os.File to satisfy whatsmeow.File while strictly enforcing
// an upper byte bound on every Write, WriteAt, and Truncate call.
type BoundedFile struct {
	f        *os.File
	maxBytes int64
	pos      int64
	size     int64
}

func NewBoundedFile(f *os.File, maxBytes int64) *BoundedFile {
	return &BoundedFile{
		f:        f,
		maxBytes: maxBytes,
	}
}

func (b *BoundedFile) Read(p []byte) (int, error) {
	n, err := b.f.Read(p)
	b.pos += int64(n)
	return n, err
}

func (b *BoundedFile) ReadAt(p []byte, off int64) (int, error) {
	return b.f.ReadAt(p, off)
}

func (b *BoundedFile) Write(p []byte) (int, error) {
	if b.maxBytes > 0 && b.pos+int64(len(p)) > b.maxBytes {
		return 0, ErrMediaTooLarge
	}
	n, err := b.f.Write(p)
	b.pos += int64(n)
	if b.pos > b.size {
		b.size = b.pos
	}
	return n, err
}

func (b *BoundedFile) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative write offset")
	}
	if b.maxBytes > 0 && off+int64(len(p)) > b.maxBytes {
		return 0, ErrMediaTooLarge
	}
	n, err := b.f.WriteAt(p, off)
	if off+int64(n) > b.size {
		b.size = off + int64(n)
	}
	return n, err
}

func (b *BoundedFile) Seek(offset int64, whence int) (int64, error) {
	newPos, err := b.f.Seek(offset, whence)
	if err == nil {
		b.pos = newPos
	}
	return newPos, err
}

func (b *BoundedFile) Truncate(size int64) error {
	if size < 0 {
		return fmt.Errorf("negative truncate size")
	}
	if b.maxBytes > 0 && size > b.maxBytes {
		return ErrMediaTooLarge
	}
	if err := b.f.Truncate(size); err != nil {
		return err
	}
	b.size = size
	return nil
}

func (b *BoundedFile) Stat() (os.FileInfo, error) {
	return b.f.Stat()
}

func (b *BoundedFile) Close() error {
	return b.f.Close()
}
