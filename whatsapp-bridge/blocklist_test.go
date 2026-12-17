package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBlockPolicyFailClosedOnMissingOrUnreadable(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.txt")

	pol, err := LoadBlockPolicy(missing)
	if err == nil {
		t.Fatalf("expected error for missing blocklist file, got nil")
	}
	if pol.IsReady() {
		t.Fatalf("expected policy not ready on missing file")
	}
	if !pol.IsBlocked("123456@s.whatsapp.net", "Benign Chat") {
		t.Fatalf("expected fail-closed behavior when policy failed to load")
	}

	// Nil policy must also fail closed
	var nilPol *BlockPolicy
	if !nilPol.IsBlocked("123456@s.whatsapp.net", "Benign") {
		t.Fatalf("expected nil policy to fail closed")
	}

	// Directory instead of file must fail closed
	dirPol, err := LoadBlockPolicy(dir)
	if err == nil {
		t.Fatalf("expected error for directory path, got nil")
	}
	if !dirPol.IsBlocked("123456@s.whatsapp.net", "Benign") {
		t.Fatalf("expected directory policy to fail closed")
	}
}

func TestBlockPolicyPrefixAndSubstringAndAliases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	content := `# comment line
   
62811111
secret@lid
Private Group
percent%literal_underscore
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	pol, err := LoadBlockPolicy(path)
	if err != nil {
		t.Fatalf("unexpected load error: %v", err)
	}
	if !pol.IsReady() {
		t.Fatalf("expected policy ready")
	}
	if got := pol.EntryCount(); got != 4 {
		t.Fatalf("expected 4 entries, got %d", got)
	}

	// Digits prefix matches JID prefix, including device-qualified JID
	if !pol.Check([]string{"62811111999@s.whatsapp.net"}, nil) {
		t.Fatalf("expected phone prefix to match")
	}
	if !pol.Check([]string{"62811111:4@s.whatsapp.net"}, nil) {
		t.Fatalf("expected device-qualified phone JID to match")
	}
	// Digits prefix must NOT match as name substring
	if pol.Check([]string{"999@s.whatsapp.net"}, []string{"Order 62811111"}) {
		t.Fatalf("digit JID rule should not match chat name")
	}

	// Exact @ entry matches LID prefix
	if !pol.Check([]string{"secret@lid"}, nil) {
		t.Fatalf("expected @lid rule to match")
	}
	if !pol.Check([]string{"12345@s.whatsapp.net", "secret@lid"}, nil) {
		t.Fatalf("expected alias JID to trigger block")
	}

	// Case-insensitive substring on name
	if !pol.Check([]string{"12345@g.us"}, []string{"My PRIVATE GROUP Chat"}) {
		t.Fatalf("expected case-insensitive substring name match")
	}
	// Name rule must NOT match JID
	if pol.Check([]string{"private group@g.us"}, []string{"Work"}) {
		t.Fatalf("name rule should not match JID")
	}

	// Literal SQL wildcard chars should match literally, not as wildcards
	if pol.Check([]string{"123@g.us"}, []string{"percentXliteralYunderscore"}) {
		t.Fatalf("wildcard characters must be matched literally")
	}
	if !pol.Check([]string{"123@g.us"}, []string{"prefix percent%literal_underscore suffix"}) {
		t.Fatalf("expected literal match for wildcard characters")
	}

	// Unblocked chat passes
	if pol.Check([]string{"999888@s.whatsapp.net"}, []string{"Public Engineering"}) {
		t.Fatalf("expected unblocked chat to pass")
	}
}

func TestBlockPolicyReloadFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte("# empty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadBlockPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if pol.IsBlocked("123@s.whatsapp.net", "Alice") {
		t.Fatalf("expected empty valid blocklist to allow")
	}

	// Remove file -> Reload fails closed
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := pol.Reload(); err == nil {
		t.Fatalf("expected reload error after file removal")
	}
	if !pol.IsBlocked("123@s.whatsapp.net", "Alice") {
		t.Fatalf("expected fail-closed after failed reload")
	}
}
