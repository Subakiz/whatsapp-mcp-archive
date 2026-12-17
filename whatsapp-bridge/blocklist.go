package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
)

// BlockEntry represents a single normalized rule from blocklist.txt.
// Entries starting with a digit or containing '@' match JID prefixes (exact literal prefix).
// All other entries match names as case-insensitive literal substrings.
type BlockEntry struct {
	Raw         string
	Lower       string
	IsJIDPrefix bool
}

// BlockPolicy enforces fail-closed blocklist evaluation across chats, senders,
// known identity aliases, and resolved names.
type BlockPolicy struct {
	mu      sync.RWMutex
	path    string
	entries []BlockEntry
	loaded  bool
	loadErr error
}

// LoadBlockPolicy reads and parses a blocklist file.
// Missing or unreadable files return an explicit error (fail-closed) rather than
// silently allowing all traffic.
func LoadBlockPolicy(path string) (*BlockPolicy, error) {
	entries, err := parseBlocklistFile(path)
	if err != nil {
		return &BlockPolicy{
			path:    path,
			loaded:  false,
			loadErr: err,
		}, err
	}
	return &BlockPolicy{
		path:    path,
		entries: entries,
		loaded:  true,
	}, nil
}

// NewBlockPolicyFromEntries builds an in-memory BlockPolicy (useful for tests).
func NewBlockPolicyFromEntries(lines []string) *BlockPolicy {
	entries := parseBlocklistLines(lines)
	return &BlockPolicy{
		entries: entries,
		loaded:  true,
	}
}

func parseBlocklistFile(path string) ([]BlockEntry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("blocklist path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("blocklist file unavailable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("blocklist path is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open blocklist file: %w", err)
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read blocklist file: %w", err)
	}
	return parseBlocklistLines(lines), nil
}

func parseBlocklistLines(lines []string) []BlockEntry {
	var out []BlockEntry
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		lower := strings.ToLower(l)
		isJID := isJIDPrefixEntry(lower)
		out = append(out, BlockEntry{
			Raw:         l,
			Lower:       lower,
			IsJIDPrefix: isJID,
		})
	}
	return out
}

func isJIDPrefixEntry(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsRune(s, '@') {
		return true
	}
	return s[0] >= '0' && s[0] <= '9'
}

// Reload re-reads the blocklist file from disk.
// On failure, the policy enters a fail-closed state until a valid file is loaded.
func (p *BlockPolicy) Reload() error {
	if p == nil {
		return fmt.Errorf("blocklist policy is nil")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reloadLocked()
}

func (p *BlockPolicy) reloadLocked() error {
	if p.path == "" {
		return nil
	}
	entries, err := parseBlocklistFile(p.path)
	if err != nil {
		p.loaded = false
		p.loadErr = err
		p.entries = nil
		return err
	}
	p.entries = entries
	p.loaded = true
	p.loadErr = nil
	return nil
}

// EntryCount returns the number of loaded rules (without exposing any rule content).
func (p *BlockPolicy) EntryCount() int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.entries)
}

// IsReady reports whether the policy was loaded cleanly.
func (p *BlockPolicy) IsReady() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.loaded && p.loadErr == nil
}

// Check evaluates whether any of the provided JIDs/aliases or names are blocked.
// If the policy is nil or failed to load, Check fails closed (returns true).
func (p *BlockPolicy) Check(jids []string, names []string) bool {
	if p == nil {
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.loaded || p.loadErr != nil {
		return true
	}
	return p.checkLocked(jids, names)
}

func (p *BlockPolicy) reloadAndCheck(jids, names []string) (bool, error) {
	if p == nil {
		return false, fmt.Errorf("blocklist policy is nil")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.reloadLocked(); err != nil {
		return false, err
	}
	if !p.loaded {
		return false, fmt.Errorf("blocklist policy is unavailable")
	}
	return p.checkLocked(jids, names), nil
}

func (p *BlockPolicy) checkLocked(jids []string, names []string) bool {
	if len(p.entries) == 0 {
		return false
	}

	normJIDs := make([]string, 0, len(jids)*2)
	for _, j := range jids {
		j = strings.ToLower(strings.TrimSpace(j))
		if j == "" {
			continue
		}
		normJIDs = append(normJIDs, j)
		// Strip device suffix (e.g., 12345:12@s.whatsapp.net -> 12345@s.whatsapp.net)
		// so exact full-JID entries also match device-qualified JIDs.
		if at := strings.IndexByte(j, '@'); at > 0 {
			userPart := j[:at]
			serverPart := j[at:]
			if colon := strings.IndexByte(userPart, ':'); colon > 0 {
				normJIDs = append(normJIDs, userPart[:colon]+serverPart)
			}
		}
	}

	normNames := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			normNames = append(normNames, n)
		}
	}

	for _, e := range p.entries {
		if e.IsJIDPrefix {
			for _, j := range normJIDs {
				if strings.HasPrefix(j, e.Lower) {
					return true
				}
				if bareSenderDigits(j) && (e.Lower == j+"@s.whatsapp.net" || e.Lower == j+"@lid") {
					return true
				}
			}
		} else {
			for _, n := range normNames {
				if strings.Contains(n, e.Lower) {
					return true
				}
			}
		}
	}
	return false
}

// IsBlocked is a convenience helper checking a single JID and name.
func (p *BlockPolicy) IsBlocked(jid, name string) bool {
	return p.Check([]string{jid}, []string{name})
}
