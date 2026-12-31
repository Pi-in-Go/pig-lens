package piglens

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LineRange represents an inclusive 1-based line interval [Start, End].
// End == 0 means "through EOF".
type LineRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// ReadEvidence captures proof that a file (or range of it) was read at a known state.
type ReadEvidence struct {
	Path      string      `json:"path"`
	SHA256    string      `json:"sha256"`
	ModTime   time.Time   `json:"modTime"`
	Size      int64       `json:"size"`
	FullRead  bool        `json:"fullRead"`
	Ranges    []LineRange `json:"ranges,omitempty"`
	ReadAt    time.Time   `json:"readAt"`
	Source    string      `json:"source"` // "read" | "read_symbol" | "read_enclosing"
	ToolCalls int         `json:"toolCalls"`
}

// ReadGuardDecision is the verdict returned by CheckEdit.
type ReadGuardDecision struct {
	Allowed bool   `json:"allowed"`
	Warn    bool   `json:"warn"`
	Reason  string `json:"reason,omitempty"`
}

// ReadGuard tracks per-file read evidence and enforces read-before-edit rules.
type ReadGuard struct {
	mu          sync.RWMutex
	evidence    map[string]*ReadEvidence
	oneShotPass map[string]bool
	blocks      int
	warnings    int
}

// NewReadGuard constructs an empty ReadGuard.
func NewReadGuard() *ReadGuard {
	return &ReadGuard{
		evidence:    make(map[string]*ReadEvidence),
		oneShotPass: make(map[string]bool),
	}
}

// RecordRead records read evidence for path from a read / read_symbol / read_enclosing tool result.
// startLine and endLine are 1-based inclusive; pass (0, 0) for full-file read.
func (g *ReadGuard) RecordRead(cwd, rawPath, source string, startLine, endLine int) error {
	abs := resolvePath(cwd, rawPath)
	if abs == "" {
		return fmt.Errorf("empty path")
	}
	info, err := os.Stat(abs)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return nil
	}
	hash, err := hashFileSHA256(abs)
	if err != nil {
		return err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	ev, exists := g.evidence[abs]
	if !exists || ev.SHA256 != hash {
		ev = &ReadEvidence{
			Path:   abs,
			SHA256: hash,
		}
		g.evidence[abs] = ev
	}
	ev.ModTime = info.ModTime()
	ev.Size = info.Size()
	ev.ReadAt = time.Now()
	if source != "" {
		ev.Source = source
	}
	ev.ToolCalls++

	if startLine <= 0 && endLine <= 0 {
		ev.FullRead = true
		ev.Ranges = nil
	} else {
		if startLine < 1 {
			startLine = 1
		}
		ev.Ranges = mergeLineRanges(ev.Ranges, LineRange{Start: startLine, End: endLine})
	}
	return nil
}

// RecordWrite updates read evidence after an agent-authored write/edit succeeds
// so subsequent edits to the file the agent just wrote are not falsely treated as stale.
func (g *ReadGuard) RecordWrite(cwd, rawPath string) {
	abs := resolvePath(cwd, rawPath)
	if abs == "" {
		return
	}
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() {
		return
	}
	hash, err := hashFileSHA256(abs)
	if err != nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.evidence[abs] = &ReadEvidence{
		Path:      abs,
		SHA256:    hash,
		ModTime:   info.ModTime(),
		Size:      info.Size(),
		FullRead:  true,
		ReadAt:    time.Now(),
		Source:    "write",
		ToolCalls: 1,
	}
}

// AllowEditOnce arms a one-shot read-guard exemption for rawPath (via /lens-allow-edit <path>).
func (g *ReadGuard) AllowEditOnce(cwd, rawPath string) string {
	abs := resolvePath(cwd, rawPath)
	if abs == "" {
		return ""
	}
	g.mu.Lock()
	g.oneShotPass[abs] = true
	g.mu.Unlock()
	return abs
}

// readOnlyToolNames are Pi's read-only tools. They never edit files and must
// never be mistaken for editing tools even when another program changes a file
// while one of them runs (upstream pi-lens #6721).
var readOnlyToolNames = map[string]struct{}{
	"read":           {},
	"read_symbol":    {},
	"read_enclosing": {},
	"grep":           {},
	"find":           {},
	"ls":             {},
	"todo":           {},
}

func normalizeToolName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// IsReadOnlyToolName reports whether name is a Pi read-only tool.
func IsReadOnlyToolName(name string) bool {
	_, ok := readOnlyToolNames[normalizeToolName(name)]
	return ok
}

// IsEditToolName reports whether name is a built-in mutating tool (edit/write).
func IsEditToolName(name string) bool {
	switch normalizeToolName(name) {
	case "edit", "write":
		return true
	default:
		return false
	}
}

// CheckEdit evaluates whether toolName ("edit" or "write") on rawPath is permitted.
func (g *ReadGuard) CheckEdit(cfg LensConfig, cwd, toolName, rawPath string) ReadGuardDecision {
	if !cfg.Enabled || !cfg.ReadGuardEnabled() {
		return ReadGuardDecision{Allowed: true}
	}
	toolName = normalizeToolName(toolName)
	if IsReadOnlyToolName(toolName) {
		return ReadGuardDecision{Allowed: true}
	}
	// Full-file replacement ("write") is always exempt per upstream pi-lens semantics.
	if toolName != "edit" {
		return ReadGuardDecision{Allowed: true}
	}
	abs := resolvePath(cwd, rawPath)
	if abs == "" {
		return ReadGuardDecision{Allowed: true}
	}

	// Check one-shot /lens-allow-edit exemption first.
	g.mu.Lock()
	if g.oneShotPass[abs] {
		delete(g.oneShotPass, abs)
		g.mu.Unlock()
		return ReadGuardDecision{Allowed: true}
	}
	ev := g.evidence[abs]
	g.mu.Unlock()

	// Determine effective mode for this file (exemptions: *.md warn, *.txt/*.log allow).
	mode := effectiveReadGuardMode(cfg.ReadGuard, rawPath)
	if mode == "allow" {
		return ReadGuardDecision{Allowed: true}
	}

	// Non-existent files cannot be pre-read; allow creation.
	info, err := os.Stat(abs)
	if os.IsNotExist(err) {
		return ReadGuardDecision{Allowed: true}
	}
	if err != nil || info.IsDir() {
		return ReadGuardDecision{Allowed: true}
	}

	relDisplay := displayRelPath(cwd, abs)

	if ev == nil {
		reason := fmt.Sprintf(
			"read-guard: %s has not been read yet. Read it first with read / read_symbol, or run /lens-allow-edit %s for a one-shot exemption.",
			relDisplay, relDisplay,
		)
		return g.applyMode(mode, reason)
	}

	// Check if file was modified on disk since read (content-hash verified so no-op mtime touches don't false-positive).
	if info.Size() != ev.Size || !info.ModTime().Equal(ev.ModTime) {
		currentHash, err := hashFileSHA256(abs)
		if err == nil && currentHash != ev.SHA256 {
			reason := fmt.Sprintf(
				"read-guard: %s was modified on disk since it was last read (hash changed). Re-read the file before editing, or run /lens-allow-edit %s.",
				relDisplay, relDisplay,
			)
			return g.applyMode(mode, reason)
		}
	}

	return ReadGuardDecision{Allowed: true}
}

func (g *ReadGuard) applyMode(mode, reason string) ReadGuardDecision {
	g.mu.Lock()
	defer g.mu.Unlock()
	if mode == "warn" {
		g.warnings++
		return ReadGuardDecision{Allowed: true, Warn: true, Reason: reason}
	}
	g.blocks++
	return ReadGuardDecision{Allowed: false, Reason: reason}
}

// Stats returns (trackedFiles, blocks, warnings).
func (g *ReadGuard) Stats() (int, int, int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.evidence), g.blocks, g.warnings
}

// Evidence returns a snapshot of the read evidence for rawPath, if any.
func (g *ReadGuard) Evidence(cwd, rawPath string) (ReadEvidence, bool) {
	abs := resolvePath(cwd, rawPath)
	g.mu.RLock()
	defer g.mu.RUnlock()
	ev, ok := g.evidence[abs]
	if !ok || ev == nil {
		return ReadEvidence{}, false
	}
	cp := *ev
	if len(ev.Ranges) > 0 {
		cp.Ranges = append([]LineRange(nil), ev.Ranges...)
	}
	return cp, true
}

func effectiveReadGuardMode(cfg ReadGuardConfig, rawPath string) string {
	base := filepath.Base(rawPath)
	norm := filepath.ToSlash(rawPath)
	for _, ex := range cfg.Exemptions {
		if matchGlob(ex.Pattern, norm) || matchGlob(ex.Pattern, base) {
			if ex.Mode != "" {
				return ex.Mode
			}
		}
	}
	if cfg.Mode != "" {
		return cfg.Mode
	}
	return "block"
}

func mergeLineRanges(existing []LineRange, add LineRange) []LineRange {
	out := make([]LineRange, 0, len(existing)+1)
	merged := false
	for _, r := range existing {
		if rangesOverlapOrTouch(r, add) {
			if add.Start < r.Start {
				r.Start = add.Start
			}
			if r.End == 0 || add.End == 0 {
				r.End = 0
			} else if add.End > r.End {
				r.End = add.End
			}
			add = r
			merged = true
			continue
		}
		out = append(out, r)
	}
	out = append(out, add)
	_ = merged
	return out
}

func rangesOverlapOrTouch(a, b LineRange) bool {
	if a.End == 0 && b.End == 0 {
		return true
	}
	if a.End == 0 {
		return b.End >= a.Start-1
	}
	if b.End == 0 {
		return a.End >= b.Start-1
	}
	return a.Start <= b.End+1 && b.Start <= a.End+1
}

func resolvePath(cwd, rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Clean(abs)
}

func displayRelPath(cwd, absPath string) string {
	if cwd == "" {
		return absPath
	}
	if rel, err := filepath.Rel(cwd, absPath); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return absPath
}

func hashFileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
