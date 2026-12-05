package piglens

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Severity levels for diagnostics.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
	SeverityInfo    = "info"
)

// Diagnostic is a structured finding emitted by secrets scan, linters, or structural checks.
type Diagnostic struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column,omitempty"`
	Severity string `json:"severity"` // "error" | "warning" | "info"
	Rule     string `json:"rule"`
	Source   string `json:"source"` // "secrets" | "go-syntax" | "go-vet" | "complexity" | "fan-out" | "oxlint" | "ruff" | "ast-grep" | ...
	Message  string `json:"message"`
	Blocking bool   `json:"blocking"`
}

// InlineBlockerRecord records active blocking diagnostics for a single file,
// guarded by a monotonic write token so stale pipelines cannot retire newer blockers.
type InlineBlockerRecord struct {
	File       string       `json:"file"`
	WriteToken uint64       `json:"writeToken"`
	Turn       int          `json:"turn"`
	FileSHA256 string       `json:"fileSha256,omitempty"`
	Runners    []string     `json:"runners,omitempty"`
	Items      []Diagnostic `json:"items"`
	RecordedAt time.Time    `json:"recordedAt"`
}

// DiagnosticDisposition records a user/agent suppression or mark from lens_diagnostic_mark.
type DiagnosticDisposition struct {
	Key    string    `json:"key"`
	File   string    `json:"file"`
	Rule   string    `json:"rule"`
	Line   int       `json:"line,omitempty"`
	Status string    `json:"status"` // "ignored" | "accepted" | "wontfix" | "resolved"
	Reason string    `json:"reason,omitempty"`
	SetAt  time.Time `json:"setAt"`
}

// BlockerStore manages per-file inline blockers, write-ordering tokens,
// diagnostic dispositions, turn-end replays, and context-injection queue.
type BlockerStore struct {
	mu           sync.RWMutex
	writeSeq     uint64
	currentTurn  int
	blockers     map[string]*InlineBlockerRecord
	allDiags     map[string][]Diagnostic
	dispositions map[string]DiagnosticDisposition
	contextQueue []string
	totalSeen    int
	totalCleared int
}

// NewBlockerStore initializes an empty BlockerStore.
func NewBlockerStore() *BlockerStore {
	return &BlockerStore{
		blockers:     make(map[string]*InlineBlockerRecord),
		allDiags:     make(map[string][]Diagnostic),
		dispositions: make(map[string]DiagnosticDisposition),
	}
}

// NextWriteToken allocates a monotonically increasing write-ordering token.
func (s *BlockerStore) NextWriteToken() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeSeq++
	return s.writeSeq
}

// AdvanceTurn increments the active turn counter.
func (s *BlockerStore) AdvanceTurn() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentTurn++
	return s.currentTurn
}

// CurrentTurn returns the current turn number.
func (s *BlockerStore) CurrentTurn() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentTurn
}

// MarkDisposition records a suppression/disposition for a diagnostic (file+rule+optional line).
func (s *BlockerStore) MarkDisposition(file, rule string, line int, status, reason string) DiagnosticDisposition {
	normFile := normalizeFileKey(file)
	key := dispositionKey(normFile, rule, line)
	disp := DiagnosticDisposition{
		Key:    key,
		File:   normFile,
		Rule:   strings.TrimSpace(rule),
		Line:   line,
		Status: strings.TrimSpace(status),
		Reason: strings.TrimSpace(reason),
		SetAt:  time.Now(),
	}
	s.mu.Lock()
	s.dispositions[key] = disp
	// Also prune matching rows from active blockers immediately.
	if rec, ok := s.blockers[normFile]; ok {
		kept := s.filterUnlocked(rec.Items)
		if len(kept) == 0 {
			delete(s.blockers, normFile)
			s.totalCleared++
		} else {
			rec.Items = kept
		}
	}
	s.mu.Unlock()
	return disp
}

// FilterDiagnostics removes diagnostics suppressed by dispositions or config rules.
func (s *BlockerStore) FilterDiagnostics(cfg LensConfig, diags []Diagnostic) []Diagnostic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Diagnostic, 0, len(diags))
	for _, d := range diags {
		if cfg.IsRuleDisabled(d.Rule, d.File) {
			continue
		}
		if s.isSuppressedUnlocked(d) {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (s *BlockerStore) filterUnlocked(diags []Diagnostic) []Diagnostic {
	out := make([]Diagnostic, 0, len(diags))
	for _, d := range diags {
		if !s.isSuppressedUnlocked(d) {
			out = append(out, d)
		}
	}
	return out
}

func (s *BlockerStore) isSuppressedUnlocked(d Diagnostic) bool {
	normFile := normalizeFileKey(d.File)
	if disp, ok := s.dispositions[dispositionKey(normFile, d.Rule, d.Line)]; ok && isSuppressingStatus(disp.Status) {
		return true
	}
	if disp, ok := s.dispositions[dispositionKey(normFile, d.Rule, 0)]; ok && isSuppressingStatus(disp.Status) {
		return true
	}
	return false
}

func isSuppressingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ignored", "accepted", "wontfix", "resolved", "suppressed":
		return true
	default:
		return false
	}
}

// ApplyCheckResult updates diagnostics and blocker state for file, respecting writeToken ordering.
// If blocking diagnostics are empty and writeToken >= existing token, any active blocker for file is retired.
// Returns true if this result was applied (not stale).
func (s *BlockerStore) ApplyCheckResult(file string, writeToken uint64, fileSHA string, runners []string, diags []Diagnostic) bool {
	normFile := normalizeFileKey(file)
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.blockers[normFile]; ok && writeToken < existing.WriteToken {
		// Stale pipeline result: never overwrite or retire a newer write's blocker.
		return false
	}

	filtered := s.filterUnlocked(diags)
	if len(filtered) == 0 {
		delete(s.allDiags, normFile)
	} else {
		s.allDiags[normFile] = append([]Diagnostic(nil), filtered...)
	}

	var blocking []Diagnostic
	for _, d := range filtered {
		if d.Blocking || d.Severity == SeverityError {
			d.Blocking = true
			blocking = append(blocking, d)
		}
	}

	if len(blocking) == 0 {
		if _, had := s.blockers[normFile]; had {
			delete(s.blockers, normFile)
			s.totalCleared++
		}
		return true
	}

	s.totalSeen += len(blocking)
	s.blockers[normFile] = &InlineBlockerRecord{
		File:       normFile,
		WriteToken: writeToken,
		Turn:       s.currentTurn,
		FileSHA256: fileSHA,
		Runners:    append([]string(nil), runners...),
		Items:      blocking,
		RecordedAt: time.Now(),
	}
	return true
}

// ActiveBlockers returns a deterministic sorted snapshot of all active InlineBlockerRecords.
func (s *BlockerStore) ActiveBlockers() []InlineBlockerRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]InlineBlockerRecord, 0, len(s.blockers))
	for _, rec := range s.blockers {
		cp := *rec
		cp.Items = append([]Diagnostic(nil), rec.Items...)
		cp.Runners = append([]string(nil), rec.Runners...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

// Counts returns (errorCount, warningCount) across all tracked files.
func (s *BlockerStore) Counts() (int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var errs, warns int
	for _, list := range s.allDiags {
		for _, d := range list {
			switch d.Severity {
			case SeverityError:
				errs++
			case SeverityWarning:
				warns++
			}
		}
	}
	return errs, warns
}

// IssuesStatusText formats the upstream `pi-lens-issues` status string:
// `●<N>E !<N>W` (or subset) when issues exist, or `✓ clean` when none.
func (s *BlockerStore) IssuesStatusText() string {
	errs, warns := s.Counts()
	if errs == 0 && warns == 0 {
		return "✓ clean"
	}
	var parts []string
	if errs > 0 {
		parts = append(parts, fmt.Sprintf("●%dE", errs))
	}
	if warns > 0 {
		parts = append(parts, fmt.Sprintf("!%dW", warns))
	}
	return strings.Join(parts, " ")
}

// FormatBlockingBanner renders blocking diagnostics in upstream pi-lens format:
// `\n🔴 STOP — <N> issue(s) must be fixed:\n` capped at 10 rows + `... and M more`.
func FormatBlockingBanner(blocking []Diagnostic) string {
	if len(blocking) == 0 {
		return ""
	}
	const maxRows = 10
	var b strings.Builder
	fmt.Fprintf(&b, "\n🔴 STOP — %d issue(s) must be fixed:\n", len(blocking))
	limit := len(blocking)
	if limit > maxRows {
		limit = maxRows
	}
	for i := 0; i < limit; i++ {
		d := blocking[i]
		loc := d.File
		if d.Line > 0 {
			if d.Column > 0 {
				loc = fmt.Sprintf("%s:%d:%d", d.File, d.Line, d.Column)
			} else {
				loc = fmt.Sprintf("%s:%d", d.File, d.Line)
			}
		}
		fmt.Fprintf(&b, "  - [%s/%s] %s: %s\n", d.Source, d.Rule, loc, d.Message)
	}
	if len(blocking) > maxRows {
		fmt.Fprintf(&b, "  ... and %d more\n", len(blocking)-maxRows)
	}
	return b.String()
}

// FormatTurnEndReplay formats all surviving unresolved blockers for EventTurnEnd
// using upstream `Unresolved from this turn — <path>:` headers.
func (s *BlockerStore) FormatTurnEndReplay() string {
	active := s.ActiveBlockers()
	if len(active) == 0 {
		return ""
	}
	var b strings.Builder
	for _, rec := range active {
		fmt.Fprintf(&b, "Unresolved from this turn — %s:\n", rec.File)
		limit := len(rec.Items)
		if limit > 10 {
			limit = 10
		}
		for i := 0; i < limit; i++ {
			d := rec.Items[i]
			fmt.Fprintf(&b, "  - [%s/%s] line %d: %s\n", d.Source, d.Rule, d.Line, d.Message)
		}
		if len(rec.Items) > 10 {
			fmt.Fprintf(&b, "  ... and %d more\n", len(rec.Items)-10)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// QueueContextFinding queues a finding message for injection on the next EventContext.
func (s *BlockerStore) QueueContextFinding(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.contextQueue) >= 64 {
		s.contextQueue = s.contextQueue[1:]
	}
	s.contextQueue = append(s.contextQueue, msg)
}

// DrainContextFindings drains and returns all queued findings for EventContext injection.
func (s *BlockerStore) DrainContextFindings() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.contextQueue) == 0 {
		return nil
	}
	out := s.contextQueue
	s.contextQueue = nil
	return out
}

// Stats returns (activeFiles, totalSeen, totalCleared, dispositionsCount).
func (s *BlockerStore) Stats() (int, int, int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.blockers), s.totalSeen, s.totalCleared, len(s.dispositions)
}

func normalizeFileKey(p string) string {
	return strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "./")
}

func dispositionKey(file, rule string, line int) string {
	return fmt.Sprintf("%s|%s|%d", file, strings.TrimSpace(rule), line)
}
