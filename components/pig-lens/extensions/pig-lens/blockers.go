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

// RunnerGap records a linter/scanner that did not finish cleanly (skipped,
// failed, or timed out) for a file. A commit gate must never treat such a
// result as clean.
type RunnerGap struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// UncheckedRecord records incomplete linter coverage for a single file.
type UncheckedRecord struct {
	File    string      `json:"file"`
	Runners []RunnerGap `json:"runners"`
	Turn    int         `json:"turn"`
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
	unchecked    map[string]UncheckedRecord
	rowTurns     map[string]int
	told         map[string]bool
	contextQueue []string
	totalSeen    int
	totalCleared int
	autoCleared  int
}

// NewBlockerStore initializes an empty BlockerStore.
func NewBlockerStore() *BlockerStore {
	return &BlockerStore{
		blockers:     make(map[string]*InlineBlockerRecord),
		allDiags:     make(map[string][]Diagnostic),
		dispositions: make(map[string]DiagnosticDisposition),
		unchecked:    make(map[string]UncheckedRecord),
		rowTurns:     make(map[string]int),
		told:         make(map[string]bool),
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
	return s.AdvanceTurnWithAutoClear(0)
}

// AdvanceTurnWithAutoClear increments the active turn counter and, when
// autoClearTurns is positive, retires footer rows that hold no signal after
// more than autoClearTurns full untouched turns. A row written in turn T
// survives the boundary closing T and clears at the first later boundary with
// no new evidence. Returns the number of rows retired.
func (s *BlockerStore) AdvanceTurnWithAutoClear(autoClearTurns int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentTurn++
	if autoClearTurns <= 0 {
		return 0
	}
	cleared := 0
	for file, touched := range s.rowTurns {
		if s.currentTurn-touched <= autoClearTurns {
			continue
		}
		if rec, ok := s.blockers[file]; ok && len(rec.Items) > 0 {
			continue
		}
		if len(s.allDiags[file]) > 0 {
			continue
		}
		if u, ok := s.unchecked[file]; ok && len(u.Runners) > 0 {
			continue
		}
		delete(s.rowTurns, file)
		cleared++
	}
	s.autoCleared += cleared
	return cleared
}

// RowCount returns the number of tracked per-file rows (checked files,
// including clean ones) still held by the store.
func (s *BlockerStore) RowCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rowTurns)
}

// AutoClearedCount returns how many stale rows autoClearTurns retired.
func (s *BlockerStore) AutoClearedCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.autoCleared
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
// If blocking diagnostics are empty, no runner gap was reported, and writeToken >= existing token,
// any active blocker for file is retired. A skipped/failed/timed-out runner records a coverage gap
// that keeps the commit gate closed and prevents the file from reading as clean.
// Returns true if this result was applied (not stale).
func (s *BlockerStore) ApplyCheckResult(file string, writeToken uint64, fileSHA string, runners []string, diags []Diagnostic, gaps ...RunnerGap) bool {
	normFile := normalizeFileKey(file)
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.blockers[normFile]; ok && writeToken < existing.WriteToken {
		// Stale pipeline result: never overwrite or retire a newer write's blocker.
		return false
	}

	s.rowTurns[normFile] = s.currentTurn
	filtered := s.filterUnlocked(diags)
	if len(filtered) == 0 {
		delete(s.allDiags, normFile)
	} else {
		s.allDiags[normFile] = append([]Diagnostic(nil), filtered...)
	}

	if len(gaps) > 0 {
		cp := append([]RunnerGap(nil), gaps...)
		s.unchecked[normFile] = UncheckedRecord{File: normFile, Runners: cp, Turn: s.currentTurn}
	} else {
		delete(s.unchecked, normFile)
	}

	var blocking []Diagnostic
	for _, d := range filtered {
		if d.Blocking || d.Severity == SeverityError {
			d.Blocking = true
			blocking = append(blocking, d)
		}
	}

	if len(blocking) == 0 {
		if len(gaps) > 0 {
			// Incomplete linter coverage: keep any existing blocker and never
			// report the file clean.
			return true
		}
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
// Unchecked linter coverage is never reported as clean; it adds `?<N>U`.
func (s *BlockerStore) IssuesStatusText() string {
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
	uncheckedFiles := 0
	for _, rec := range s.unchecked {
		if len(rec.Runners) > 0 {
			uncheckedFiles++
		}
	}
	if errs == 0 && warns == 0 && uncheckedFiles == 0 {
		return "✓ clean"
	}
	var parts []string
	if errs > 0 {
		parts = append(parts, fmt.Sprintf("●%dE", errs))
	}
	if warns > 0 {
		parts = append(parts, fmt.Sprintf("!%dW", warns))
	}
	if uncheckedFiles > 0 {
		parts = append(parts, fmt.Sprintf("?%dU", uncheckedFiles))
	}
	return strings.Join(parts, " ")
}

// UncheckedRunners returns the incomplete-coverage records for all files.
func (s *BlockerStore) UncheckedRunners() []UncheckedRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]UncheckedRecord, 0, len(s.unchecked))
	for _, rec := range s.unchecked {
		if len(rec.Runners) == 0 {
			continue
		}
		cp := rec
		cp.Runners = append([]RunnerGap(nil), rec.Runners...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

// CommitGateAllows reports whether the commit gate may treat the workspace as
// clean. It refuses while any active blocker exists or any linter skipped,
// failed, or timed out for a file.
func (s *BlockerStore) CommitGateAllows() (bool, []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var reasons []string
	active := make([]string, 0, len(s.blockers))
	for file := range s.blockers {
		active = append(active, file)
	}
	sort.Strings(active)
	for _, file := range active {
		reasons = append(reasons, fmt.Sprintf("blocking findings in %s", file))
	}
	files := make([]string, 0, len(s.unchecked))
	for file, rec := range s.unchecked {
		if len(rec.Runners) > 0 {
			files = append(files, file)
		}
	}
	sort.Strings(files)
	for _, file := range files {
		rec := s.unchecked[file]
		var names []string
		for _, gap := range rec.Runners {
			if gap.Status != "" {
				names = append(names, gap.Name+" ("+gap.Status+")")
			} else {
				names = append(names, gap.Name)
			}
		}
		reasons = append(reasons, fmt.Sprintf("%s not clean: %s", file, strings.Join(names, ", ")))
	}
	return len(reasons) == 0, reasons
}

// FormatBlockingReport renders blocking diagnostics for a write result. Each
// finding is reported once: new errors keep their full text, repeated errors
// collapse to one concise line, and warnings are only emitted when new.
func (s *BlockerStore) FormatBlockingReport(file string, blocking []Diagnostic) string {
	if len(blocking) == 0 {
		return ""
	}
	s.mu.Lock()
	body := s.reportLocked(blocking, true)
	s.mu.Unlock()
	if body == "" {
		return ""
	}
	return fmt.Sprintf("\n🔴 STOP — %d issue(s) must be fixed:\n%s\n", len(blocking), body)
}

// FormatNewWarnings returns only warnings that have not been reported before.
// Repeated warnings are omitted.
func (s *BlockerStore) FormatNewWarnings(file string, diags []Diagnostic) string {
	var warnings []Diagnostic
	for _, d := range diags {
		if d.Severity == SeverityWarning && !d.Blocking {
			warnings = append(warnings, d)
		}
	}
	if len(warnings) == 0 {
		return ""
	}
	s.mu.Lock()
	body := s.reportLocked(warnings, false)
	s.mu.Unlock()
	if body == "" {
		return ""
	}
	return "\npi-lens warnings:\n" + body
}

// reportLocked formats diagnostics using the told-set. For errors (or
// errorsOnly) every diagnostic is always shown, with repeats as a concise
// line; for warnings-only mode new warnings are shown in full and repeats are
// dropped.
func (s *BlockerStore) reportLocked(diags []Diagnostic, errorsOnly bool) string {
	var b strings.Builder
	for _, d := range diags {
		key := findingToldKey(d)
		seen := s.told[key]
		if seen && (!errorsOnly || d.Severity != SeverityError) {
			continue
		}
		if seen {
			loc := diagnosticLocation(d)
			fmt.Fprintf(&b, "  - %s [%s/%s] still unresolved\n", loc, d.Source, d.Rule)
			continue
		}
		s.told[key] = true
		fmt.Fprintf(&b, "  - [%s/%s] %s: %s\n", d.Source, d.Rule, diagnosticLocation(d), d.Message)
	}
	return strings.TrimRight(b.String(), "\n")
}

func diagnosticLocation(d Diagnostic) string {
	loc := d.File
	if d.Line > 0 {
		if d.Column > 0 {
			loc = fmt.Sprintf("%s:%d:%d", d.File, d.Line, d.Column)
		} else {
			loc = fmt.Sprintf("%s:%d", d.File, d.Line)
		}
	}
	return loc
}

func findingToldKey(d Diagnostic) string {
	return fmt.Sprintf("%s|%d|%s|%s|%s", normalizeFileKey(d.File), d.Line, d.Rule, d.Severity, d.Message)
}

// ForgetTold clears the told set so findings repeat in full again, e.g. after
// the conversation no longer holds them (compaction or /tree).
func (s *BlockerStore) ForgetTold() {
	s.mu.Lock()
	s.told = make(map[string]bool)
	s.mu.Unlock()
}

// FormatCascadeReport renders cascade findings with the same once-per-finding
// rules as write results. Repeated cascade errors collapse to concise lines.
func (s *BlockerStore) FormatCascadeReport(res CascadeResult) string {
	if len(res.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range res.Findings {
		s.mu.Lock()
		body := s.reportLocked(f.Diagnostics, true)
		s.mu.Unlock()
		if body == "" {
			continue
		}
		if b.Len() == 0 {
			fmt.Fprintf(&b, "\n📐 Cascade errors in %d neighbor file(s) — fix before finishing turn:\n", len(res.Findings))
		}
		fmt.Fprintf(&b, "<diagnostics file=%q>\n%s\n</diagnostics>\n", f.File, body)
	}
	return strings.TrimRight(b.String(), "\n")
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

// FormatTurnEndReplay formats surviving unresolved blockers for EventTurnEnd
// using upstream `Unresolved from this turn — <path>:` headers. Errors are
// always reported (repeats as one concise line) and each full finding is only
// emitted once per session/compaction window.
func (s *BlockerStore) FormatTurnEndReplay() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.blockers) == 0 {
		return ""
	}
	files := make([]string, 0, len(s.blockers))
	for file := range s.blockers {
		files = append(files, file)
	}
	sort.Strings(files)
	var b strings.Builder
	for _, file := range files {
		rec := s.blockers[file]
		if rec == nil || len(rec.Items) == 0 {
			continue
		}
		body := s.reportLocked(rec.Items, true)
		if body == "" {
			continue
		}
		fmt.Fprintf(&b, "Unresolved from this turn — %s:\n%s\n", rec.File, body)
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
