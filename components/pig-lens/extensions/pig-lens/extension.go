package piglens

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Pi-in-Go/PiG/extensions/sdk"
)

const (
	issuesStatusKey = "pi-lens-issues"
	lensOutputType  = "lens-output"
	lensFindingType = "lens-finding"
)

type perfStats struct {
	runs       int
	durations  []time.Duration
	lastRunner []string
}

type lensRuntime struct {
	mu sync.RWMutex

	cfg           LensConfig
	cwd           string
	guard         *ReadGuard
	blockers      *BlockerStore
	perf          perfStats
	enabled       bool
	ctxInj        bool
	showFindings  bool
	widgetOn      bool
	trustWarnSent bool
}

func newLensRuntime() *lensRuntime {
	cfg := DefaultConfig()
	return &lensRuntime{
		cfg:          cfg,
		guard:        NewReadGuard(),
		blockers:     NewBlockerStore(),
		enabled:      cfg.Enabled,
		ctxInj:       cfg.ContextInjectionEnabled(),
		showFindings: cfg.ContextInjectionShow(),
		widgetOn:     cfg.WidgetVisible(),
	}
}

// Extension constructs the pig-lens PiG v1.0.0 extension.
func Extension() *sdk.Extension {
	ext := sdk.New("pig-lens")
	rt := newLensRuntime()

	rt.registerTools(ext)
	rt.registerLifecycle(ext)
	rt.registerCommands(ext)

	return ext
}

func (rt *lensRuntime) configAndCwd(ctx sdk.Context) (LensConfig, string) {
	rt.mu.RLock()
	cfg := rt.cfg
	cwd := rt.cwd
	cfg.Enabled = rt.enabled
	cfg.ContextInjection.Enabled = new(rt.ctxInj)
	cfg.ContextInjection.Show = new(rt.showFindings)
	cfg.Widget.Visible = new(rt.widgetOn)
	rt.mu.RUnlock()
	if cwd == "" {
		cwd = ctx.Cwd()
	}
	return cfg, cwd
}

func desiredIssuesStatus(enabled, widgetOn, hideWhenClean bool, errs, warns int, issuesText string) string {
	if !enabled || !widgetOn {
		return ""
	}
	if hideWhenClean && errs == 0 && warns == 0 {
		return ""
	}
	return issuesText
}

func (rt *lensRuntime) publishIssuesStatus(ctx sdk.Context) {
	rt.mu.RLock()
	enabled := rt.enabled
	widgetOn := rt.widgetOn
	hideWhenClean := rt.cfg.WidgetHideWhenClean()
	rt.mu.RUnlock()
	errs, warns := rt.blockers.Counts()
	ctx.SetStatus(issuesStatusKey, desiredIssuesStatus(enabled, widgetOn, hideWhenClean, errs, warns, rt.blockers.IssuesStatusText()))
}

func (rt *lensRuntime) recordPerf(d time.Duration, runners []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.perf.runs++
	if len(rt.perf.durations) >= 256 {
		rt.perf.durations = rt.perf.durations[1:]
	}
	rt.perf.durations = append(rt.perf.durations, d)
	rt.perf.lastRunner = append([]string(nil), runners...)
}

func (rt *lensRuntime) warnUntrustedSkippedOnce(ctx sdk.Context, items []string) {
	if len(items) == 0 {
		return
	}
	rt.mu.Lock()
	if rt.trustWarnSent {
		rt.mu.Unlock()
		return
	}
	rt.trustWarnSent = true
	rt.mu.Unlock()

	msg := fmt.Sprintf(
		"pi-lens: project is not trusted — skipped %s. Trust the project interactively or via /trust and restart to enable.",
		strings.Join(items, ", "),
	)
	if ctx.HasUI() {
		ctx.Notify(msg, "warning")
		return
	}
	_ = ctx.SendMessage(lensOutputType, msg, true, sdk.SendMessageOptions{TriggerTurn: new(false)})
}

func (rt *lensRuntime) registerLifecycle(ext *sdk.Extension) {
	ext.OnEvent(sdk.EventSessionStart, func(ctx sdk.Context, _ map[string]any) (any, error) {
		cwd := ctx.Cwd()
		home, _ := os.UserHomeDir()
		trusted := isProjectExplicitlyTrusted(ctx)
		cfg := LoadConfig(cwd, home, trusted)

		rt.mu.Lock()
		rt.cfg = cfg
		rt.cwd = cwd
		rt.enabled = cfg.Enabled
		rt.ctxInj = cfg.ContextInjectionEnabled()
		rt.showFindings = cfg.ContextInjectionShow()
		rt.widgetOn = cfg.WidgetVisible()
		rt.trustWarnSent = false
		rt.mu.Unlock()

		if !trusted && len(cfg.SkippedProjectFields) > 0 {
			rt.warnUntrustedSkippedOnce(ctx, []string{
				"project config overrides (" + strings.Join(cfg.SkippedProjectFields, ", ") + ")",
			})
		}

		rt.publishIssuesStatus(ctx)
		return nil, nil
	})

	ext.OnEvent(sdk.EventTurnStart, func(_ sdk.Context, _ map[string]any) (any, error) {
		rt.mu.RLock()
		autoClear := rt.cfg.Widget.AutoClearTurns
		rt.mu.RUnlock()
		rt.blockers.AdvanceTurnWithAutoClear(autoClear)
		return nil, nil
	})

	// Read-Before-Edit Guard enforcement on EventToolCall.
	ext.OnEvent(sdk.EventToolCall, func(ctx sdk.Context, data map[string]any) (any, error) {
		cfg, cwd := rt.configAndCwd(ctx)
		if !cfg.Enabled {
			return nil, nil
		}
		toolName := normalizeToolName(extractToolName(data))
		if IsReadOnlyToolName(toolName) || !IsEditToolName(toolName) {
			return nil, nil
		}
		if toolName != "edit" {
			return nil, nil
		}
		input := extractToolInput(data)
		rawPath := extractPathFromInput(input)
		if rawPath == "" {
			return nil, nil
		}

		decision := rt.guard.CheckEdit(cfg, cwd, toolName, rawPath)
		if !decision.Allowed {
			return map[string]any{
				"block":  true,
				"reason": decision.Reason,
			}, nil
		}
		if decision.Warn && decision.Reason != "" && cfg.ContextInjectionEnabled() {
			rt.blockers.QueueContextFinding("Warning: " + decision.Reason)
		}
		return nil, nil
	})

	// Read tracking + real-time post-write pipeline on EventToolResult.
	ext.OnEvent(sdk.EventToolResult, func(ctx sdk.Context, data map[string]any) (any, error) {
		cfg, cwd := rt.configAndCwd(ctx)
		if !cfg.Enabled {
			return nil, nil
		}
		if isErr, _ := data["isError"].(bool); isErr {
			return nil, nil
		}

		toolName := normalizeToolName(extractToolName(data))
		input := extractToolInput(data)
		rawPath := extractPathFromInput(input)

		// Pi's own read-only tools never edit files. Only read/read_symbol/
		// read_enclosing credit read evidence; grep/find/ls/todo are ignored
		// so they can never be mistaken for editing tools.
		if IsReadOnlyToolName(toolName) {
			if toolName == "read" || toolName == "read_symbol" || toolName == "read_enclosing" {
				if rawPath != "" {
					startLine := intParam(input, "offset", 0)
					limit := intParam(input, "limit", 0)
					endLine := 0
					if startLine > 0 && limit > 0 {
						endLine = startLine + limit - 1
					}
					_ = rt.guard.RecordRead(cwd, rawPath, toolName, startLine, endLine)
				}
			}
			return nil, nil
		}

		// Run real-time post-write pipeline after write / edit.
		if !IsEditToolName(toolName) {
			return nil, nil
		}
		if rawPath == "" {
			return nil, nil
		}

		// Update read-guard evidence so subsequent edits to agent-written files are fresh.
		rt.guard.RecordWrite(cwd, rawPath)

		token := rt.blockers.NextWriteToken()
		pipe := RunPostWritePipeline(context.Background(), cfg, cwd, rawPath)
		rt.recordPerf(pipe.Duration, pipe.Runners)
		if len(pipe.SkippedRunners) > 0 {
			rt.warnUntrustedSkippedOnce(ctx, pipe.SkippedRunners)
		}
		filtered := rt.blockers.FilterDiagnostics(cfg, pipe.Diagnostics)
		gaps := pipe.UncheckedGaps()
		rt.blockers.ApplyCheckResult(pipe.File, token, pipe.FileSHA256, pipe.Runners, filtered, gaps...)

		var blocking []Diagnostic
		for _, d := range filtered {
			if d.Blocking || d.Severity == SeverityError {
				d.Blocking = true
				blocking = append(blocking, d)
			}
		}

		var extra strings.Builder
		if len(blocking) > 0 {
			extra.WriteString(rt.blockers.FormatBlockingReport(pipe.File, blocking))
		} else if len(gaps) > 0 {
			fmt.Fprintf(&extra, "\npi-lens: %s was not fully checked (%s); commit gate stays closed until a linter answers.", pipe.File, formatRunnerGaps(gaps))
		}
		extra.WriteString(rt.blockers.FormatNewWarnings(pipe.File, filtered))

		// Run impact cascade if the write itself did not early-exit on secrets.
		if !pipe.EarlyExit && !pipe.Generated {
			cascade := RunImpactCascade(context.Background(), cfg, cwd, rawPath)
			if len(cascade.Findings) > 0 {
				extra.WriteString(rt.blockers.FormatCascadeReport(cascade))
			}
		}

		rt.publishIssuesStatus(ctx)

		if extra.Len() > 0 {
			content := appendToolResultText(data, extra.String())
			return map[string]any{"content": content}, nil
		}
		return nil, nil
	})

	// Replay unresolved blockers at EventTurnEnd and queue them for EventContext injection.
	ext.OnEvent(sdk.EventTurnEnd, func(ctx sdk.Context, _ map[string]any) (any, error) {
		cfg, _ := rt.configAndCwd(ctx)
		if !cfg.Enabled {
			return nil, nil
		}
		replay := rt.blockers.FormatTurnEndReplay()
		if replay != "" && cfg.ContextInjectionEnabled() {
			rt.blockers.QueueContextFinding(replay)
		}
		rt.publishIssuesStatus(ctx)
		return nil, nil
	})

	// Inject queued findings into next LLM context on EventContext,
	// and strip internal lens-output display messages from model history.
	ext.OnEvent(sdk.EventContext, func(ctx sdk.Context, data map[string]any) (any, error) {
		cfg, _ := rt.configAndCwd(ctx)
		rawMsgs, ok := data["messages"].([]any)
		if !ok {
			return nil, nil
		}

		filtered := make([]any, 0, len(rawMsgs)+1)
		changed := false
		for _, item := range rawMsgs {
			if m, ok := item.(map[string]any); ok {
				if ct, _ := m["customType"].(string); ct == lensOutputType {
					changed = true
					continue
				}
			}
			filtered = append(filtered, item)
		}

		// Findings stay in the conversation until compaction. When none of our
		// finding entries are present anymore, forget the told markers so the
		// next injection repeats full text exactly once after compaction.
		hasFinding := false
		for _, item := range filtered {
			if m, ok := item.(map[string]any); ok {
				if ct, _ := m["customType"].(string); ct == lensFindingType {
					hasFinding = true
					break
				}
			}
		}
		if !hasFinding {
			rt.blockers.ForgetTold()
		}

		if cfg.Enabled && cfg.ContextInjectionEnabled() {
			if findings := rt.blockers.DrainContextFindings(); len(findings) > 0 {
				injected := strings.Join(findings, "\n\n")
				rt.mu.RLock()
				show := rt.showFindings
				rt.mu.RUnlock()
				filtered = append(filtered, map[string]any{
					"role":       "user",
					"content":    "[pi-lens]\n" + injected,
					"customType": lensFindingType,
					"display":    show,
				})
				changed = true
			}
		}

		if !changed {
			return nil, nil
		}
		return map[string]any{"messages": filtered}, nil
	})
}

func (rt *lensRuntime) registerCommands(ext *sdk.Extension) {
	ext.Command("lens-toggle", "Toggle pi-lens real-time diagnostics on/off for this session", func(ctx sdk.Context, _ string) error {
		rt.mu.Lock()
		rt.enabled = !rt.enabled
		on := rt.enabled
		rt.mu.Unlock()
		rt.publishIssuesStatus(ctx)
		state := "disabled"
		if on {
			state = "enabled"
		}
		return sendLensOutput(ctx, fmt.Sprintf("pi-lens %s for this session.", state))
	})

	ext.Command("lens-context-toggle", "Toggle automatic pi-lens context injection on/off", func(ctx sdk.Context, _ string) error {
		rt.mu.Lock()
		rt.ctxInj = !rt.ctxInj
		on := rt.ctxInj
		rt.mu.Unlock()
		state := "disabled"
		if on {
			state = "enabled"
		}
		return sendLensOutput(ctx, fmt.Sprintf("pi-lens context injection %s.", state))
	})

	ext.Command("lens-context-show-toggle", "Show or hide, for the current session, the findings pi-lens gives the agent", func(ctx sdk.Context, _ string) error {
		rt.mu.Lock()
		rt.showFindings = !rt.showFindings
		show := rt.showFindings
		enabled := rt.enabled && rt.ctxInj
		rt.mu.Unlock()
		var msg string
		if !enabled {
			state := "hidden"
			if show {
				state = "shown"
			}
			msg = fmt.Sprintf("pi-lens context injection is off, so no new findings will appear. The setting is kept for when it is on: findings %s.", state)
		} else if show {
			msg = "New findings for the agent will be shown in the conversation; earlier ones stay as they are."
		} else {
			msg = "New findings for the agent will be hidden from the conversation; the agent still gets them."
		}
		return sendLensOutput(ctx, msg)
	})

	ext.Command("lens-widget-toggle", "Show or hide the pi-lens issues status indicator", func(ctx sdk.Context, _ string) error {
		rt.mu.Lock()
		rt.widgetOn = !rt.widgetOn
		on := rt.widgetOn
		rt.mu.Unlock()
		rt.publishIssuesStatus(ctx)
		state := "hidden"
		if on {
			state = "visible"
		}
		return sendLensOutput(ctx, fmt.Sprintf("pi-lens issues status %s.", state))
	})

	ext.Command("lens-tdi", "Display workspace Technical Debt Index (TDI 0-100) and breakdown", func(ctx sdk.Context, _ string) error {
		cfg, cwd := rt.configAndCwd(ctx)
		report := ComputeProjectReport(context.Background(), cfg, cwd, rt.blockers)
		return sendLensOutput(ctx, formatProjectReport(report))
	})

	ext.Command("lens-health", "Show pi-lens runtime health, read-guard, and blocker tracker stats", func(ctx sdk.Context, _ string) error {
		cfg, _ := rt.configAndCwd(ctx)
		tracked, blocks, warns := rt.guard.Stats()
		activeFiles, totalSeen, totalCleared, dispositions := rt.blockers.Stats()
		errs, diagWarns := rt.blockers.Counts()
		gateOK, gateReasons := rt.blockers.CommitGateAllows()
		lines := []string{
			"pi-lens Health Report:",
			fmt.Sprintf("  Enabled: %v | Context Injection: %v | Findings Shown: %v | Widget: %v", cfg.Enabled, cfg.ContextInjectionEnabled(), cfg.ContextInjectionShow(), cfg.WidgetVisible()),
			fmt.Sprintf("  Read-Guard: tracked=%d, blocked=%d, warnings=%d", tracked, blocks, warns),
			fmt.Sprintf("  Blockers: activeFiles=%d, totalSeen=%d, cleared=%d, dispositions=%d", activeFiles, totalSeen, totalCleared, dispositions),
			fmt.Sprintf("  Diagnostics: errors=%d, warnings=%d (status: %s)", errs, diagWarns, rt.blockers.IssuesStatusText()),
			fmt.Sprintf("  Commit Gate: allowed=%v%s", gateOK, formatGateReasons(gateReasons)),
		}
		if cfg.GlobalConfigPath != "" {
			lines = append(lines, "  Global Config: "+cfg.GlobalConfigPath)
		}
		if len(cfg.ProjectFiles) > 0 {
			lines = append(lines, "  Project Configs: "+strings.Join(cfg.ProjectFiles, ", "))
		}
		return sendLensOutput(ctx, strings.Join(lines, "\n"))
	})

	ext.Command("lens-perf", "Show pi-lens post-write pipeline latency report (p50/p99)", func(ctx sdk.Context, _ string) error {
		rt.mu.RLock()
		runs := rt.perf.runs
		durs := append([]time.Duration(nil), rt.perf.durations...)
		lastRunners := append([]string(nil), rt.perf.lastRunner...)
		rt.mu.RUnlock()

		if runs == 0 {
			return sendLensOutput(ctx, "pi-lens Perf: no pipeline runs recorded yet.")
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		p50 := durs[len(durs)/2]
		p99Idx := (len(durs) * 99) / 100
		if p99Idx >= len(durs) {
			p99Idx = len(durs) - 1
		}
		p99 := durs[p99Idx]
		lines := []string{
			"pi-lens Pipeline Performance:",
			fmt.Sprintf("  Runs: %d | p50: %s | p99: %s", runs, p50.Round(time.Millisecond), p99.Round(time.Millisecond)),
			fmt.Sprintf("  Last Runners: %s", strings.Join(lastRunners, ", ")),
		}
		return sendLensOutput(ctx, strings.Join(lines, "\n"))
	})

	ext.Command("lens-tools", "Show installation status of external linters and pure-Go built-ins", func(ctx sdk.Context, _ string) error {
		tools := []string{"go", "gofmt", "oxlint", "eslint", "tsc", "ruff", "cargo", "sg"}
		lines := []string{
			"pi-lens Tool Availability:",
			"  built-in pure-Go: secrets, go-parser, complexity, fan-out, cascade (always available)",
		}
		for _, bin := range tools {
			if p, err := exec.LookPath(bin); err == nil {
				lines = append(lines, fmt.Sprintf("  %-8s installed (%s)", bin, p))
			} else {
				lines = append(lines, fmt.Sprintf("  %-8s not found on PATH", bin))
			}
		}
		return sendLensOutput(ctx, strings.Join(lines, "\n"))
	})

	ext.Command("lens-allow-edit", "Arm a one-shot read-guard exemption for the next edit on <path>", func(ctx sdk.Context, args string) error {
		target := strings.TrimSpace(args)
		if target == "" {
			return sendLensOutput(ctx, "Usage: /lens-allow-edit <path>")
		}
		_, cwd := rt.configAndCwd(ctx)
		abs := rt.guard.AllowEditOnce(cwd, target)
		return sendLensOutput(ctx, fmt.Sprintf("Armed one-shot read-guard exemption for %s.", displayRelPath(cwd, abs)))
	})
}

func formatRunnerGaps(gaps []RunnerGap) string {
	parts := make([]string, 0, len(gaps))
	seen := make(map[string]bool, len(gaps))
	for _, g := range gaps {
		item := g.Name
		if g.Status != "" {
			item += " " + g.Status
		}
		if g.Reason != "" {
			item += ": " + g.Reason
		}
		if seen[item] {
			continue
		}
		seen[item] = true
		parts = append(parts, item)
	}
	return strings.Join(parts, ", ")
}

func formatGateReasons(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return " (" + strings.Join(reasons, "; ") + ")"
}

func sendLensOutput(ctx sdk.Context, text string) error {
	if ctx.HasUI() && !strings.Contains(text, "\n") {
		ctx.Notify(text, "info")
		return nil
	}
	_ = ctx.SendMessage(lensOutputType, text, true, sdk.SendMessageOptions{TriggerTurn: new(false)})
	return nil
}

func appendToolResultText(data map[string]any, suffix string) []any {
	if suffix == "" {
		return nil
	}
	var out []any
	if data != nil {
		switch cur := data["content"].(type) {
		case string:
			if cur != "" {
				out = append(out, map[string]any{"type": "text", "text": cur})
			}
		case []any:
			out = append(out, cur...)
		}
	}
	out = append(out, map[string]any{
		"type": "text",
		"text": suffix,
	})
	if data != nil {
		data["content"] = out
	}
	return out
}

func extractToolName(data map[string]any) string {
	if s := stringParam(data, "toolName"); s != "" {
		return s
	}
	return stringParam(data, "name")
}

func extractToolInput(data map[string]any) map[string]any {
	if m, ok := data["input"].(map[string]any); ok && m != nil {
		return m
	}
	if m, ok := data["args"].(map[string]any); ok && m != nil {
		return m
	}
	return nil
}

func extractPathFromInput(input map[string]any) string {
	if input == nil {
		return ""
	}
	for _, key := range []string{"path", "file_path", "file", "target"} {
		if v := strings.TrimSpace(stringParam(input, key)); v != "" {
			return v
		}
	}
	return ""
}

func stringParam(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func intParam(m map[string]any, key string, fallback int) int {
	if m == nil {
		return fallback
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return fallback
	}
}
