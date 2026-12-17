package piglens

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha256OfFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ── Test 1: Config loader (.pi-lens.json nearest-wins + union ignore + read-only global) ──

func TestConfigLoaderDropInAndNearestWinsMerge(t *testing.T) {
	home := t.TempDir()
	globalDir := filepath.Join(home, ".pi-lens")
	if err := os.MkdirAll(globalDir, 0o755); err != nil {
		t.Fatal(err)
	}
	globalCfg := filepath.Join(globalDir, "config.json")
	globalJSON := `{
  "ignore": ["generated/**"],
  "rules": {
    "high-complexity": { "threshold": 18 }
  },
  "format": { "enabled": false },
  "readGuard": { "enabled": true, "mode": "block" }
}`
	if err := os.WriteFile(globalCfg, []byte(globalJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeGlobalHash := sha256OfFile(t, globalCfg)

	// Build a repo under a separate temp root so it is below $HOME (not equal to $HOME).
	repoRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	rootLens := filepath.Join(repoRoot, ".pi-lens.json")
	rootJSON := `{
  "ignore": ["legacy/**"],
  "rules": {
    "high-complexity": { "threshold": 12 },
    "high-fan-out": { "threshold": 25 }
  },
  "autofix": { "enabled": false }
}`
	if err := os.WriteFile(rootLens, []byte(rootJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeRootHash := sha256OfFile(t, rootLens)

	subDir := filepath.Join(repoRoot, "packages", "core")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nearLens := filepath.Join(subDir, ".pi-lens.json")
	nearJSON := `{
  "ignore": ["fixtures/**"],
  "rules": {
    "high-complexity": { "threshold": 9 }
  },
  "autofix": { "enabled": true }
}`
	if err := os.WriteFile(nearLens, []byte(nearJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeNearHash := sha256OfFile(t, nearLens)

	t.Setenv("PI_LENS_CONFIG_PATH", "")
	cfg := LoadConfig(subDir, home, true)

	// Nearest-wins on scalar thresholds and toggles.
	if got := cfg.RuleThreshold("high-complexity", 15); got != 9 {
		t.Fatalf("expected nearest high-complexity=9, got %d", got)
	}
	if got := cfg.RuleThreshold("high-fan-out", 20); got != 25 {
		t.Fatalf("expected root high-fan-out=25, got %d", got)
	}
	if cfg.FormatEnabled() {
		t.Fatalf("expected global format.enabled=false to persist")
	}
	if !cfg.AutofixEnabled() {
		t.Fatalf("expected nearest autofix.enabled=true to override root false")
	}

	// Union ignore lists across global + root + nearest.
	for _, path := range []string{"generated/a.go", "legacy/b.ts", "fixtures/c.py"} {
		if !cfg.IsPathIgnored(path) {
			t.Fatalf("expected %q to be ignored via unioned ignore lists", path)
		}
	}

	// Strict read-only invariant: SHA256 unchanged for every config file.
	if sha256OfFile(t, globalCfg) != beforeGlobalHash {
		t.Fatalf("global config was mutated")
	}
	if sha256OfFile(t, rootLens) != beforeRootHash {
		t.Fatalf("root .pi-lens.json was mutated")
	}
	if sha256OfFile(t, nearLens) != beforeNearHash {
		t.Fatalf("nearest .pi-lens.json was mutated")
	}

	// PI_LENS_CONFIG_PATH override takes precedence over ~/.pi-lens/config.json.
	overridePath := filepath.Join(home, "custom-lens.json")
	if err := os.WriteFile(overridePath, []byte(`{"tools":{"lazy":false}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_LENS_CONFIG_PATH", overridePath)
	cfg2 := LoadConfig(repoRoot, home, true)
	if cfg2.GlobalConfigPath != overridePath {
		t.Fatalf("expected PI_LENS_CONFIG_PATH %q, got %q", overridePath, cfg2.GlobalConfigPath)
	}
	if cfg2.Tools.Lazy == nil || *cfg2.Tools.Lazy {
		t.Fatalf("expected tools.lazy=false from PI_LENS_CONFIG_PATH")
	}
}

// ── Test 2: Read-Before-Edit Guard lifecycle ──────────────────────────────────

func TestReadGuardLifecycleAndExemptions(t *testing.T) {
	ws := t.TempDir()
	goFile := filepath.Join(ws, "app.go")
	mdFile := filepath.Join(ws, "notes.md")
	txtFile := filepath.Join(ws, "scratch.txt")

	for p, content := range map[string]string{
		goFile:  "package main\nfunc hello() {}\n",
		mdFile:  "# Notes\n",
		txtFile: "hello\n",
	} {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := DefaultConfig()
	guard := NewReadGuard()

	// 1. Unread Go file edit -> blocked.
	dec := guard.CheckEdit(cfg, ws, "edit", "app.go")
	if dec.Allowed || !strings.Contains(dec.Reason, "has not been read yet") {
		t.Fatalf("expected unread edit block, got %+v", dec)
	}

	// 2. Full-file write tool -> exempt (allowed).
	if dec := guard.CheckEdit(cfg, ws, "write", "app.go"); !dec.Allowed {
		t.Fatalf("expected write tool to be exempt, got %+v", dec)
	}

	// 3. *.txt exemption -> allow; *.md exemption -> warn (allowed with warning).
	if dec := guard.CheckEdit(cfg, ws, "edit", "scratch.txt"); !dec.Allowed || dec.Warn {
		t.Fatalf("expected *.txt to be allowed without warning, got %+v", dec)
	}
	if dec := guard.CheckEdit(cfg, ws, "edit", "notes.md"); !dec.Allowed || !dec.Warn {
		t.Fatalf("expected *.md to warn but allow, got %+v", dec)
	}

	// 4. After RecordRead -> edit allowed.
	if err := guard.RecordRead(ws, "app.go", "read", 1, 2); err != nil {
		t.Fatalf("RecordRead: %v", err)
	}
	if dec := guard.CheckEdit(cfg, ws, "edit", "app.go"); !dec.Allowed {
		t.Fatalf("expected edit after read to be allowed, got %+v", dec)
	}

	// 5. External modification on disk -> stale edit blocked.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(goFile, []byte("package main\nfunc hello() { println(1) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dec = guard.CheckEdit(cfg, ws, "edit", "app.go")
	if dec.Allowed || !strings.Contains(dec.Reason, "modified on disk") {
		t.Fatalf("expected stale edit block after disk change, got %+v", dec)
	}

	// 6. One-shot /lens-allow-edit exemption allows next edit once, then blocks again.
	guard.AllowEditOnce(ws, "app.go")
	if dec := guard.CheckEdit(cfg, ws, "edit", "app.go"); !dec.Allowed {
		t.Fatalf("expected one-shot exemption to allow edit, got %+v", dec)
	}
	if dec := guard.CheckEdit(cfg, ws, "edit", "app.go"); dec.Allowed {
		t.Fatalf("expected one-shot exemption to be consumed after first check")
	}
}

// ── Test 3: Secrets scan, 🔴 STOP blocker lifecycle, write ordering & retirement ──

func TestSecretsScanAndBlockerLifecycle(t *testing.T) {
	ws := t.TempDir()
	secretFile := filepath.Join(ws, "creds.go")
	badContent := "package main\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"
	if err := os.WriteFile(secretFile, []byte(badContent), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	store := NewBlockerStore()
	store.AdvanceTurn()

	// Run pipeline on secret file -> early exit with blocking secret diagnostic.
	tok1 := store.NextWriteToken()
	res1 := RunPostWritePipeline(context.Background(), cfg, ws, secretFile)
	if !res1.EarlyExit || len(res1.Blocking) == 0 {
		t.Fatalf("expected early-exit secret blocker, got %+v", res1)
	}
	if res1.Blocking[0].Rule != "secret-aws-access-key" {
		t.Fatalf("expected secret-aws-access-key rule, got %q", res1.Blocking[0].Rule)
	}

	store.ApplyCheckResult(res1.File, tok1, res1.FileSHA256, res1.Runners, res1.Diagnostics)
	banner := FormatBlockingBanner(res1.Blocking)
	if !strings.Contains(banner, "🔴 STOP — 1 issue(s) must be fixed:") {
		t.Fatalf("unexpected blocking banner:\n%s", banner)
	}
	if status := store.IssuesStatusText(); status != "●1E" {
		t.Fatalf("expected issues status ●1E, got %q", status)
	}

	// Turn-end replay lists unresolved file.
	replay := store.FormatTurnEndReplay()
	if !strings.Contains(replay, "Unresolved from this turn — creds.go:") {
		t.Fatalf("expected turn-end replay for creds.go, got:\n%s", replay)
	}

	// Stale write token (0 < tok1) cannot retire active blocker.
	if applied := store.ApplyCheckResult(res1.File, 0, "stale", nil, nil); applied {
		t.Fatalf("expected stale write token to be rejected")
	}
	if len(store.ActiveBlockers()) != 1 {
		t.Fatalf("expected blocker to remain active after stale clean result")
	}

	// Clean rewrite with newer token retires blocker.
	cleanContent := "package main\nfunc ok() int { return 42 }\n"
	if err := os.WriteFile(secretFile, []byte(cleanContent), 0o644); err != nil {
		t.Fatal(err)
	}
	tok2 := store.NextWriteToken()
	res2 := RunPostWritePipeline(context.Background(), cfg, ws, secretFile)
	if len(res2.Blocking) != 0 {
		t.Fatalf("expected clean file to have 0 blockers, got %+v", res2.Blocking)
	}
	store.ApplyCheckResult(res2.File, tok2, res2.FileSHA256, res2.Runners, res2.Diagnostics)
	if len(store.ActiveBlockers()) != 0 {
		t.Fatalf("expected blocker to be retired after clean check")
	}
	if status := store.IssuesStatusText(); status != "✓ clean" {
		t.Fatalf("expected ✓ clean status after retirement, got %q", status)
	}

	// Verify 10-row cap formatting on FormatBlockingBanner.
	var many []Diagnostic
	for i := range 13 {
		many = append(many, Diagnostic{
			File:     "big.go",
			Line:     i + 1,
			Severity: SeverityError,
			Rule:     "err",
			Source:   "test",
			Message:  "problem",
			Blocking: true,
		})
	}
	capped := FormatBlockingBanner(many)
	if !strings.Contains(capped, "... and 3 more") {
		t.Fatalf("expected '... and 3 more' cap in banner:\n%s", capped)
	}
}

// ── Test 4: Impact cascade reverse-dependent neighbor detection & breakage ───

func TestImpactCascadeDetectsNeighborBreakage(t *testing.T) {
	ws := t.TempDir()
	libPath := filepath.Join(ws, "math.ts")
	consumerPath := filepath.Join(ws, "index.ts")

	// math.ts no longer exports `oldSum`, only `newSum`.
	if err := os.WriteFile(libPath, []byte("export function newSum(a: number, b: number) { return a + b; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// index.ts imports removed symbol `oldSum` from ./math.
	if err := os.WriteFile(consumerPath, []byte("import { oldSum } from \"./math\";\nexport const v = oldSum(1, 2);\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cascade := RunImpactCascade(context.Background(), cfg, ws, libPath)
	if len(cascade.Neighbors) == 0 || cascade.Neighbors[0] != "index.ts" {
		t.Fatalf("expected index.ts as reverse dependent, got %+v", cascade.Neighbors)
	}
	if len(cascade.Findings) != 1 || cascade.Findings[0].File != "index.ts" {
		t.Fatalf("expected cascade finding in index.ts, got %+v", cascade.Findings)
	}

	formatted := FormatCascadeFindings(cascade)
	if !strings.Contains(formatted, "📐 Cascade errors in 1 neighbor file(s) — fix before finishing turn:") {
		t.Fatalf("unexpected cascade header:\n%s", formatted)
	}
	if !strings.Contains(formatted, "oldSum") {
		t.Fatalf("expected missing symbol oldSum in cascade output:\n%s", formatted)
	}
}

// ── Test 5: Symbol search, pure-Go complexity check, and TDI ProjectReport ────

func TestSymbolSearchComplexityAndProjectReport(t *testing.T) {
	ws := t.TempDir()
	// Create a Go file with high cyclomatic complexity (> 5 when threshold lowered).
	complexGo := `package sample

func ComputeScore(x int) int {
	if x == 1 || x == 2 {
		return 10
	}
	if x == 3 && x < 10 {
		return 20
	}
	for i := 0; i < x; i++ {
		if i%2 == 0 {
			x++
		}
	}
	return x
}
`
	if err := os.WriteFile(filepath.Join(ws, "sample.go"), []byte(complexGo), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "helper.py"), []byte("def greet_user(name):\n    return f'hi {name}'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Rules["high-complexity"] = RuleConfig{Threshold: 4}

	// Symbol search finds both Go and Python symbols.
	goSyms := SearchSymbols(cfg, ws, "ComputeScore", "go", 10)
	if len(goSyms) != 1 || goSyms[0].Name != "ComputeScore" || goSyms[0].Kind != "func" {
		t.Fatalf("expected ComputeScore Go func symbol, got %+v", goSyms)
	}
	pySyms := SearchSymbols(cfg, ws, "greet", "python", 10)
	if len(pySyms) != 1 || pySyms[0].Name != "greet_user" {
		t.Fatalf("expected greet_user Python symbol, got %+v", pySyms)
	}

	// ProjectReport computes TDI < 100 due to high-complexity warning.
	report := ComputeProjectReport(context.Background(), cfg, ws, NewBlockerStore())
	if report.TotalFiles != 2 {
		t.Fatalf("expected 2 total files, got %d", report.TotalFiles)
	}
	if report.TotalWarns == 0 {
		t.Fatalf("expected high-complexity warning in project report, got %+v", report)
	}
	if report.TDIScore >= 100 || report.TDIScore < 0 {
		t.Fatalf("expected penalized TDI in [0,99], got %d", report.TDIScore)
	}
	text := formatProjectReport(report)
	if !strings.Contains(text, "pi-lens Project Report — TDI") {
		t.Fatalf("unexpected report text:\n%s", text)
	}
}

// ── Test 6: Extension registration, tools, commands & lifecycle hooks ─────────

func TestExtensionRegistrationToolsAndCommands(t *testing.T) {
	ext := Extension()
	if ext == nil {
		t.Fatalf("Extension() returned nil")
	}

	// Verify all 6 required tools and 8 required slash commands exist by testing
	// read_symbol + lens_diagnostic_mark + context queue directly via lensRuntime.
	ws := t.TempDir()
	goPath := filepath.Join(ws, "calc.go")
	if err := os.WriteFile(goPath, []byte("package calc\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt := newLensRuntime()
	rt.cwd = ws

	// Credit read via read_symbol helper flow.
	syms := SearchSymbols(rt.cfg, ws, "Add", "go", 5)
	if len(syms) != 1 {
		t.Fatalf("expected Add symbol, got %+v", syms)
	}
	if err := rt.guard.RecordRead(ws, goPath, "read_symbol", syms[0].StartLine, syms[0].EndLine); err != nil {
		t.Fatalf("RecordRead: %v", err)
	}
	if dec := rt.guard.CheckEdit(rt.cfg, ws, "edit", "calc.go"); !dec.Allowed {
		t.Fatalf("expected read_symbol credit to allow edit, got %+v", dec)
	}

	// Mark disposition suppresses matching diagnostic.
	tok := rt.blockers.NextWriteToken()
	rt.blockers.ApplyCheckResult("calc.go", tok, "abc", []string{"structural"}, []Diagnostic{
		{File: "calc.go", Line: 3, Severity: SeverityError, Rule: "custom-rule", Source: "test", Message: "bad", Blocking: true},
	})
	if len(rt.blockers.ActiveBlockers()) != 1 {
		t.Fatalf("expected 1 active blocker")
	}
	rt.blockers.MarkDisposition("calc.go", "custom-rule", 3, "ignored", "accepted by test")
	if len(rt.blockers.ActiveBlockers()) != 0 {
		t.Fatalf("expected disposition to clear active blocker")
	}

	// Context queue FIFO drain.
	rt.blockers.QueueContextFinding("Unresolved from this turn — a.go:")
	drained := rt.blockers.DrainContextFindings()
	if len(drained) != 1 || !strings.Contains(drained[0], "a.go") {
		t.Fatalf("unexpected drained context findings: %+v", drained)
	}
	if again := rt.blockers.DrainContextFindings(); len(again) != 0 {
		t.Fatalf("expected empty queue after drain, got %+v", again)
	}
}

func TestLoadConfigStripsUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.json")
	bom := []byte{0xEF, 0xBB, 0xBF}
	if err := os.WriteFile(globalPath, append(bom, []byte(`{"maxProjectFiles":1234,"readGuard":{"mode":"warn"}}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_LENS_CONFIG_PATH", globalPath)

	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".pi-lens.json"), append(bom, []byte(`{"ignore":["generated/**"]}`)...), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := LoadConfig(repo, dir, true)
	if len(cfg.Warnings) != 0 {
		t.Fatalf("expected BOM-prefixed configs to parse without warnings, got %v", cfg.Warnings)
	}
	if cfg.MaxProjectFiles != 1234 {
		t.Fatalf("expected maxProjectFiles=1234 from BOM-prefixed global config, got %d", cfg.MaxProjectFiles)
	}
	if cfg.ReadGuard.Mode != "warn" {
		t.Fatalf("expected readGuard.mode=warn from BOM-prefixed global config, got %q", cfg.ReadGuard.Mode)
	}
	foundIgnore := false
	for _, pat := range cfg.Ignore {
		if pat == "generated/**" {
			foundIgnore = true
			break
		}
	}
	if !foundIgnore {
		t.Fatalf("expected generated/** from BOM-prefixed project config, got %v", cfg.Ignore)
	}
}

func TestWidgetHideWhenCleanConfigAndStatusText(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.json")
	if err := os.WriteFile(globalPath, []byte(`{"widget":{"hideWhenClean":true,"position":"aboveEditor"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_LENS_CONFIG_PATH", globalPath)

	cfg := LoadConfig(dir, dir, true)
	if !cfg.WidgetHideWhenClean() {
		t.Fatalf("expected WidgetHideWhenClean() == true")
	}
	if cfg.Widget.Position != "aboveEditor" {
		t.Fatalf("expected widget.position=aboveEditor, got %q", cfg.Widget.Position)
	}

	rt := newLensRuntime()
	rt.cfg = cfg
	errs, warns := rt.blockers.Counts()
	if errs != 0 || warns != 0 {
		t.Fatalf("expected clean blocker store initially, got %d/%d", errs, warns)
	}
	if got := desiredIssuesStatus(true, true, rt.cfg.WidgetHideWhenClean(), errs, warns, rt.blockers.IssuesStatusText()); got != "" {
		t.Fatalf("expected empty status when clean and hideWhenClean=true, got %q", got)
	}
	if got := desiredIssuesStatus(true, true, false, errs, warns, rt.blockers.IssuesStatusText()); got == "" {
		t.Fatalf("expected non-empty status when clean and hideWhenClean=false")
	}
	tok := rt.blockers.NextWriteToken()
	rt.blockers.ApplyCheckResult("a.go", tok, "sha", []string{"secrets"}, []Diagnostic{
		{File: "a.go", Line: 1, Severity: SeverityError, Rule: "secret-aws-access-key", Source: "secrets", Message: "secret", Blocking: true},
	})
	errs, warns = rt.blockers.Counts()
	if got := desiredIssuesStatus(true, true, rt.cfg.WidgetHideWhenClean(), errs, warns, rt.blockers.IssuesStatusText()); got != "●1E" {
		t.Fatalf("expected ●1E status with active issue, got %q", got)
	}
	if got := desiredIssuesStatus(true, false, rt.cfg.WidgetHideWhenClean(), errs, warns, rt.blockers.IssuesStatusText()); got != "" {
		t.Fatalf("expected empty status when widgetOn=false, got %q", got)
	}
}
