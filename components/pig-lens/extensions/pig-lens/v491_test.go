package piglens

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pi-in-Go/PiG/extensions/sdk"
)

func TestConfigV491ContextShowAutoClearAndScannerToggles(t *testing.T) {
	dir := t.TempDir()
	global := filepath.Join(dir, "global.json")
	content := `{
  "contextInjection": {"show": true},
  "widget": {"autoClearTurns": 2},
  "opengrep": {"enabled": false},
  "astGrep": {"enabled": false},
  "zizmor": {"enabled": false},
  "typos": {"enabled": false}
}`
	if err := os.WriteFile(global, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_LENS_CONFIG_PATH", global)
	cfg := LoadConfig(dir, dir, true)
	if !cfg.ContextInjectionShow() {
		t.Fatalf("expected contextInjection.show=true")
	}
	if cfg.Widget.AutoClearTurns != 2 {
		t.Fatalf("expected widget.autoClearTurns=2, got %d", cfg.Widget.AutoClearTurns)
	}
	for name, enabled := range map[string]bool{
		"opengrep": cfg.OpengrepEnabled(),
		"astGrep":  cfg.AstGrepEnabled(),
		"zizmor":   cfg.ZizmorEnabled(),
		"typos":    cfg.TyposEnabled(),
	} {
		if enabled {
			t.Fatalf("expected %s.enabled=false, got enabled", name)
		}
	}

	// Invalid autoClearTurns warns and is ignored instead of failing the file.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"widget":{"autoClearTurns":1.5}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_LENS_CONFIG_PATH", bad)
	cfg = LoadConfig(dir, dir, true)
	if cfg.Widget.AutoClearTurns != 0 {
		t.Fatalf("expected invalid autoClearTurns ignored (0), got %d", cfg.Widget.AutoClearTurns)
	}
	foundWarn := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "autoClearTurns") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected warning about invalid autoClearTurns, got %v", cfg.Warnings)
	}

	// Project config may disable auxiliary scanners only when trusted.
	t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	projectCfg := `{"astGrep":{"enabled":false},"opengrep":{"enabled":false},"zizmor":{"enabled":false},"typos":{"enabled":false}}`
	if err := os.WriteFile(filepath.Join(repo, ".pi-lens.json"), []byte(projectCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := LoadConfig(repo, dir, true)
	if trusted.AstGrepEnabled() || trusted.OpengrepEnabled() || trusted.ZizmorEnabled() || trusted.TyposEnabled() {
		t.Fatalf("expected trusted project config to disable auxiliary scanners")
	}
	untrusted := LoadConfig(repo, dir, false)
	if !untrusted.AstGrepEnabled() || !untrusted.OpengrepEnabled() || !untrusted.ZizmorEnabled() || !untrusted.TyposEnabled() {
		t.Fatalf("expected untrusted project config not to disable auxiliary scanners")
	}
	joined := strings.Join(untrusted.SkippedProjectFields, ",")
	if !strings.Contains(joined, "astGrep.enabled=false") {
		t.Fatalf("expected skipped project field for astGrep.enabled=false, got %v", untrusted.SkippedProjectFields)
	}
}

func TestWholeNumberEnvParsing(t *testing.T) {
	valid := map[string]int{
		"12":   12,
		" 12 ": 12,
		"12ms": 12,
		"0":    0,
	}
	for raw, want := range valid {
		got, ok := parseWholeNumberEnv(raw)
		if !ok || got != want {
			t.Fatalf("parseWholeNumberEnv(%q) = %d,%v want %d,true", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "  ", "10s", "2m", "2e5", "-5", "12.5", "Infinity", "12MS", "abc"} {
		if _, ok := parseWholeNumberEnv(raw); ok {
			t.Fatalf("parseWholeNumberEnv(%q) unexpectedly accepted", raw)
		}
	}

	t.Setenv("PI_LENS_TEST_KNOB", "12ms")
	if got := NonNegativeIntEnv("PI_LENS_TEST_KNOB", 7, 0); got != 12 {
		t.Fatalf("NonNegativeIntEnv = %d want 12", got)
	}
	if got := PositiveIntEnv("PI_LENS_TEST_KNOB", 7, 10); got != 10 {
		t.Fatalf("PositiveIntEnv clamp = %d want 10", got)
	}
	t.Setenv("PI_LENS_TEST_KNOB", "0")
	if got := NonNegativeIntEnv("PI_LENS_TEST_KNOB", 7, 0); got != 0 {
		t.Fatalf("NonNegativeIntEnv with zero = %d want 0", got)
	}
	if got := PositiveIntEnv("PI_LENS_TEST_KNOB", 7, 0); got != 7 {
		t.Fatalf("PositiveIntEnv with zero = %d want fallback 7", got)
	}
	for _, raw := range []string{"10s", "2e5", "-5", "12.5", "12MS", "abc"} {
		t.Setenv("PI_LENS_TEST_KNOB", raw)
		if got := PositiveIntEnv("PI_LENS_TEST_KNOB", 7, 0); got != 7 {
			t.Fatalf("PositiveIntEnv(%q) = %d want fallback 7", raw, got)
		}
	}
	t.Setenv("PI_LENS_TEST_KNOB", "   ")
	if got := NonNegativeIntEnv("PI_LENS_TEST_KNOB", 7, 0); got != 7 {
		t.Fatalf("blank env = %d want fallback 7", got)
	}
}

func TestGeneratedFileDetectionAndPipeline(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	attrs := "*.marked.ts linguist-generated\nplain.ts linguist-generated\nplain.ts linguist-generated=false\n"
	if err := os.WriteFile(filepath.Join(ws, ".gitattributes"), []byte(attrs), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", ".gitattributes"), []byte("plain.ts linguist-generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !IsGeneratedFile(ws, "a.marked.ts") {
		t.Fatalf("expected *.marked.ts linguist-generated to be generated")
	}
	if IsGeneratedFile(ws, "plain.ts") {
		t.Fatalf("expected plain.ts linguist-generated=false not to be generated")
	}
	if !IsGeneratedFile(ws, "sub/plain.ts") {
		t.Fatalf("expected nested .gitattributes override to mark sub/plain.ts generated")
	}
	if !IsGeneratedFile(ws, "package-lock.json") || !IsGeneratedFile(ws, "aube-lock.yaml") {
		t.Fatalf("expected lockfiles to be detected as generated")
	}
	if IsGeneratedFile(ws, "normal.go") {
		t.Fatalf("expected normal.go not to be generated")
	}

	// Generated file skips normal checks, but secrets scan still covers it.
	bad := filepath.Join(ws, "bad.marked.ts")
	if err := os.WriteFile(bad, []byte("export function broken( {\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := RunPostWritePipeline(context.Background(), DefaultConfig(), ws, bad)
	if !res.Generated {
		t.Fatalf("expected pipeline to mark bad.marked.ts generated, got %+v", res)
	}
	if len(res.Diagnostics) != 0 {
		t.Fatalf("expected generated file to skip structural checks, got %+v", res.Diagnostics)
	}

	secret := filepath.Join(ws, "secret.marked.ts")
	if err := os.WriteFile(secret, []byte("export const key = \"AKIAIOSFODNN7EXAMPLE\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = RunPostWritePipeline(context.Background(), DefaultConfig(), ws, secret)
	if !res.EarlyExit || len(res.Blocking) == 0 || res.Blocking[0].Rule != "secret-aws-access-key" {
		t.Fatalf("expected secrets scan to still cover generated files, got %+v", res)
	}
}

func TestHardcodedSecretNameFalsePositives(t *testing.T) {
	lines := strings.Join([]string{
		`api_key = "abcdefghijklmnop"`,
		`author = "abcdefghijklmnop"`,
		`tokenizer = "abcdefghijklmnop"`,
		`passwordless = "abcdefghijklmnop"`,
		`password_type = "abcdefghijklmnop"`,
		`secret_url = "abcdefghijklmnop"`,
		`authcode = "abcdefghijklmnop"`,
		`bearerauth = "abcdefghijklmnop"`,
		`const aws = "AKIAIOSFODNN7EXAMPLE"`,
	}, "\n")
	diags := ScanSecrets("secrets.go", []byte(lines))
	rulesByLine := make(map[int]string)
	for _, d := range diags {
		rulesByLine[d.Line] = d.Rule
	}
	if rulesByLine[1] != "secret-generic-api-key" {
		t.Fatalf("expected api_key assignment to fire, got %v", rulesByLine)
	}
	for _, line := range []int{2, 3, 4, 5, 6, 7} {
		if rule, ok := rulesByLine[line]; ok {
			t.Fatalf("expected line %d not to fire, got %s", line, rule)
		}
	}
	if rulesByLine[8] != "secret-generic-api-key" {
		t.Fatalf("expected bearerauth assignment to fire, got %v", rulesByLine)
	}
	if rulesByLine[9] != "secret-aws-access-key" {
		t.Fatalf("expected AWS key to fire, got %v", rulesByLine)
	}
}

func TestFindingsReportedOnceAndCommitGateCoverage(t *testing.T) {
	store := NewBlockerStore()
	store.AdvanceTurn()
	errDiag := Diagnostic{File: "a.go", Line: 1, Severity: SeverityError, Rule: "r1", Source: "test", Message: "full error one", Blocking: true}
	warnDiag := Diagnostic{File: "a.go", Line: 2, Severity: SeverityWarning, Rule: "r2", Source: "test", Message: "warn one"}

	first := store.FormatBlockingReport("a.go", []Diagnostic{errDiag})
	if !strings.Contains(first, "full error one") || !strings.Contains(first, "STOP") {
		t.Fatalf("expected full first error report, got %q", first)
	}
	second := store.FormatBlockingReport("a.go", []Diagnostic{errDiag})
	if !strings.Contains(second, "still unresolved") || strings.Contains(second, "full error one") {
		t.Fatalf("expected concise repeated error report, got %q", second)
	}

	firstWarn := store.FormatNewWarnings("a.go", []Diagnostic{warnDiag})
	if !strings.Contains(firstWarn, "warn one") {
		t.Fatalf("expected new warning in report, got %q", firstWarn)
	}
	if againWarn := store.FormatNewWarnings("a.go", []Diagnostic{warnDiag}); againWarn != "" {
		t.Fatalf("expected repeated warning omitted, got %q", againWarn)
	}

	// After compaction/forget, full text returns.
	store.ForgetTold()
	afterCompact := store.FormatBlockingReport("a.go", []Diagnostic{errDiag})
	if !strings.Contains(afterCompact, "full error one") {
		t.Fatalf("expected full error text after ForgetTold, got %q", afterCompact)
	}
	store.ApplyCheckResult("a.go", store.NextWriteToken(), "sha", []string{"test"}, []Diagnostic{errDiag})
	replay := store.FormatTurnEndReplay()
	if !strings.Contains(replay, "still unresolved") {
		t.Fatalf("expected turn-end replay concise repeat, got %q", replay)
	}

	// Commit gate refuses skipped/failed/timed-out linter coverage.
	gate := NewBlockerStore()
	gate.AdvanceTurn()
	gate.ApplyCheckResult("a.go", gate.NextWriteToken(), "sha1", []string{"go-vet"}, nil, RunnerGap{Name: "go-vet", Status: RunnerOutcomeTimedOut})
	if ok, _ := gate.CommitGateAllows(); ok {
		t.Fatalf("expected commit gate closed on timed-out linter")
	}
	if status := gate.IssuesStatusText(); strings.Contains(status, "clean") || !strings.Contains(status, "?1U") {
		t.Fatalf("expected unchecked status not clean, got %q", status)
	}
	if got := gate.UncheckedRunners(); len(got) != 1 || got[0].Runners[0].Name != "go-vet" {
		t.Fatalf("expected unchecked record for go-vet, got %+v", got)
	}
	gate.ApplyCheckResult("a.go", gate.NextWriteToken(), "sha2", []string{"go-vet"}, nil)
	if ok, reasons := gate.CommitGateAllows(); !ok {
		t.Fatalf("expected clean check to reopen commit gate, reasons=%v", reasons)
	}
	if status := gate.IssuesStatusText(); status != "✓ clean" {
		t.Fatalf("expected clean status after linter answers, got %q", status)
	}

	// Outcome classification never treats failures/timeouts as clean.
	if got := classifyRunnerOutcome("x", "", 1, true, nil); got.Status != RunnerOutcomeTimedOut {
		t.Fatalf("expected timed-out, got %+v", got)
	}
	if got := classifyRunnerOutcome("x", "boom", 2, false, nil); got.Status != RunnerOutcomeFailed {
		t.Fatalf("expected failed, got %+v", got)
	}
	if got := classifyRunnerOutcome("x", "", 0, false, nil); got.Status != RunnerOutcomeClean {
		t.Fatalf("expected clean, got %+v", got)
	}
	if got := classifyRunnerOutcome("x", "", 1, false, []Diagnostic{errDiag}); got.Status != RunnerOutcomeFindings {
		t.Fatalf("expected findings, got %+v", got)
	}

	// widget.autoClearTurns retires rows only after N full untouched turns.
	rows := NewBlockerStore()
	rows.AdvanceTurn()
	rows.ApplyCheckResult("clean.go", rows.NextWriteToken(), "sha", []string{"secrets"}, nil)
	if rows.RowCount() != 1 {
		t.Fatalf("expected 1 tracked row, got %d", rows.RowCount())
	}
	rows.AdvanceTurnWithAutoClear(1)
	if rows.RowCount() != 1 {
		t.Fatalf("expected row kept after 1 untouched turn with autoClearTurns=1")
	}
	rows.AdvanceTurnWithAutoClear(1)
	if rows.RowCount() != 0 || rows.AutoClearedCount() != 1 {
		t.Fatalf("expected row auto-cleared after 2 untouched turns, rows=%d cleared=%d", rows.RowCount(), rows.AutoClearedCount())
	}
}

func TestReadOnlyPiToolsNeverMistakenForEdits(t *testing.T) {
	ws := t.TempDir()
	app := filepath.Join(ws, "app.go")
	if err := os.WriteFile(app, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	guard := NewReadGuard()
	for _, name := range []string{"read", "grep", "find", "ls", "todo"} {
		if !IsReadOnlyToolName(name) {
			t.Fatalf("expected %s to be read-only", name)
		}
		if IsEditToolName(name) {
			t.Fatalf("expected %s not to be an edit tool", name)
		}
		if dec := guard.CheckEdit(cfg, ws, name, "app.go"); !dec.Allowed {
			t.Fatalf("expected %s never to be guarded as an edit, got %+v", name, dec)
		}
	}
}

func TestReadOnlyToolResultDoesNotCreditEditAndShowToggleCommand(t *testing.T) {
	t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))
	t.Setenv("PATH", t.TempDir())
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := startFakeHost(t, Extension(), repo, testTrustStateTrusted, false, true)
	defer h.close()
	h.emitEvent(sdk.EventSessionStart, map[string]any{})

	// A grep result (even after an external change) must not create read/write
	// evidence or treat later grep calls as edits.
	h.emitEvent(sdk.EventToolResult, map[string]any{
		"toolName": "grep",
		"input":    map[string]any{"pattern": "main", "path": "app.go"},
	})
	if resp := h.emitEvent(sdk.EventToolCall, map[string]any{
		"toolName": "grep",
		"input":    map[string]any{"pattern": "main", "path": "app.go"},
	}); toolCallBlocked(resp) {
		t.Fatalf("expected grep tool call not to be blocked")
	}
	if resp := h.emitEvent(sdk.EventToolCall, map[string]any{
		"toolName": "edit",
		"input":    map[string]any{"path": "app.go"},
	}); !toolCallBlocked(resp) {
		t.Fatalf("expected unread edit still blocked after grep result")
	}

	// /lens-context-show-toggle toggles display for the session.
	h.notifies = nil
	h.sentMsgs = nil
	h.sendRequest(map[string]any{"method": "command", "tool": "lens-context-show-toggle"})
	msgs := append(h.notifies, h.sentMsgs...)
	if len(msgs) == 0 || !strings.Contains(strings.Join(msgs, "\n"), "shown") {
		t.Fatalf("expected show-toggle command to report shown, got notifies=%v sent=%v", h.notifies, h.sentMsgs)
	}
	h.notifies = nil
	h.sentMsgs = nil
	h.sendRequest(map[string]any{"method": "command", "tool": "lens-context-show-toggle"})
	msgs = append(h.notifies, h.sentMsgs...)
	if len(msgs) == 0 || !strings.Contains(strings.Join(msgs, "\n"), "hidden") {
		t.Fatalf("expected second show-toggle to report hidden, got notifies=%v sent=%v", h.notifies, h.sentMsgs)
	}
}

func TestCascadeV491LanguagesReExportsAndSessionIsolation(t *testing.T) {
	// TypeScript barrel: math.ts <- index.ts (export *) <- consumer.ts, plus Vue.
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "math.ts"), []byte("export function newSum(a: number, b: number) { return a + b; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "index.ts"), []byte("export * from \"./math\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "consumer.ts"), []byte("import { oldSum } from \"./index\";\nexport const v = oldSum(1, 2);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "App.vue"), []byte("<script setup>\nimport { newSum } from \"./math\";\nconst x = newSum(1, 2);\n</script>\n<template><div>{{ x }}</div></template>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cascade := RunImpactCascade(context.Background(), cfg, ws, filepath.Join(ws, "math.ts"))
	neighbors := strings.Join(cascade.Neighbors, ",")
	for _, want := range []string{"index.ts", "consumer.ts", "App.vue"} {
		if !strings.Contains(neighbors, want) {
			t.Fatalf("expected %s in cascade neighbors, got %v", want, cascade.Neighbors)
		}
	}
	foundConsumer := false
	for _, f := range cascade.Findings {
		if f.File == "consumer.ts" {
			foundConsumer = true
			if len(f.Diagnostics) == 0 || !strings.Contains(f.Diagnostics[0].Message, "oldSum") {
				t.Fatalf("expected missing oldSum cascade finding in consumer.ts, got %+v", f.Diagnostics)
			}
		}
	}
	if !foundConsumer {
		t.Fatalf("expected consumer.ts cascade finding through index.ts re-export, got %+v", cascade.Findings)
	}

	// Dart import/export neighbors.
	wsDart := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDart, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDart, "pubspec.yaml"), []byte("name: dartapp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDart, "lib", "a.dart"), []byte("int foo() => 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDart, "lib", "b.dart"), []byte("import 'a.dart';\nint bar() => foo();\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDart, "lib", "c.dart"), []byte("export 'a.dart';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDart, "lib", "d.dart"), []byte("import 'package:dartapp/a.dart';\nint baz() => foo();\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dartNeighbors := strings.Join(FindReverseDependents(cfg, wsDart, filepath.Join(wsDart, "lib", "a.dart")), ",")
	for _, want := range []string{"lib/b.dart", "lib/c.dart", "lib/d.dart"} {
		if !strings.Contains(dartNeighbors, want) {
			t.Fatalf("expected %s in Dart neighbors, got %v", want, dartNeighbors)
		}
	}

	// C# callers of uniquely named method and constructor.
	wsCS := t.TempDir()
	calcPath := filepath.Join(wsCS, "Calc.cs")
	calc := `namespace Demo {
    public class WidgetBuilder {
        public WidgetBuilder() {}
    }
    public class Calc {
        public int ComputeWidgetValue(int x) { return x + 1; }
    }
}
`
	use := `namespace Demo {
    public class Use {
        public void Run() {
            var b = new WidgetBuilder();
            var c = new Calc();
            var v = c.ComputeWidgetValue(1);
        }
    }
}
`
	if err := os.WriteFile(calcPath, []byte(calc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsCS, "Use.cs"), []byte(use), 0o644); err != nil {
		t.Fatal(err)
	}
	csNeighbors := strings.Join(FindReverseDependents(cfg, wsCS, calcPath), ",")
	if !strings.Contains(csNeighbors, "Use.cs") {
		t.Fatalf("expected Use.cs in C# neighbors, got %v", csNeighbors)
	}

	// Session isolation: separate runtimes and workspaces leak no state.
	rtA := newLensRuntime()
	rtB := newLensRuntime()
	rtA.cwd = ws
	rtA.blockers.AdvanceTurn()
	rtA.blockers.ApplyCheckResult("a.go", rtA.blockers.NextWriteToken(), "sha", []string{"secrets"}, []Diagnostic{
		{File: "a.go", Line: 1, Severity: SeverityError, Rule: "r1", Source: "test", Message: "only A", Blocking: true},
	})
	if len(rtB.blockers.ActiveBlockers()) != 0 || rtB.blockers.CurrentTurn() != 0 {
		t.Fatalf("expected second session runtime to start clean")
	}
	if first := rtB.blockers.FormatBlockingReport("a.go", []Diagnostic{
		{File: "a.go", Line: 1, Severity: SeverityError, Rule: "r1", Source: "test", Message: "only A", Blocking: true},
	}); !strings.Contains(first, "only A") {
		t.Fatalf("expected second session told-set not to inherit first session's report, got %q", first)
	}
	wsOther := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsOther, "math.ts"), []byte("export const onlyOther = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsOther, "index.ts"), []byte("export * from \"./math\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsOther, "consumer.ts"), []byte("import { onlyOther } from \"./index\";\nexport const y = onlyOther;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := RunImpactCascade(context.Background(), cfg, wsOther, filepath.Join(wsOther, "math.ts"))
	for _, n := range other.Neighbors {
		if n == "App.vue" {
			t.Fatalf("unexpected cross-session cascade neighbor %q", n)
		}
	}
	if len(other.Findings) != 0 {
		t.Fatalf("expected clean other workspace, got %+v", other.Findings)
	}
}
