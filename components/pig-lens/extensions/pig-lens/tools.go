package piglens

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Pi-in-Go/PiG/extensions/sdk"
)

// SymbolMatch describes a discovered symbol definition in the workspace.
type SymbolMatch struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // func | type | class | const | var | interface | struct
	File      string `json:"file"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Signature string `json:"signature"`
}

// FileMetrics summarizes complexity and diagnostic stats for a single file.
type FileMetrics struct {
	File       string `json:"file"`
	Language   string `json:"language"`
	Lines      int    `json:"lines"`
	Complexity int    `json:"complexity"`
	Errors     int    `json:"errors"`
	Warnings   int    `json:"warnings"`
}

// ProjectReport is the Technical Debt Index (TDI, 0-100) and workspace breakdown.
type ProjectReport struct {
	TDIScore     int            `json:"tdiScore"` // 0 (worst) to 100 (cleanest)
	Grade        string         `json:"grade"`    // A | B | C | D | F
	TotalFiles   int            `json:"totalFiles"`
	TotalLines   int            `json:"totalLines"`
	TotalErrors  int            `json:"totalErrors"`
	TotalWarns   int            `json:"totalWarnings"`
	ByLanguage   map[string]int `json:"byLanguage"`
	Hotspots     []FileMetrics  `json:"hotspots,omitempty"`
	ActiveBlocks int            `json:"activeBlockers"`
}

var (
	tsSymbolRe   = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(function|class|interface|type|enum|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	pySymbolRe   = regexp.MustCompile(`(?m)^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rustSymbolRe = regexp.MustCompile(`(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|type|const|impl)\s+([A-Za-z_][A-Za-z0-9_]*)`)
)

// SearchSymbols searches workspace source files for Go/TS/JS/Python/Rust symbol definitions matching query.
func SearchSymbols(cfg LensConfig, cwd, query, langFilter string, limit int) []SymbolMatch {
	if limit <= 0 {
		limit = 50
	}
	qLower := strings.ToLower(strings.TrimSpace(query))
	files := listWorkspaceSourceFiles(cfg, cwd, cfg.MaxProjectFiles)
	var matches []SymbolMatch

	for _, rel := range files {
		lang := DetectLanguage(rel)
		if langFilter != "" && !strings.EqualFold(lang, langFilter) {
			continue
		}
		abs := filepath.Join(cwd, filepath.FromSlash(rel))
		syms := extractFileSymbols(abs, rel, lang)
		for _, sym := range syms {
			if qLower == "" || strings.Contains(strings.ToLower(sym.Name), qLower) {
				matches = append(matches, sym)
				if len(matches) >= limit {
					return matches
				}
			}
		}
	}
	return matches
}

func extractFileSymbols(abs, rel, lang string) []SymbolMatch {
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")

	if lang == "go" {
		return extractGoSymbols(rel, data, lines)
	}

	var re *regexp.Regexp
	switch lang {
	case "typescript", "javascript":
		re = tsSymbolRe
	case "python":
		re = pySymbolRe
	case "rust":
		re = rustSymbolRe
	default:
		return nil
	}

	var out []SymbolMatch
	for idx, line := range lines {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		startLine := idx + 1
		endLine := estimateSymbolEndLine(lines, idx, lang)
		out = append(out, SymbolMatch{
			Name:      m[2],
			Kind:      m[1],
			File:      rel,
			StartLine: startLine,
			EndLine:   endLine,
			Signature: strings.TrimSpace(line),
		})
	}
	return out
}

func extractGoSymbols(rel string, data []byte, lines []string) []SymbolMatch {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, data, 0)
	if err != nil {
		return nil
	}
	var out []SymbolMatch
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			start := fset.Position(d.Pos()).Line
			end := fset.Position(d.End()).Line
			sig := ""
			if start >= 1 && start <= len(lines) {
				sig = strings.TrimSpace(lines[start-1])
			}
			out = append(out, SymbolMatch{
				Name:      d.Name.Name,
				Kind:      "func",
				File:      rel,
				StartLine: start,
				EndLine:   end,
				Signature: sig,
			})
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					start := fset.Position(sp.Pos()).Line
					end := fset.Position(sp.End()).Line
					kind := "type"
					switch sp.Type.(type) {
					case *ast.StructType:
						kind = "struct"
					case *ast.InterfaceType:
						kind = "interface"
					}
					sig := ""
					if start >= 1 && start <= len(lines) {
						sig = strings.TrimSpace(lines[start-1])
					}
					out = append(out, SymbolMatch{
						Name:      sp.Name.Name,
						Kind:      kind,
						File:      rel,
						StartLine: start,
						EndLine:   end,
						Signature: sig,
					})
				case *ast.ValueSpec:
					for _, id := range sp.Names {
						if id.Name == "_" {
							continue
						}
						start := fset.Position(id.Pos()).Line
						end := fset.Position(sp.End()).Line
						sig := ""
						if start >= 1 && start <= len(lines) {
							sig = strings.TrimSpace(lines[start-1])
						}
						out = append(out, SymbolMatch{
							Name:      id.Name,
							Kind:      strings.ToLower(d.Tok.String()),
							File:      rel,
							StartLine: start,
							EndLine:   end,
							Signature: sig,
						})
					}
				}
			}
		}
	}
	return out
}

func estimateSymbolEndLine(lines []string, startIdx int, lang string) int {
	if lang == "python" {
		baseIndent := len(lines[startIdx]) - len(strings.TrimLeft(lines[startIdx], " \t"))
		end := startIdx + 1
		for i := startIdx + 1; i < len(lines) && i < startIdx+200; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			indent := len(lines[i]) - len(strings.TrimLeft(lines[i], " \t"))
			if indent <= baseIndent {
				break
			}
			end = i + 1
		}
		return end
	}

	depth := 0
	opened := false
	for i := startIdx; i < len(lines) && i < startIdx+250; i++ {
		for _, ch := range lines[i] {
			if ch == '{' {
				depth++
				opened = true
			} else if ch == '}' {
				depth--
				if opened && depth <= 0 {
					return i + 1
				}
			}
		}
	}
	end := startIdx + 1
	if end > len(lines) {
		end = len(lines)
	}
	return end
}

// ComputeProjectReport computes the Technical Debt Index (0-100) and complexity/diagnostic breakdown.
func ComputeProjectReport(ctx context.Context, cfg LensConfig, cwd string, blockers *BlockerStore) ProjectReport {
	files := listWorkspaceSourceFiles(cfg, cwd, cfg.MaxProjectFiles)
	report := ProjectReport{
		TotalFiles: len(files),
		ByLanguage: make(map[string]int),
	}
	if blockers != nil {
		active, _, _, _ := blockers.Stats()
		report.ActiveBlocks = active
	}

	var allMetrics []FileMetrics
	for _, rel := range files {
		abs := filepath.Join(cwd, filepath.FromSlash(rel))
		lang := DetectLanguage(abs)
		report.ByLanguage[lang]++
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		lines := strings.Count(string(data), "\n") + 1
		report.TotalLines += lines

		diags := ScanSecrets(rel, data)
		diags = append(diags, runPureGoChecks(cfg, rel, lang, data)...)
		if blockers != nil {
			diags = blockers.FilterDiagnostics(cfg, diags)
		}

		var errs, warns int
		for _, d := range diags {
			switch d.Severity {
			case SeverityError:
				errs++
			case SeverityWarning:
				warns++
			}
		}
		report.TotalErrors += errs
		report.TotalWarns += warns

		comp := estimateFileComplexity(lang, rel, data)
		allMetrics = append(allMetrics, FileMetrics{
			File:       rel,
			Language:   lang,
			Lines:      lines,
			Complexity: comp,
			Errors:     errs,
			Warnings:   warns,
		})
	}

	// Sort hotspots by (errors desc, warnings desc, complexity desc).
	sort.Slice(allMetrics, func(i, j int) bool {
		if allMetrics[i].Errors != allMetrics[j].Errors {
			return allMetrics[i].Errors > allMetrics[j].Errors
		}
		if allMetrics[i].Warnings != allMetrics[j].Warnings {
			return allMetrics[i].Warnings > allMetrics[j].Warnings
		}
		return allMetrics[i].Complexity > allMetrics[j].Complexity
	})
	if len(allMetrics) > 10 {
		report.Hotspots = allMetrics[:10]
	} else {
		report.Hotspots = allMetrics
	}

	// TDI Score: 100 minus penalties for errors (12 pts), warnings (3 pts), and high-complexity files.
	score := 100
	score -= report.TotalErrors * 12
	score -= report.TotalWarns * 3
	for _, m := range allMetrics {
		if m.Complexity > cfg.RuleThreshold("high-complexity", defaultComplexityThreshold)*2 {
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	report.TDIScore = score
	switch {
	case score >= 90:
		report.Grade = "A"
	case score >= 80:
		report.Grade = "B"
	case score >= 65:
		report.Grade = "C"
	case score >= 50:
		report.Grade = "D"
	default:
		report.Grade = "F"
	}
	_ = ctx
	return report
}

func estimateFileComplexity(lang, rel string, data []byte) int {
	if lang == "go" {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, rel, data, 0)
		if err == nil {
			maxCC := 1
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					if cc := goFuncComplexity(fn.Body); cc > maxCC {
						maxCC = cc
					}
				}
			}
			return maxCC
		}
	}
	return len(branchWordRe.FindAllIndex(data, -1)) + 1
}

// registerTools registers all official pi-lens tools on the PiG extension.
func (rt *lensRuntime) registerTools(ext *sdk.Extension) {
	// 1. lens_diagnostics
	ext.Tool(
		"lens_diagnostics",
		"Run pi-lens diagnostics (secrets, syntax, structural complexity/fan-out, and language linters) on a file or workspace.",
		sdk.Schema{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "Optional file or directory path relative to workspace. Omit to check workspace.",
				},
			},
		},
		func(ctx sdk.Context, params map[string]any) (any, error) {
			cfg, cwd := rt.configAndCwd(ctx)
			target := strings.TrimSpace(stringParam(params, "path"))
			var allDiags []Diagnostic
			var skippedRunners []string
			var disabledRunners []string
			var unchecked []RunnerGap
			var checkedFiles int

			collect := func(res PipelineResult) {
				skippedRunners = unionStrings(skippedRunners, res.SkippedRunners)
				disabledRunners = unionStrings(disabledRunners, res.DisabledRunners)
				unchecked = append(unchecked, res.UncheckedGaps()...)
				allDiags = append(allDiags, rt.blockers.FilterDiagnostics(cfg, res.Diagnostics)...)
				checkedFiles++
			}

			if target != "" {
				abs := resolvePath(cwd, target)
				info, err := os.Stat(abs)
				if err != nil {
					return sdk.ToolResult{Content: fmt.Sprintf("error: cannot access %s: %v", target, err), IsError: true}, nil
				}
				if !info.IsDir() {
					collect(RunPostWritePipeline(context.Background(), cfg, cwd, abs))
				} else {
					subFiles := listWorkspaceSourceFiles(cfg, abs, 200)
					for _, sf := range subFiles {
						collect(RunPostWritePipeline(context.Background(), cfg, cwd, filepath.Join(abs, filepath.FromSlash(sf))))
					}
				}
			} else {
				wsFiles := listWorkspaceSourceFiles(cfg, cwd, 100)
				for _, sf := range wsFiles {
					collect(RunPostWritePipeline(context.Background(), cfg, cwd, filepath.Join(cwd, filepath.FromSlash(sf))))
				}
			}
			if len(skippedRunners) > 0 {
				rt.warnUntrustedSkippedOnce(ctx, skippedRunners)
			}

			var b strings.Builder
			fmt.Fprintf(&b, "Checked %d file(s): %d diagnostic(s)\n", checkedFiles, len(allDiags))
			for _, d := range allDiags {
				fmt.Fprintf(&b, "  - [%s] %s:%d (%s/%s): %s\n", d.Severity, d.File, d.Line, d.Source, d.Rule, d.Message)
			}
			if len(unchecked) > 0 {
				fmt.Fprintf(&b, "Not clean: %d linter coverage gap(s) — %s\n", len(unchecked), formatRunnerGaps(unchecked))
			}
			if len(disabledRunners) > 0 {
				fmt.Fprintf(&b, "Switched off by config: %s\n", strings.Join(disabledRunners, ", "))
			}
			return sdk.ToolResult{
				Content: strings.TrimRight(b.String(), "\n"),
				Details: map[string]any{
					"checkedFiles":     checkedFiles,
					"count":            len(allDiags),
					"diagnostics":      allDiags,
					"uncheckedRunners": unchecked,
					"disabledRunners":  disabledRunners,
				},
			}, nil
		},
	)

	// 2. symbol_search
	ext.Tool(
		"symbol_search",
		"Fast pure-Go symbol search across Go, TypeScript, JavaScript, Python, and Rust files.",
		sdk.Schema{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "Substring or symbol name to search for.",
				},
				"language": map[string]any{
					"type":        "string",
					"description": "Optional language filter (go, typescript, javascript, python, rust).",
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of symbols to return (default 50).",
				},
			},
			"required": []string{"query"},
		},
		func(ctx sdk.Context, params map[string]any) (any, error) {
			cfg, cwd := rt.configAndCwd(ctx)
			query := strings.TrimSpace(stringParam(params, "query"))
			lang := strings.TrimSpace(stringParam(params, "language"))
			limit := intParam(params, "limit", 50)
			matches := SearchSymbols(cfg, cwd, query, lang, limit)

			var b strings.Builder
			fmt.Fprintf(&b, "Found %d symbol(s) matching %q:\n", len(matches), query)
			for _, m := range matches {
				fmt.Fprintf(&b, "  - %s %s (%s:%d-%d)\n", m.Kind, m.Name, m.File, m.StartLine, m.EndLine)
			}
			return sdk.ToolResult{
				Content: strings.TrimRight(b.String(), "\n"),
				Details: map[string]any{"matches": matches, "count": len(matches)},
			}, nil
		},
	)

	// 3. effective_config
	ext.Tool(
		"effective_config",
		"Return the resolved effective pi-lens configuration merged from ~/.pi-lens/config.json and project .pi-lens.json files.",
		sdk.Schema{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx sdk.Context, _ map[string]any) (any, error) {
			cfg, _ := rt.configAndCwd(ctx)
			raw, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				return sdk.ToolResult{Content: "error: " + err.Error(), IsError: true}, nil
			}
			return sdk.ToolResult{
				Content: string(raw),
				Details: map[string]any{"config": cfg},
			}, nil
		},
	)

	// 4. project_report
	ext.Tool(
		"project_report",
		"Compute the workspace Technical Debt Index (TDI 0-100) and file/complexity breakdown.",
		sdk.Schema{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx sdk.Context, _ map[string]any) (any, error) {
			cfg, cwd := rt.configAndCwd(ctx)
			report := ComputeProjectReport(context.Background(), cfg, cwd, rt.blockers)
			return sdk.ToolResult{
				Content: formatProjectReport(report),
				Details: map[string]any{"report": report},
			}, nil
		},
	)

	// 5. read_symbol
	ext.Tool(
		"read_symbol",
		"Read a named symbol definition from a file (or workspace) and credit the read-before-edit guard.",
		sdk.Schema{
			"type": "object",
			"properties": map[string]any{
				"symbol": map[string]any{
					"type":        "string",
					"description": "Exact or substring name of the symbol to read.",
				},
				"path": map[string]any{
					"type":        "string",
					"description": "Optional file path containing the symbol.",
				},
			},
			"required": []string{"symbol"},
		},
		func(ctx sdk.Context, params map[string]any) (any, error) {
			cfg, cwd := rt.configAndCwd(ctx)
			symName := strings.TrimSpace(stringParam(params, "symbol"))
			rawPath := strings.TrimSpace(stringParam(params, "path"))
			if symName == "" {
				return sdk.ToolResult{Content: "error: symbol is required", IsError: true}, nil
			}

			var candidates []SymbolMatch
			if rawPath != "" {
				abs := resolvePath(cwd, rawPath)
				rel := displayRelPath(cwd, abs)
				for _, s := range extractFileSymbols(abs, rel, DetectLanguage(abs)) {
					if s.Name == symName || strings.Contains(strings.ToLower(s.Name), strings.ToLower(symName)) {
						candidates = append(candidates, s)
					}
				}
			} else {
				candidates = SearchSymbols(cfg, cwd, symName, "", 10)
			}

			if len(candidates) == 0 {
				return sdk.ToolResult{Content: fmt.Sprintf("symbol %q not found", symName), IsError: true}, nil
			}

			// Prefer exact match.
			chosen := candidates[0]
			for _, c := range candidates {
				if c.Name == symName {
					chosen = c
					break
				}
			}

			abs := resolvePath(cwd, chosen.File)
			data, err := os.ReadFile(abs)
			if err != nil {
				return sdk.ToolResult{Content: fmt.Sprintf("error reading %s: %v", chosen.File, err), IsError: true}, nil
			}
			lines := strings.Split(string(data), "\n")
			startIdx := max(chosen.StartLine-1, 0)
			endIdx := min(chosen.EndLine, len(lines))
			if endIdx < startIdx {
				endIdx = startIdx
			}

			// Credit read-guard for this file and symbol line range.
			_ = rt.guard.RecordRead(cwd, abs, "read_symbol", chosen.StartLine, chosen.EndLine)

			var b strings.Builder
			fmt.Fprintf(&b, "%s:%d-%d (%s %s)\n", chosen.File, chosen.StartLine, chosen.EndLine, chosen.Kind, chosen.Name)
			for i := startIdx; i < endIdx; i++ {
				fmt.Fprintf(&b, "%4d | %s\n", i+1, lines[i])
			}
			return sdk.ToolResult{
				Content: strings.TrimRight(b.String(), "\n"),
				Details: map[string]any{
					"symbol": chosen,
				},
			}, nil
		},
	)

	// 6. lens_diagnostic_mark
	ext.Tool(
		"lens_diagnostic_mark",
		"Mark or suppress a pi-lens diagnostic disposition (ignored, accepted, wontfix, resolved).",
		sdk.Schema{
			"type": "object",
			"properties": map[string]any{
				"file": map[string]any{
					"type":        "string",
					"description": "Workspace-relative file path of the diagnostic.",
				},
				"rule": map[string]any{
					"type":        "string",
					"description": "Rule identifier (e.g. high-complexity, secret-generic-api-key).",
				},
				"line": map[string]any{
					"type":        "integer",
					"description": "Optional 1-based line number (0 applies to all lines in file).",
				},
				"status": map[string]any{
					"type":        "string",
					"enum":        []string{"ignored", "accepted", "wontfix", "resolved"},
					"description": "Disposition status.",
				},
				"reason": map[string]any{
					"type":        "string",
					"description": "Optional rationale for the disposition.",
				},
			},
			"required": []string{"file", "rule", "status"},
		},
		func(ctx sdk.Context, params map[string]any) (any, error) {
			file := strings.TrimSpace(stringParam(params, "file"))
			rule := strings.TrimSpace(stringParam(params, "rule"))
			status := strings.TrimSpace(stringParam(params, "status"))
			reason := strings.TrimSpace(stringParam(params, "reason"))
			line := intParam(params, "line", 0)
			if file == "" || rule == "" || status == "" {
				return sdk.ToolResult{Content: "error: file, rule, and status are required", IsError: true}, nil
			}
			disp := rt.blockers.MarkDisposition(file, rule, line, status, reason)
			rt.publishIssuesStatus(ctx)
			return sdk.ToolResult{
				Content: fmt.Sprintf("Marked %s (%s line %d) as %s", disp.File, disp.Rule, disp.Line, disp.Status),
				Details: map[string]any{"disposition": disp},
			}, nil
		},
	)
}

func formatProjectReport(r ProjectReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pi-lens Project Report — TDI %d/100 (Grade %s)\n", r.TDIScore, r.Grade)
	fmt.Fprintf(&b, "Files: %d | Lines: %d | Errors: %d | Warnings: %d | Active Blockers: %d\n",
		r.TotalFiles, r.TotalLines, r.TotalErrors, r.TotalWarns, r.ActiveBlocks)
	if len(r.ByLanguage) > 0 {
		langs := make([]string, 0, len(r.ByLanguage))
		for k := range r.ByLanguage {
			langs = append(langs, k)
		}
		sort.Strings(langs)
		var parts []string
		for _, k := range langs {
			parts = append(parts, fmt.Sprintf("%s=%d", k, r.ByLanguage[k]))
		}
		fmt.Fprintf(&b, "Languages: %s\n", strings.Join(parts, ", "))
	}
	if len(r.Hotspots) > 0 {
		b.WriteString("Top Hotspots:\n")
		for _, h := range r.Hotspots {
			fmt.Fprintf(&b, "  - %s (%s): %dE %dW, complexity=%d, lines=%d\n",
				h.File, h.Language, h.Errors, h.Warnings, h.Complexity, h.Lines)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
