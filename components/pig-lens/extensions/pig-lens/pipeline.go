package piglens

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const externalLinterTimeout = 3 * time.Second

// PipelineResult holds the full outcome of a post-write or on-demand file check.
type PipelineResult struct {
	File           string        `json:"file"`
	Language       string        `json:"language"`
	Diagnostics    []Diagnostic  `json:"diagnostics"`
	Blocking       []Diagnostic  `json:"blocking"`
	Runners        []string      `json:"runners"`
	SkippedRunners []string      `json:"skippedRunners,omitempty"`
	EarlyExit      bool          `json:"earlyExit,omitempty"`
	Duration       time.Duration `json:"duration"`
	FileSHA256     string        `json:"fileSha256,omitempty"`
}
type secretPattern struct {
	rule    string
	message string
	re      *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{
		rule:    "secret-private-key",
		message: "hardcoded private key material detected",
		re:      regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
	},
	{
		rule:    "secret-aws-access-key",
		message: "hardcoded AWS access key ID detected",
		re:      regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		rule:    "secret-openai-key",
		message: "hardcoded OpenAI/Anthropic API key detected",
		re:      regexp.MustCompile(`\b(?:sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,})\b`),
	},
	{
		rule:    "secret-github-token",
		message: "hardcoded GitHub personal/app token detected",
		re:      regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`),
	},
	{
		rule:    "secret-bearer-token",
		message: "hardcoded Authorization Bearer token detected",
		re:      regexp.MustCompile(`(?i)Authorization\s*[:=]\s*["']?Bearer\s+[A-Za-z0-9._\-]{20,}["']?`),
	},
	{
		rule:    "secret-generic-api-key",
		message: "hardcoded API key/secret assignment detected",
		re:      regexp.MustCompile(`(?i)\b(?:api_key|apikey|secret_key|access_token)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`),
	},
}

// ScanSecrets scans file content for hardcoded secrets. Any finding is a blocking error.
func ScanSecrets(relFile string, content []byte) []Diagnostic {
	lines := strings.Split(string(content), "\n")
	var diags []Diagnostic
	for idx, line := range lines {
		if strings.Contains(line, "pi-lens-ignore") {
			continue
		}
		for _, sp := range secretPatterns {
			if sp.re.MatchString(line) {
				diags = append(diags, Diagnostic{
					File:     relFile,
					Line:     idx + 1,
					Severity: SeverityError,
					Rule:     sp.rule,
					Source:   "secrets",
					Message:  sp.message,
					Blocking: true,
				})
				break
			}
		}
	}
	return diags
}

// DetectLanguage returns a normalized language identifier for path.
func DetectLanguage(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".py", ".pyi":
		return "python"
	case ".rs":
		return "rust"
	default:
		return "other"
	}
}

// RunPostWritePipeline executes the sequential pi-lens check pipeline on rawPath:
// 1. Blocking secrets scan (early exit if secrets found)
// 2. Pure-Go syntax + complexity + fan-out checks (always available, zero external deps)
// 3. Language-aware external fast linters (3s strict timeout each) + optional ast-grep (`sg`).
func RunPostWritePipeline(ctx context.Context, cfg LensConfig, cwd, rawPath string) PipelineResult {
	start := time.Now()
	abs := resolvePath(cwd, rawPath)
	rel := displayRelPath(cwd, abs)
	lang := DetectLanguage(abs)
	res := PipelineResult{
		File:     rel,
		Language: lang,
	}

	if abs == "" || cfg.IsPathIgnored(rel) {
		res.Duration = time.Since(start)
		return res
	}

	content, err := os.ReadFile(abs)
	if err != nil {
		res.Duration = time.Since(start)
		return res
	}
	if sum, err := hashFileSHA256(abs); err == nil {
		res.FileSHA256 = sum
	}

	// Stage 1: Blocking secrets scan (early exit blocker).
	res.Runners = append(res.Runners, "secrets")
	if secretDiags := ScanSecrets(rel, content); len(secretDiags) > 0 {
		res.Diagnostics = secretDiags
		res.Blocking = append([]Diagnostic(nil), secretDiags...)
		res.EarlyExit = true
		res.Duration = time.Since(start)
		return res
	}

	// Stage 2: Pure-Go structural & syntax checks (zero external linter dependency).
	res.Runners = append(res.Runners, "structural")
	structDiags := runPureGoChecks(cfg, rel, lang, content)
	res.Diagnostics = append(res.Diagnostics, structDiags...)

	// Stage 3: Language-aware external linters with strict 3s timeout.
	extDiags, extRunners, skippedRunners := runExternalLinters(ctx, cfg.ProjectTrusted, cwd, abs, rel, lang)
	res.Runners = append(res.Runners, extRunners...)
	res.SkippedRunners = append(res.SkippedRunners, skippedRunners...)
	res.Diagnostics = append(res.Diagnostics, extDiags...)
	// Deduplicate and classify blocking diagnostics.
	res.Diagnostics = dedupeDiagnostics(res.Diagnostics)
	for _, d := range res.Diagnostics {
		if d.Blocking || d.Severity == SeverityError {
			d.Blocking = true
			res.Blocking = append(res.Blocking, d)
		}
	}
	res.Duration = time.Since(start)
	return res
}

// runPureGoChecks runs syntax, cyclomatic complexity, and import fan-out checks in pure Go.
func runPureGoChecks(cfg LensConfig, rel, lang string, content []byte) []Diagnostic {
	var diags []Diagnostic
	complexityLimit := cfg.RuleThreshold("high-complexity", defaultComplexityThreshold)
	fanOutLimit := cfg.RuleThreshold("high-fan-out", defaultFanOutThreshold)

	if lang == "go" {
		diags = append(diags, checkGoAST(cfg, rel, content, complexityLimit, fanOutLimit)...)
		return diags
	}

	if lang == "typescript" || lang == "javascript" || lang == "python" || lang == "rust" {
		diags = append(diags, checkGenericSyntaxAndMetrics(cfg, rel, lang, content, complexityLimit, fanOutLimit)...)
	}
	return diags
}

func checkGoAST(cfg LensConfig, rel string, content []byte, complexityLimit, fanOutLimit int) []Diagnostic {
	var diags []Diagnostic
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, content, parser.ParseComments)
	if err != nil {
		if el, ok := err.(scanner.ErrorList); ok {
			for _, e := range el {
				diags = append(diags, Diagnostic{
					File:     rel,
					Line:     e.Pos.Line,
					Column:   e.Pos.Column,
					Severity: SeverityError,
					Rule:     "go-syntax",
					Source:   "go-parser",
					Message:  e.Msg,
					Blocking: true,
				})
			}
		} else {
			diags = append(diags, Diagnostic{
				File:     rel,
				Line:     1,
				Severity: SeverityError,
				Rule:     "go-syntax",
				Source:   "go-parser",
				Message:  err.Error(),
				Blocking: true,
			})
		}
		return diags
	}

	// High fan-out check on imports.
	if !cfg.IsRuleDisabled("high-fan-out", rel) && len(file.Imports) > fanOutLimit {
		diags = append(diags, Diagnostic{
			File:     rel,
			Line:     1,
			Severity: SeverityWarning,
			Rule:     "high-fan-out",
			Source:   "structural",
			Message:  fmt.Sprintf("file imports %d packages (threshold %d)", len(file.Imports), fanOutLimit),
			Blocking: false,
		})
	}

	// Cyclomatic complexity per function declaration.
	if !cfg.IsRuleDisabled("high-complexity", rel) {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			cc := goFuncComplexity(fn.Body)
			if cc > complexityLimit {
				pos := fset.Position(fn.Pos())
				diags = append(diags, Diagnostic{
					File:     rel,
					Line:     pos.Line,
					Severity: SeverityWarning,
					Rule:     "high-complexity",
					Source:   "structural",
					Message:  fmt.Sprintf("function %s has cyclomatic complexity %d (threshold %d)", fn.Name.Name, cc, complexityLimit),
					Blocking: false,
				})
			}
		}
	}

	return diags
}

func goFuncComplexity(body *ast.BlockStmt) int {
	cc := 1
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			cc++
		case *ast.CaseClause:
			if node.List != nil {
				cc++
			}
		case *ast.CommClause:
			if node.Comm != nil {
				cc++
			}
		case *ast.BinaryExpr:
			if node.Op == token.LAND || node.Op == token.LOR {
				cc++
			}
		}
		return true
	})
	return cc
}

var (
	tsImportRe   = regexp.MustCompile(`(?m)^\s*import\s+.*?\bfrom\s+["'][^"']+["']|^\s*const\s+\w+\s*=\s*require\(["'][^"']+["']\)`)
	pyImportRe   = regexp.MustCompile(`(?m)^\s*(?:import|from)\s+[A-Za-z0-9_.]+`)
	rustImportRe = regexp.MustCompile(`(?m)^\s*use\s+[A-Za-z0-9_:]+`)
	branchWordRe = regexp.MustCompile(`\b(?:if|else\s+if|elif|for|while|case|catch|match)\b|&&|\|\|`)
)

func checkGenericSyntaxAndMetrics(cfg LensConfig, rel, lang string, content []byte, complexityLimit, fanOutLimit int) []Diagnostic {
	var diags []Diagnostic
	text := string(content)

	// Unbalanced brace check for brace-delimited languages (TS/JS/Rust).
	if lang == "typescript" || lang == "javascript" || lang == "rust" {
		if line, msg := checkUnbalancedDelimiters(text); msg != "" {
			diags = append(diags, Diagnostic{
				File:     rel,
				Line:     line,
				Severity: SeverityError,
				Rule:     lang + "-syntax",
				Source:   "structural",
				Message:  msg,
				Blocking: true,
			})
		}
	}

	// Import fan-out check.
	if !cfg.IsRuleDisabled("high-fan-out", rel) {
		var count int
		switch lang {
		case "typescript", "javascript":
			count = len(tsImportRe.FindAllStringIndex(text, -1))
		case "python":
			count = len(pyImportRe.FindAllStringIndex(text, -1))
		case "rust":
			count = len(rustImportRe.FindAllStringIndex(text, -1))
		}
		if count > fanOutLimit {
			diags = append(diags, Diagnostic{
				File:     rel,
				Line:     1,
				Severity: SeverityWarning,
				Rule:     "high-fan-out",
				Source:   "structural",
				Message:  fmt.Sprintf("file has %d imports (threshold %d)", count, fanOutLimit),
				Blocking: false,
			})
		}
	}

	// File-level branch complexity check.
	if !cfg.IsRuleDisabled("high-complexity", rel) {
		branches := len(branchWordRe.FindAllStringIndex(text, -1)) + 1
		// Use a generous file-level threshold (2x per-function threshold) to avoid noisy warnings on multi-function files.
		if branches > complexityLimit*2 {
			diags = append(diags, Diagnostic{
				File:     rel,
				Line:     1,
				Severity: SeverityWarning,
				Rule:     "high-complexity",
				Source:   "structural",
				Message:  fmt.Sprintf("file branch complexity %d exceeds threshold %d", branches, complexityLimit*2),
				Blocking: false,
			})
		}
	}

	return diags
}

func checkUnbalancedDelimiters(src string) (int, string) {
	var stack []rune
	inSingle, inDouble, inBacktick, inLineComment, inBlockComment := false, false, false, false, false
	line := 1
	runes := []rune(src)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		next := rune(0)
		if i+1 < len(runes) {
			next = runes[i+1]
		}
		if ch == '\n' {
			line++
			inLineComment = false
			continue
		}
		if inLineComment {
			continue
		}
		if inBlockComment {
			if ch == '*' && next == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inSingle {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		if ch == '/' && next == '/' {
			inLineComment = true
			i++
			continue
		}
		if ch == '/' && next == '*' {
			inBlockComment = true
			i++
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '{', '(', '[':
			stack = append(stack, ch)
		case '}', ')', ']':
			if len(stack) == 0 {
				return line, fmt.Sprintf("unexpected closing %q", ch)
			}
			top := stack[len(stack)-1]
			if (ch == '}' && top != '{') || (ch == ')' && top != '(') || (ch == ']' && top != '[') {
				return line, fmt.Sprintf("mismatched closing %q for %q", ch, top)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 {
		return line, fmt.Sprintf("unclosed %q delimiter", stack[len(stack)-1])
	}
	return 0, ""
}

// External linter execution classification (project-trust boundary):
//
//	Tool         | Executes project code? | Basis & untrusted policy
//	-------------+------------------------+------------------------------------------------------------------
//	cargo check  | YES (trusted-only)     | Compiles & runs build.rs build scripts and proc-macro crates.
//	eslint       | YES (trusted-only)     | Loads JS/TS flat/legacy config files and project plugins/parsers.
//	sg scan      | YES (trusted-only)     | sgconfig.yml customLanguages loads native dynamic libraries (.so/.dylib/.dll).
//	go vet       | YES (trusted-only)     | Invokes cgo/compiler toolchain; go.mod toolchain directive can
//	             |                        | download/exec another toolchain (go:generate is not run; env
//	             |                        | GOFLAGS can also pass -toolexec). Gate on explicit trust.
//	oxlint       | NO (with flags)        | Rust static analyzer; JS plugins (jsPlugins) execute JS from config.
//	             |                        | Untrusted: pass --no-config so project .oxlintrc.json / jsPlugins
//	             |                        | are not loaded (pure built-in Rust rules only).
//	ruff         | NO (with flags/env)    | Pure Rust static analyzer; reads TOML config (no code execution).
//	             |                        | Untrusted: pass --isolated --no-cache so project pyproject.toml /
//	             |                        | ruff.toml are ignored and no project cache dir is written.
//
// Tools that execute project code run only when projectTrusted is true (explicit stored trust).
// When skipped untrusted, their names are returned in skipped so callers can emit one warning.
func runExternalLinters(parent context.Context, projectTrusted bool, cwd, abs, rel, lang string) ([]Diagnostic, []string, []string) {
	if parent == nil {
		parent = context.Background()
	}
	var diags []Diagnostic
	var runners []string
	var skipped []string

	switch lang {
	case "go":
		if _, err := exec.LookPath("go"); err == nil {
			dir := filepath.Dir(abs)
			if hasGoModUpward(dir) {
				if !projectTrusted {
					skipped = append(skipped, "go-vet")
				} else {
					runners = append(runners, "go-vet")
					out, exitCode := runBoundedCmd(parent, dir, nil, "go", "vet", ".")
					if exitCode != 0 && strings.TrimSpace(out) != "" {
						diags = append(diags, parseColonDiagnostics(out, rel, "go-vet", "go-vet", true)...)
					}
				}
			}
		}
	case "typescript", "javascript":
		if _, err := exec.LookPath("oxlint"); err == nil {
			runners = append(runners, "oxlint")
			var out string
			var exitCode int
			if projectTrusted {
				out, exitCode = runBoundedCmd(parent, cwd, nil, "oxlint", "--format", "unix", abs)
			} else {
				// --no-config prevents loading project .oxlintrc.json (including jsPlugins).
				out, exitCode = runBoundedCmd(parent, cwd, nil, "oxlint", "--no-config", "--format", "unix", abs)
			}
			if exitCode != 0 && strings.TrimSpace(out) != "" {
				diags = append(diags, parseColonDiagnostics(out, rel, "oxlint", "oxlint", true)...)
			}
		} else if _, err := exec.LookPath("eslint"); err == nil {
			if !projectTrusted {
				skipped = append(skipped, "eslint")
			} else {
				runners = append(runners, "eslint")
				out, exitCode := runBoundedCmd(parent, cwd, nil, "eslint", "--format", "unix", abs)
				if exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = append(diags, parseColonDiagnostics(out, rel, "eslint", "eslint", true)...)
				}
			}
		}
	case "python":
		if _, err := exec.LookPath("ruff"); err == nil {
			runners = append(runners, "ruff")
			var out string
			var exitCode int
			if projectTrusted {
				out, exitCode = runBoundedCmd(parent, cwd, nil, "ruff", "check", "--output-format", "concise", abs)
			} else {
				// --isolated ignores project ruff.toml/pyproject.toml; --no-cache avoids writing into the untrusted tree.
				out, exitCode = runBoundedCmd(parent, cwd, []string{"RUFF_NO_CACHE=1"}, "ruff", "check", "--isolated", "--no-cache", "--output-format", "concise", abs)
			}
			if exitCode != 0 && strings.TrimSpace(out) != "" {
				diags = append(diags, parseColonDiagnostics(out, rel, "ruff", "ruff", true)...)
			}
		}
	case "rust":
		if _, err := exec.LookPath("cargo"); err == nil && hasFileUpward(filepath.Dir(abs), "Cargo.toml") {
			if !projectTrusted {
				skipped = append(skipped, "cargo-check")
			} else {
				runners = append(runners, "cargo-check")
				out, exitCode := runBoundedCmd(parent, filepath.Dir(abs), nil, "cargo", "check", "--message-format=short")
				if exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = append(diags, parseColonDiagnostics(out, rel, "cargo-check", "cargo-check", true)...)
				}
			}
		}
	}

	// Optional ast-grep (`sg`) scan if installed and project has sgconfig.yml.
	if _, err := exec.LookPath("sg"); err == nil && cwd != "" {
		if fileExists(filepath.Join(cwd, "sgconfig.yml")) || fileExists(filepath.Join(cwd, ".sgconfig.yml")) {
			if !projectTrusted {
				skipped = append(skipped, "ast-grep")
			} else {
				runners = append(runners, "ast-grep")
				out, exitCode := runBoundedCmd(parent, cwd, nil, "sg", "scan", abs)
				if exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = append(diags, parseColonDiagnostics(out, rel, "ast-grep", "ast-grep", false)...)
				}
			}
		}
	}

	return diags, runners, skipped
}

func runBoundedCmd(parent context.Context, dir string, extraEnv []string, bin string, args ...string) (string, int) {
	ctx, cancel := context.WithTimeout(parent, externalLinterTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	if err == nil {
		return buf.String(), 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return buf.String(), exitErr.ExitCode()
	}
	return buf.String(), 1
}

var colonDiagRe = regexp.MustCompile(`^([^:\s][^:]*):(\d+)(?::(\d+))?:\s*(.+)$`)

func parseColonDiagnostics(output, fallbackFile, source, rule string, blocking bool) []Diagnostic {
	var diags []Diagnostic
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := colonDiagRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ln, _ := strconv.Atoi(m[2])
		col, _ := strconv.Atoi(m[3])
		file := filepath.ToSlash(strings.TrimPrefix(m[1], "./"))
		if file == "" {
			file = fallbackFile
		}
		sev := SeverityError
		if !blocking || strings.Contains(strings.ToLower(m[4]), "warning") {
			sev = SeverityWarning
		}
		diags = append(diags, Diagnostic{
			File:     file,
			Line:     ln,
			Column:   col,
			Severity: sev,
			Rule:     rule,
			Source:   source,
			Message:  strings.TrimSpace(m[4]),
			Blocking: blocking && sev == SeverityError,
		})
	}
	return diags
}

func hasGoModUpward(dir string) bool {
	return hasFileUpward(dir, "go.mod")
}

func hasFileUpward(dir, filename string) bool {
	cur := filepath.Clean(dir)
	for {
		if fileExists(filepath.Join(cur, filename)) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func dedupeDiagnostics(in []Diagnostic) []Diagnostic {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]Diagnostic, 0, len(in))
	for _, d := range in {
		key := fmt.Sprintf("%s|%d|%s|%s", d.File, d.Line, d.Rule, d.Message)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, d)
	}
	return out
}
