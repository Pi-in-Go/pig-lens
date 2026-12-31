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

// Runner outcome statuses. Skipped, failed and timed-out runners are
// incomplete coverage and must never be treated as clean.
const (
	RunnerOutcomeClean    = "clean"
	RunnerOutcomeFindings = "findings"
	RunnerOutcomeSkipped  = "skipped"
	RunnerOutcomeDisabled = "disabled"
	RunnerOutcomeFailed   = "failed"
	RunnerOutcomeTimedOut = "timed-out"
)

// RunnerOutcome records how one linter/scanner finished for a file.
type RunnerOutcome struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// PipelineResult holds the full outcome of a post-write or on-demand file check.
type PipelineResult struct {
	File             string          `json:"file"`
	Language         string          `json:"language"`
	Diagnostics      []Diagnostic    `json:"diagnostics"`
	Blocking         []Diagnostic    `json:"blocking"`
	Runners          []string        `json:"runners"`
	SkippedRunners   []string        `json:"skippedRunners,omitempty"`
	DisabledRunners  []string        `json:"disabledRunners,omitempty"`
	UncheckedRunners []string        `json:"uncheckedRunners,omitempty"`
	RunnerOutcomes   []RunnerOutcome `json:"runnerOutcomes,omitempty"`
	EarlyExit        bool            `json:"earlyExit,omitempty"`
	Generated        bool            `json:"generated,omitempty"`
	Duration         time.Duration   `json:"duration"`
	FileSHA256       string          `json:"fileSha256,omitempty"`
}

// UncheckedGaps returns the skipped/failed/timed-out runner gaps for a check.
// Disabled-by-config scanners are reported separately and do not block.
func (p PipelineResult) UncheckedGaps() []RunnerGap {
	var gaps []RunnerGap
	seen := make(map[string]bool)
	for _, o := range p.RunnerOutcomes {
		switch o.Status {
		case RunnerOutcomeSkipped, RunnerOutcomeFailed, RunnerOutcomeTimedOut:
			key := o.Name + "|" + o.Status
			if seen[key] {
				continue
			}
			seen[key] = true
			gaps = append(gaps, RunnerGap{Name: o.Name, Status: o.Status, Reason: o.Reason})
		}
	}
	for _, name := range p.UncheckedRunners {
		found := false
		for _, g := range gaps {
			if g.Name == name {
				found = true
				break
			}
		}
		if !found {
			gaps = append(gaps, RunnerGap{Name: name, Status: RunnerOutcomeSkipped})
		}
	}
	return gaps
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
		re:      regexp.MustCompile(`(?i)\b([A-Za-z_][A-Za-z0-9_.]*)\s*[:=]\s*["']([^"'\n]{8,})["']`),
	},
}

var (
	secretFalseFriendRe   = regexp.MustCompile(`(?i)passwordless|secretar(?:y|i)|tokeni[sz](?:e|ing|ation)`)
	secretStemRe          = regexp.MustCompile(`(?i)password|passwd|apikey|privatekey|credentials|secret|token`)
	authWordRe            = regexp.MustCompile(`(?i)(?:auth(?:key|pass|pwd)?|(?:authentication|authorization)(?:key)?)$`)
	secretDescriptorWords = map[string]struct{}{
		"type": {}, "name": {}, "field": {}, "url": {}, "uri": {}, "path": {}, "file": {}, "pattern": {},
	}
)

// splitIdentifierWords splits snake_case, kebab-case, dotted and camelCase
// identifiers into lowercase words. `APIKey` -> ["API","Key"], `api_key` ->
// ["api","key"], `authcode` -> ["authcode"].
func splitIdentifierWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = nil
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			flush()
			continue
		}
		if len(cur) > 0 && r >= 'A' && r <= 'Z' {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || (prev >= 'A' && prev <= 'Z' && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// isSecretName reports whether an identifier names a secret rather than a
// type/name/url/path descriptor or a false friend such as author, tokenizer,
// passwordless or authcode (upstream pi-lens #6608).
func isSecretName(name string) bool {
	words := splitIdentifierWords(name)
	if len(words) == 0 {
		return false
	}
	last := strings.ToLower(words[len(words)-1])
	if _, descriptor := secretDescriptorWords[last]; descriptor {
		return false
	}
	joined := strings.ToLower(strings.Join(words, ""))
	joined = secretFalseFriendRe.ReplaceAllString(joined, "")
	if secretStemRe.MatchString(joined) {
		return true
	}
	for _, w := range words {
		if authWordRe.MatchString(strings.ToLower(w)) {
			return true
		}
	}
	return false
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
			if sp.rule == "secret-generic-api-key" {
				m := sp.re.FindStringSubmatch(line)
				if m == nil || !isSecretName(m[1]) {
					continue
				}
			} else if !sp.re.MatchString(line) {
				continue
			}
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
	case ".vue":
		return "vue"
	case ".py", ".pyi":
		return "python"
	case ".rs":
		return "rust"
	case ".cs":
		return "csharp"
	case ".dart":
		return "dart"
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

	// Stage 1: Blocking secrets scan (early exit blocker). Secrets still cover
	// generated and linguist-generated files.
	res.Runners = append(res.Runners, "secrets")
	if secretDiags := ScanSecrets(rel, content); len(secretDiags) > 0 {
		res.Diagnostics = secretDiags
		res.Blocking = append([]Diagnostic(nil), secretDiags...)
		res.EarlyExit = true
		res.Duration = time.Since(start)
		return res
	}

	// Generated files (lockfiles, generated dirs/patterns, or
	// `.gitattributes linguist-generated`) skip normal analysis.
	if IsGeneratedFile(cwd, rel) {
		res.Generated = true
		res.Duration = time.Since(start)
		return res
	}

	// Stage 2: Pure-Go structural & syntax checks (zero external linter dependency).
	res.Runners = append(res.Runners, "structural")
	structDiags := runPureGoChecks(cfg, rel, lang, content)
	res.Diagnostics = append(res.Diagnostics, structDiags...)

	// Stage 3: Language-aware external linters with strict 3s timeout.
	lint := runExternalLinters(ctx, cfg, cwd, abs, rel, lang)
	res.Runners = append(res.Runners, lint.Runners...)
	res.SkippedRunners = append(res.SkippedRunners, lint.Skipped...)
	res.DisabledRunners = append(res.DisabledRunners, lint.Disabled...)
	res.UncheckedRunners = append(res.UncheckedRunners, lint.Unchecked...)
	res.RunnerOutcomes = append(res.RunnerOutcomes, lint.Outcomes...)
	res.Diagnostics = append(res.Diagnostics, lint.Diags...)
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
type linterRunResult struct {
	Diags     []Diagnostic
	Runners   []string
	Skipped   []string
	Disabled  []string
	Unchecked []string
	Outcomes  []RunnerOutcome
}

func (r *linterRunResult) skip(name, reason string) {
	r.Skipped = append(r.Skipped, name)
	r.Unchecked = append(r.Unchecked, name)
	r.Outcomes = append(r.Outcomes, RunnerOutcome{Name: name, Status: RunnerOutcomeSkipped, Reason: reason})
}

func (r *linterRunResult) disable(name, reason string) {
	r.Disabled = append(r.Disabled, name)
	r.Outcomes = append(r.Outcomes, RunnerOutcome{Name: name, Status: RunnerOutcomeDisabled, Reason: reason})
}

func (r *linterRunResult) record(name, output string, exitCode int, timedOut bool, diags []Diagnostic) {
	outcome := classifyRunnerOutcome(name, output, exitCode, timedOut, diags)
	r.Outcomes = append(r.Outcomes, outcome)
	switch outcome.Status {
	case RunnerOutcomeFailed, RunnerOutcomeTimedOut:
		r.Unchecked = append(r.Unchecked, name)
	}
}

// classifyRunnerOutcome maps a linter process result to a verdict. Only an
// exit code of zero with no findings is clean; a timeout, a non-zero exit with
// no parseable diagnostics, or a parseable finding is never clean.
func classifyRunnerOutcome(name, output string, exitCode int, timedOut bool, diags []Diagnostic) RunnerOutcome {
	if timedOut {
		return RunnerOutcome{Name: name, Status: RunnerOutcomeTimedOut, Reason: "timed out after " + externalLinterTimeout.String()}
	}
	if len(diags) > 0 {
		return RunnerOutcome{Name: name, Status: RunnerOutcomeFindings}
	}
	if exitCode != 0 {
		reason := "exited " + fmt.Sprintf("%d", exitCode)
		if line := firstNonEmptyLine(output); line != "" {
			reason += ": " + line
		}
		return RunnerOutcome{Name: name, Status: RunnerOutcomeFailed, Reason: reason}
	}
	return RunnerOutcome{Name: name, Status: RunnerOutcomeClean}
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func runExternalLinters(parent context.Context, cfg LensConfig, cwd, abs, rel, lang string) linterRunResult {
	if parent == nil {
		parent = context.Background()
	}
	projectTrusted := cfg.ProjectTrusted
	var res linterRunResult

	switch lang {
	case "go":
		if _, err := exec.LookPath("go"); err == nil {
			dir := filepath.Dir(abs)
			if hasGoModUpward(dir) {
				if !projectTrusted {
					res.skip("go-vet", "untrusted project")
				} else {
					res.Runners = append(res.Runners, "go-vet")
					out, exitCode, timedOut := runBoundedCmd(parent, dir, nil, "go", "vet", ".")
					var diags []Diagnostic
					if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
						diags = parseColonDiagnostics(out, rel, "go-vet", "go-vet", true)
					}
					res.Diags = append(res.Diags, diags...)
					res.record("go-vet", out, exitCode, timedOut, diags)
				}
			}
		}
	case "typescript", "javascript", "vue":
		if _, err := exec.LookPath("oxlint"); err == nil {
			res.Runners = append(res.Runners, "oxlint")
			var out string
			var exitCode int
			var timedOut bool
			if projectTrusted {
				out, exitCode, timedOut = runBoundedCmd(parent, cwd, nil, "oxlint", "--format", "unix", abs)
			} else {
				// --no-config prevents loading project .oxlintrc.json (including jsPlugins).
				out, exitCode, timedOut = runBoundedCmd(parent, cwd, nil, "oxlint", "--no-config", "--format", "unix", abs)
			}
			var diags []Diagnostic
			if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
				diags = parseColonDiagnostics(out, rel, "oxlint", "oxlint", true)
			}
			res.Diags = append(res.Diags, diags...)
			res.record("oxlint", out, exitCode, timedOut, diags)
		} else if _, err := exec.LookPath("eslint"); err == nil {
			if !projectTrusted {
				res.skip("eslint", "untrusted project")
			} else {
				res.Runners = append(res.Runners, "eslint")
				out, exitCode, timedOut := runBoundedCmd(parent, cwd, nil, "eslint", "--format", "unix", abs)
				var diags []Diagnostic
				if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = parseColonDiagnostics(out, rel, "eslint", "eslint", true)
				}
				res.Diags = append(res.Diags, diags...)
				res.record("eslint", out, exitCode, timedOut, diags)
			}
		}
	case "python":
		if _, err := exec.LookPath("ruff"); err == nil {
			res.Runners = append(res.Runners, "ruff")
			var out string
			var exitCode int
			var timedOut bool
			if projectTrusted {
				out, exitCode, timedOut = runBoundedCmd(parent, cwd, nil, "ruff", "check", "--output-format", "concise", abs)
			} else {
				// --isolated ignores project ruff.toml/pyproject.toml; --no-cache avoids writing into the untrusted tree.
				out, exitCode, timedOut = runBoundedCmd(parent, cwd, []string{"RUFF_NO_CACHE=1"}, "ruff", "check", "--isolated", "--no-cache", "--output-format", "concise", abs)
			}
			var diags []Diagnostic
			if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
				diags = parseColonDiagnostics(out, rel, "ruff", "ruff", true)
			}
			res.Diags = append(res.Diags, diags...)
			res.record("ruff", out, exitCode, timedOut, diags)
		}
	case "rust":
		if _, err := exec.LookPath("cargo"); err == nil && hasFileUpward(filepath.Dir(abs), "Cargo.toml") {
			if !projectTrusted {
				res.skip("cargo-check", "untrusted project")
			} else {
				res.Runners = append(res.Runners, "cargo-check")
				out, exitCode, timedOut := runBoundedCmd(parent, filepath.Dir(abs), nil, "cargo", "check", "--message-format=short")
				var diags []Diagnostic
				if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = parseColonDiagnostics(out, rel, "cargo-check", "cargo-check", true)
				}
				res.Diags = append(res.Diags, diags...)
				res.record("cargo-check", out, exitCode, timedOut, diags)
			}
		}
	}

	// Optional ast-grep (`sg`) scan if installed and project has sgconfig.yml.
	if _, err := exec.LookPath("sg"); err == nil && cwd != "" {
		if fileExists(filepath.Join(cwd, "sgconfig.yml")) || fileExists(filepath.Join(cwd, ".sgconfig.yml")) {
			switch {
			case !cfg.AstGrepEnabled():
				res.disable("ast-grep", "astGrep.enabled=false")
			case !projectTrusted:
				res.skip("ast-grep", "untrusted project")
			default:
				res.Runners = append(res.Runners, "ast-grep")
				out, exitCode, timedOut := runBoundedCmd(parent, cwd, nil, "sg", "scan", abs)
				var diags []Diagnostic
				if !timedOut && exitCode != 0 && strings.TrimSpace(out) != "" {
					diags = parseColonDiagnostics(out, rel, "ast-grep", "ast-grep", false)
				}
				res.Diags = append(res.Diags, diags...)
				res.record("ast-grep", out, exitCode, timedOut, diags)
			}
		}
	}

	return res
}

func runBoundedCmd(parent context.Context, dir string, extraEnv []string, bin string, args ...string) (string, int, bool) {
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
	timedOut := ctx.Err() == context.DeadlineExceeded
	if err == nil {
		return buf.String(), 0, timedOut
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return buf.String(), exitErr.ExitCode(), timedOut
	}
	return buf.String(), 1, timedOut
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
