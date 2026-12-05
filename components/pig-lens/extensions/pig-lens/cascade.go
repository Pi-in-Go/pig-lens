package piglens

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxCascadeNeighbors = 8
	maxCascadeDepth     = 2
	maxScanFiles        = 1500
)

// CascadeFinding holds blocking diagnostics discovered in a reverse-dependent neighbor file.
type CascadeFinding struct {
	File        string       `json:"file"`
	Diagnostics []Diagnostic `json:"diagnostics"`
}

// CascadeResult summarizes an impact cascade run.
type CascadeResult struct {
	ChangedFile string           `json:"changedFile"`
	Neighbors   []string         `json:"neighbors"`
	Findings    []CascadeFinding `json:"findings"`
}

var (
	jsImportPathRe = regexp.MustCompile(`(?:from\s+["']([^"']+)["']|require\(["']([^"']+)["']\))`)
	pyFromImportRe = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+([A-Za-z0-9_.]+)`)
)

// FindReverseDependents discovers workspace files that import or reference changedPath
// via bounded BFS (up to maxCascadeDepth hops, capped at maxCascadeNeighbors).
func FindReverseDependents(cfg LensConfig, cwd, changedPath string) []string {
	absChanged := resolvePath(cwd, changedPath)
	if absChanged == "" || cwd == "" {
		return nil
	}
	relChanged := displayRelPath(cwd, absChanged)

	// Collect candidate source files in the workspace.
	allFiles := listWorkspaceSourceFiles(cfg, cwd, maxScanFiles)
	if len(allFiles) == 0 {
		return nil
	}

	// Build a lightweight reverse-dependency adjacency map: targetRel -> []dependentRel.
	revGraph := make(map[string][]string)
	for _, rel := range allFiles {
		abs := filepath.Join(cwd, filepath.FromSlash(rel))
		refs := extractFileDependencies(cwd, abs, rel)
		for _, dep := range refs {
			revGraph[dep] = append(revGraph[dep], rel)
		}
	}

	// Also connect same-package Go files (sibling .go files in same directory share package symbols).
	if DetectLanguage(absChanged) == "go" {
		changedDir := filepath.Dir(relChanged)
		for _, rel := range allFiles {
			if rel == relChanged {
				continue
			}
			if DetectLanguage(rel) == "go" && filepath.Dir(rel) == changedDir {
				revGraph[relChanged] = append(revGraph[relChanged], rel)
			}
		}
	}

	// Bounded BFS from relChanged.
	visited := map[string]bool{relChanged: true}
	type qItem struct {
		file  string
		depth int
	}
	queue := []qItem{{file: relChanged, depth: 0}}
	var neighbors []string

	for len(queue) > 0 && len(neighbors) < maxCascadeNeighbors {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxCascadeDepth {
			continue
		}
		deps := revGraph[cur.file]
		sort.Strings(deps)
		for _, dep := range deps {
			if visited[dep] {
				continue
			}
			visited[dep] = true
			neighbors = append(neighbors, dep)
			if len(neighbors) >= maxCascadeNeighbors {
				break
			}
			queue = append(queue, qItem{file: dep, depth: cur.depth + 1})
		}
	}

	return neighbors
}

// RunImpactCascade finds reverse-dependent neighbor files for changedPath and runs
// fast checks on them to detect cross-file breakage.
func RunImpactCascade(ctx context.Context, cfg LensConfig, cwd, changedPath string) CascadeResult {
	relChanged := displayRelPath(cwd, resolvePath(cwd, changedPath))
	neighbors := FindReverseDependents(cfg, cwd, changedPath)
	res := CascadeResult{
		ChangedFile: relChanged,
		Neighbors:   neighbors,
	}
	if len(neighbors) == 0 {
		return res
	}

	// For Go packages, check if exported symbols referenced by neighbors still compile/parse.
	changedLang := DetectLanguage(relChanged)
	for _, neighbor := range neighbors {
		nAbs := filepath.Join(cwd, filepath.FromSlash(neighbor))
		pipe := RunPostWritePipeline(ctx, cfg, cwd, nAbs)
		blocking := pipe.Blocking

		// Also run lightweight cross-file symbol check for TS/JS/Go named imports.
		if changedLang == "typescript" || changedLang == "javascript" {
			if missing := checkTSNamedImportBreakage(cwd, relChanged, neighbor); len(missing) > 0 {
				blocking = append(blocking, missing...)
			}
		}
		if len(blocking) > 0 {
			res.Findings = append(res.Findings, CascadeFinding{
				File:        neighbor,
				Diagnostics: dedupeDiagnostics(blocking),
			})
		}
	}
	return res
}

// FormatCascadeFindings renders cascade errors in exact upstream pi-lens format:
// `📐 Cascade errors in <N> neighbor file(s) — fix before finishing turn:`
func FormatCascadeFindings(res CascadeResult) string {
	if len(res.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n📐 Cascade errors in %d neighbor file(s) — fix before finishing turn:\n", len(res.Findings))
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "<diagnostics file=%q>\n", f.File)
		limit := len(f.Diagnostics)
		if limit > 10 {
			limit = 10
		}
		for i := range limit {
			d := f.Diagnostics[i]
			fmt.Fprintf(&b, "  line %d [%s/%s]: %s\n", d.Line, d.Source, d.Rule, d.Message)
		}
		if len(f.Diagnostics) > 10 {
			fmt.Fprintf(&b, "  ... and %d more\n", len(f.Diagnostics)-10)
		}
		b.WriteString("</diagnostics>\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// extractFileDependencies returns workspace-relative file paths imported by absPath.
func extractFileDependencies(cwd, absPath, relPath string) []string {
	lang := DetectLanguage(absPath)
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	text := string(data)
	dir := filepath.Dir(absPath)
	var deps []string

	switch lang {
	case "typescript", "javascript":
		matches := jsImportPathRe.FindAllStringSubmatch(text, -1)
		for _, m := range matches {
			spec := m[1]
			if spec == "" {
				spec = m[2]
			}
			if !strings.HasPrefix(spec, ".") {
				continue
			}
			if target := resolveRelativeImport(cwd, dir, spec, []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", "/index.ts", "/index.js"}); target != "" {
				deps = append(deps, target)
			}
		}
	case "python":
		matches := pyFromImportRe.FindAllStringSubmatch(text, -1)
		for _, m := range matches {
			mod := strings.ReplaceAll(strings.TrimLeft(m[1], "."), ".", "/")
			if mod == "" {
				continue
			}
			if target := resolveRelativeImport(cwd, cwd, mod, []string{".py", "/__init__.py"}); target != "" {
				deps = append(deps, target)
			}
			if target := resolveRelativeImport(cwd, dir, mod, []string{".py", "/__init__.py"}); target != "" {
				deps = append(deps, target)
			}
		}
	case "go":
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, relPath, data, parser.ImportsOnly)
		if err == nil {
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				// Match local subdirectory imports by suffix.
				parts := strings.Split(impPath, "/")
				if len(parts) == 0 {
					continue
				}
				tail := parts[len(parts)-1]
				subDir := filepath.Join(cwd, tail)
				if entries, err := os.ReadDir(subDir); err == nil {
					for _, e := range entries {
						if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
							deps = append(deps, filepath.ToSlash(filepath.Join(tail, e.Name())))
						}
					}
				}
			}
		}
	}
	return deps
}

func resolveRelativeImport(cwd, baseDir, spec string, exts []string) string {
	base := filepath.Join(baseDir, filepath.FromSlash(spec))
	if fileExists(base) {
		return displayRelPath(cwd, base)
	}
	for _, ext := range exts {
		cand := base + ext
		if fileExists(cand) {
			return displayRelPath(cwd, cand)
		}
	}
	return ""
}

var (
	tsNamedImportRe = regexp.MustCompile(`import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']`)
	tsExportNameRe  = regexp.MustCompile(`export\s+(?:async\s+)?(?:function|const|let|var|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
)

// checkTSNamedImportBreakage checks if neighbor imports a named symbol from changedRel
// that is no longer exported by changedRel.
func checkTSNamedImportBreakage(cwd, changedRel, neighborRel string) []Diagnostic {
	changedAbs := filepath.Join(cwd, filepath.FromSlash(changedRel))
	neighborAbs := filepath.Join(cwd, filepath.FromSlash(neighborRel))
	changedBytes, err := os.ReadFile(changedAbs)
	if err != nil {
		return nil
	}
	neighborBytes, err := os.ReadFile(neighborAbs)
	if err != nil {
		return nil
	}

	exported := make(map[string]bool)
	for _, m := range tsExportNameRe.FindAllStringSubmatch(string(changedBytes), -1) {
		exported[m[1]] = true
	}

	var diags []Diagnostic
	neighborDir := filepath.Dir(neighborAbs)
	lines := strings.Split(string(neighborBytes), "\n")
	for idx, line := range lines {
		m := tsNamedImportRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		spec := m[2]
		if !strings.HasPrefix(spec, ".") {
			continue
		}
		target := resolveRelativeImport(cwd, neighborDir, spec, []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", "/index.ts", "/index.js"})
		if target != changedRel {
			continue
		}
		for _, rawSym := range strings.Split(m[1], ",") {
			sym := strings.TrimSpace(rawSym)
			if sym == "" {
				continue
			}
			// Handle `foo as bar`
			if fields := strings.Fields(sym); len(fields) > 0 {
				sym = fields[0]
			}
			if !exported[sym] {
				diags = append(diags, Diagnostic{
					File:     neighborRel,
					Line:     idx + 1,
					Severity: SeverityError,
					Rule:     "cascade-missing-export",
					Source:   "cascade",
					Message:  fmt.Sprintf("imported symbol %q is no longer exported by %s", sym, changedRel),
					Blocking: true,
				})
			}
		}
	}
	return diags
}

func listWorkspaceSourceFiles(cfg LensConfig, cwd string, limit int) []string {
	if limit <= 0 {
		limit = maxScanFiles
	}
	var out []string
	_ = filepath.WalkDir(cwd, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := displayRelPath(cwd, path)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "vendor" || base == "dist" || base == "build" || base == "target" || base == ".venv" || base == "__pycache__" {
				return filepath.SkipDir
			}
			if rel != "." && cfg.IsPathIgnored(rel+"/") {
				return filepath.SkipDir
			}
			return nil
		}
		if cfg.IsPathIgnored(rel) {
			return nil
		}
		if DetectLanguage(path) == "other" {
			return nil
		}
		out = append(out, rel)
		if len(out) >= limit {
			return fs.SkipAll
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// Ensure ast import is used for Go symbol helpers if needed.
var _ = ast.IsExported
