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
	jsReExportRe   = regexp.MustCompile(`(?m)^\s*export\s+(?:\*|\{[^}]*\})\s+from\s+["']([^"']+)["']`)
	pyFromImportRe = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+([A-Za-z0-9_.]+)`)
	dartImportRe   = regexp.MustCompile(`(?m)^\s*(?:import|export|part)\s+['"]([^'"]+)['"]`)
	csTypeRe       = regexp.MustCompile(`(?m)\b(?:class|interface|record|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	csMethodRe     = regexp.MustCompile(`(?m)\b(?:public|private|protected|internal)\s+(?:static\s+|virtual\s+|override\s+|async\s+|sealed\s+|new\s+)*[A-Za-z_][A-Za-z0-9_<>\[\]?,.\s]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pubspecNameRe  = regexp.MustCompile(`(?m)^name:\s*([A-Za-z0-9_\-]+)`)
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
	// C# has no file-level import syntax: find callers/subclassers of uniquely
	// named methods and types declared by the changed file.
	if DetectLanguage(relChanged) == "csharp" {
		for _, dep := range findCSharpReverseDependents(cwd, relChanged, allFiles) {
			revGraph[relChanged] = append(revGraph[relChanged], dep)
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

	neighborBudget := PositiveIntEnv("PI_LENS_CASCADE_NEIGHBOUR_BUDGET", maxCascadeNeighbors, 64)
	for len(queue) > 0 && len(neighbors) < neighborBudget {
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
			if len(neighbors) >= neighborBudget {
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
	case "typescript", "javascript", "vue":
		exts := []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".vue", "/index.ts", "/index.js"}
		matches := jsImportPathRe.FindAllStringSubmatch(text, -1)
		for _, m := range matches {
			spec := m[1]
			if spec == "" {
				spec = m[2]
			}
			if !strings.HasPrefix(spec, ".") {
				continue
			}
			if target := resolveRelativeImport(cwd, dir, spec, exts); target != "" {
				deps = append(deps, target)
			}
		}
		// Re-exports (`export * from "./x"`, `export { a } from "./x"`) form
		// the chain a change travels through an index.ts barrel.
		if lang != "vue" || strings.Contains(text, "<script") {
			for _, m := range jsReExportRe.FindAllStringSubmatch(text, -1) {
				spec := m[1]
				if !strings.HasPrefix(spec, ".") {
					continue
				}
				if target := resolveRelativeImport(cwd, dir, spec, exts); target != "" {
					deps = append(deps, target)
				}
			}
		}
	case "dart":
		for _, m := range dartImportRe.FindAllStringSubmatch(text, -1) {
			if target := resolveDartImport(cwd, dir, m[1]); target != "" {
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
	tsNamedImportRe   = regexp.MustCompile(`import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']`)
	tsExportNameRe    = regexp.MustCompile(`export\s+(?:async\s+)?(?:function|const|let|var|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	tsStarReExportRe  = regexp.MustCompile(`export\s+\*\s+from\s*["']([^"']+)["']`)
	tsNamedReExportRe = regexp.MustCompile(`export\s*\{([^}]*)\}\s*from\s*["']([^"']+)["']`)
)

var tsExts = []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", "/index.ts", "/index.js"}

func tsFileExports(cwd, rel string) map[string]bool {
	exported := make(map[string]bool)
	data, err := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(rel)))
	if err != nil {
		return exported
	}
	text := string(data)
	for _, m := range tsExportNameRe.FindAllStringSubmatch(text, -1) {
		exported[m[1]] = true
	}
	// Local named exports (`export { a, b as c }`).
	for _, m := range regexp.MustCompile(`(?m)^\s*export\s*\{([^}]*)\}\s*(?:;|$)`).FindAllStringSubmatch(text, -1) {
		for _, raw := range strings.Split(m[1], ",") {
			fields := strings.Fields(strings.TrimSpace(raw))
			if len(fields) == 0 {
				continue
			}
			name := fields[0]
			if len(fields) >= 3 && fields[1] == "as" {
				name = fields[2]
			}
			exported[name] = true
		}
	}
	return exported
}

// tsReExportMap maps names exported by fileRel that originate in changedRel
// to their original symbol name in changedRel. star is true when fileRel does
// `export * from changedRel` (directly or through a chain of barrels).
func tsReExportMap(cwd, fileRel, changedRel string, depth int) (map[string]string, bool) {
	names := make(map[string]string)
	if depth > 4 || fileRel == changedRel {
		return names, false
	}
	data, err := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(fileRel)))
	if err != nil {
		return names, false
	}
	text := string(data)
	dir := filepath.Dir(filepath.Join(cwd, filepath.FromSlash(fileRel)))
	chain := func(spec string) (map[string]string, bool) {
		if !strings.HasPrefix(spec, ".") {
			return nil, false
		}
		target := resolveRelativeImport(cwd, dir, spec, tsExts)
		if target == "" {
			return nil, false
		}
		if target == changedRel {
			return nil, true
		}
		m, star := tsReExportMap(cwd, target, changedRel, depth+1)
		return m, star
	}
	starAny := false
	for _, m := range tsStarReExportRe.FindAllStringSubmatch(text, -1) {
		if nested, star := chain(m[1]); star || len(nested) > 0 {
			starAny = true
			for local, orig := range nested {
				if _, exists := names[local]; !exists {
					names[local] = orig
				}
			}
		}
	}
	for _, m := range tsNamedReExportRe.FindAllStringSubmatch(text, -1) {
		nested, direct := chain(m[2])
		if !direct && len(nested) == 0 {
			continue
		}
		for _, raw := range strings.Split(m[1], ",") {
			fields := strings.Fields(strings.TrimSpace(raw))
			if len(fields) == 0 {
				continue
			}
			orig := fields[0]
			local := orig
			if len(fields) >= 3 && fields[1] == "as" {
				local = fields[2]
			}
			if direct {
				names[local] = orig
			} else if mapped, ok := nested[orig]; ok {
				names[local] = mapped
			} else {
				// A nested barrel may carry the symbol without mapping if it
				// re-exports it directly; keep the original name as fallback.
				names[local] = orig
			}
		}
	}
	return names, starAny
}

// checkTSNamedImportBreakage checks if neighbor imports a named symbol from changedRel
// (directly or through index.ts re-export chains) that is no longer exported by changedRel.
func checkTSNamedImportBreakage(cwd, changedRel, neighborRel string) []Diagnostic {
	changedAbs := filepath.Join(cwd, filepath.FromSlash(changedRel))
	neighborAbs := filepath.Join(cwd, filepath.FromSlash(neighborRel))
	if _, err := os.ReadFile(changedAbs); err != nil {
		return nil
	}
	neighborBytes, err := os.ReadFile(neighborAbs)
	if err != nil {
		return nil
	}
	exported := tsFileExports(cwd, changedRel)

	type reExportInfo struct {
		names map[string]string
		star  bool
	}
	cache := make(map[string]reExportInfo)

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
		target := resolveRelativeImport(cwd, neighborDir, spec, tsExts)
		if target == "" {
			continue
		}
		var mapping map[string]string
		var star bool
		if target == changedRel {
			direct := make(map[string]string)
			for name := range exported {
				direct[name] = name
			}
			mapping, star = direct, true
		} else {
			info, ok := cache[target]
			if !ok {
				names, s := tsReExportMap(cwd, target, changedRel, 0)
				info = reExportInfo{names: names, star: s}
				cache[target] = info
			}
			mapping, star = info.names, info.star
			if len(mapping) == 0 && !star {
				continue
			}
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
			orig := sym
			if mapped, ok := mapping[sym]; ok {
				orig = mapped
			} else if !star {
				continue
			}
			if !exported[orig] {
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

// resolveDartImport resolves Dart relative, package: and export/part sources
// against the workspace and nearest pubspec.yaml.
func resolveDartImport(cwd, fileDir, spec string) string {
	if strings.HasPrefix(spec, "dart:") {
		return ""
	}
	if strings.HasPrefix(spec, "package:") {
		rest := strings.TrimPrefix(spec, "package:")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			return ""
		}
		pkgName, sub := parts[0], parts[1]
		for dir := fileDir; ; dir = filepath.Dir(dir) {
			manifest := filepath.Join(dir, "pubspec.yaml")
			if fileExists(manifest) {
				data, err := os.ReadFile(manifest)
				if err == nil {
					if m := pubspecNameRe.FindSubmatch(data); len(m) == 2 && string(m[1]) == pkgName {
						if target := resolveRelativeImport(cwd, dir, "lib/"+sub, []string{".dart"}); target != "" {
							return target
						}
					}
				}
				break
			}
			if dir == filepath.Dir(dir) {
				break
			}
			if rel, err := filepath.Rel(cwd, dir); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				break
			}
		}
		return ""
	}
	return resolveRelativeImport(cwd, fileDir, spec, []string{".dart"})
}

// findCSharpReverseDependents finds .cs files that call a uniquely named
// method declared in relChanged, construct a uniquely named type with `new`,
// or name it in a base list.
func findCSharpReverseDependents(cwd, relChanged string, allFiles []string) []string {
	changedAbs := filepath.Join(cwd, filepath.FromSlash(relChanged))
	changedData, err := os.ReadFile(changedAbs)
	if err != nil {
		return nil
	}
	changedNames := map[string]bool{}
	for _, m := range csTypeRe.FindAllStringSubmatch(string(changedData), -1) {
		changedNames[m[1]] = true
	}
	for _, m := range csMethodRe.FindAllStringSubmatch(string(changedData), -1) {
		changedNames[m[1]] = true
	}
	if len(changedNames) == 0 {
		return nil
	}
	counts := make(map[string]int, len(changedNames))
	for _, rel := range allFiles {
		if DetectLanguage(rel) != "csharp" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, m := range csTypeRe.FindAllStringSubmatch(string(data), -1) {
			seen[m[1]] = true
		}
		for _, m := range csMethodRe.FindAllStringSubmatch(string(data), -1) {
			seen[m[1]] = true
		}
		for name := range seen {
			counts[name]++
		}
	}
	var unique []string
	for name := range changedNames {
		if counts[name] == 1 {
			unique = append(unique, name)
		}
	}
	if len(unique) == 0 {
		return nil
	}
	sort.Strings(unique)
	refRe := make(map[string]*regexp.Regexp, len(unique)*3)
	for _, name := range unique {
		q := regexp.QuoteMeta(name)
		refRe[name+"|call"] = regexp.MustCompile(`\b` + q + `\s*\(`)
		refRe[name+"|new"] = regexp.MustCompile(`\bnew\s+` + q + `\s*\(`)
		refRe[name+"|base"] = regexp.MustCompile(`(?m)(?:class|interface|record|struct)\s+[A-Za-z_][A-Za-z0-9_<>]*\s*:\s*[^{\n]*\b` + q + `\b`)
	}
	var out []string
	for _, rel := range allFiles {
		if rel == relChanged || DetectLanguage(rel) != "csharp" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		text := string(data)
		if len(refRe) > 0 {
			for _, name := range unique {
				if refRe[name+"|call"].MatchString(text) || refRe[name+"|new"].MatchString(text) || refRe[name+"|base"].MatchString(text) {
					out = append(out, rel)
					break
				}
			}
		}
	}
	return out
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
		if IsGeneratedFile(cwd, rel) {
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
