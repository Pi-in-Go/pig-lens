package piglens

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultComplexityThreshold = 15
	defaultFanOutThreshold     = 20
	defaultMaxProjectFiles     = 5000
)

// RuleConfig configures a single structural/linter rule.
type RuleConfig struct {
	Threshold   int      `json:"threshold,omitempty"`
	Disable     []string `json:"disable,omitempty"`
	Select      []string `json:"select,omitempty"`
	IgnorePaths []string `json:"ignorePaths,omitempty"`
}

// ToggleConfig represents an { "enabled": bool } toggle section.
type ToggleConfig struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// ReadGuardExemption defines a per-glob override for the read-before-edit guard.
type ReadGuardExemption struct {
	Pattern string `json:"pattern"`
	Mode    string `json:"mode"` // "allow" | "warn" | "block"
}

// ReadGuardConfig configures read-before-edit enforcement.
type ReadGuardConfig struct {
	Enabled      *bool                `json:"enabled,omitempty"`
	Mode         string               `json:"mode,omitempty"` // "block" | "warn" | "allow"
	ContextLines int                  `json:"contextLines,omitempty"`
	Exemptions   []ReadGuardExemption `json:"exemptions,omitempty"`
}

// ToolsConfig configures tool activation policy.
type ToolsConfig struct {
	Lazy *bool `json:"lazy,omitempty"`
}

// WidgetConfig configures the diagnostics widget/status behavior.
type WidgetConfig struct {
	Visible       *bool  `json:"visible,omitempty"`
	HideWhenClean *bool  `json:"hideWhenClean,omitempty"`
	Position      string `json:"position,omitempty"`
}

// LensConfig is the resolved, effective pi-lens configuration.
type LensConfig struct {
	Enabled          bool                  `json:"enabled"`
	Ignore           []string              `json:"ignore"`
	Rules            map[string]RuleConfig `json:"rules"`
	Format           ToggleConfig          `json:"format"`
	Autofix          ToggleConfig          `json:"autofix"`
	ReadGuard        ReadGuardConfig       `json:"readGuard"`
	ContextInjection ToggleConfig          `json:"contextInjection"`
	Tools            ToolsConfig           `json:"tools"`
	Widget           WidgetConfig          `json:"widget"`
	MaxProjectFiles  int                   `json:"maxProjectFiles"`
	// Provenance (read-only discovery metadata)
	GlobalConfigPath     string   `json:"globalConfigPath,omitempty"`
	ProjectFiles         []string `json:"projectFiles,omitempty"`
	ProjectTrusted       bool     `json:"projectTrusted"`
	SkippedProjectFields []string `json:"skippedProjectFields,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

// rawConfigFile is the JSON shape accepted from both ~/.pi-lens/config.json
// and project .pi-lens.json files.
type rawConfigFile struct {
	Lens             *ToggleConfig         `json:"lens,omitempty"`
	Enabled          *bool                 `json:"enabled,omitempty"`
	Ignore           []string              `json:"ignore,omitempty"`
	Rules            map[string]RuleConfig `json:"rules,omitempty"`
	Format           *ToggleConfig         `json:"format,omitempty"`
	Autofix          *ToggleConfig         `json:"autofix,omitempty"`
	ReadGuard        *ReadGuardConfig      `json:"readGuard,omitempty"`
	ContextInjection *ToggleConfig         `json:"contextInjection,omitempty"`
	Tools            *ToolsConfig          `json:"tools,omitempty"`
	Widget           *WidgetConfig         `json:"widget,omitempty"`
	MaxProjectFiles  *int                  `json:"maxProjectFiles,omitempty"`
}

// DefaultConfig returns upstream-compatible pi-lens defaults.
func DefaultConfig() LensConfig {
	return LensConfig{
		Enabled: true,
		Ignore: []string{
			"node_modules/**",
			".git/**",
			"dist/**",
			"build/**",
			"vendor/**",
			"target/**",
			".venv/**",
			"__pycache__/**",
		},
		Rules: map[string]RuleConfig{
			"high-complexity": {Threshold: defaultComplexityThreshold},
			"high-fan-out":    {Threshold: defaultFanOutThreshold},
		},
		Format:  ToggleConfig{Enabled: new(true)},
		Autofix: ToggleConfig{Enabled: new(true)},
		ReadGuard: ReadGuardConfig{
			Enabled:      new(true),
			Mode:         "block",
			ContextLines: 3,
			Exemptions: []ReadGuardExemption{
				{Pattern: "*.md", Mode: "warn"},
				{Pattern: "*.txt", Mode: "allow"},
				{Pattern: "*.log", Mode: "allow"},
			},
		},
		ContextInjection: ToggleConfig{Enabled: new(true)},
		Tools:            ToolsConfig{Lazy: new(true)},
		Widget: WidgetConfig{
			Visible:       new(true),
			HideWhenClean: new(false),
			Position:      "belowEditor",
		},
		MaxProjectFiles: defaultMaxProjectFiles,
	}
}

// ResolveGlobalConfigPath resolves the global pi-lens config file path strictly read-only.
// Precedence: PI_LENS_CONFIG_PATH -> ~/.pi-lens/config.json -> $PI_CODING_AGENT_DIR/extensions/pi-lens.json -> ~/.pi-lens/lsp.json.
func ResolveGlobalConfigPath(home string) string {
	if override := strings.TrimSpace(os.Getenv("PI_LENS_CONFIG_PATH")); override != "" {
		return override
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return ""
	}
	canonical := filepath.Join(home, ".pi-lens", "config.json")
	if fileExists(canonical) {
		return canonical
	}
	if agentDir := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); agentDir != "" {
		alt := filepath.Join(agentDir, "extensions", "pi-lens.json")
		if fileExists(alt) {
			return alt
		}
	}
	legacy := filepath.Join(home, ".pi-lens", "lsp.json")
	if fileExists(legacy) {
		return legacy
	}
	return canonical
}

// DiscoverProjectConfigFiles walks from cwd up to the .git root (never crossing above $HOME),
// returning discovered .pi-lens.json files ordered root-first -> nearest-last so nearest wins on merge.
func DiscoverProjectConfigFiles(cwd, home string) []string {
	if cwd == "" {
		return nil
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil
	}
	absHome := ""
	if home != "" {
		if h, err := filepath.Abs(home); err == nil {
			absHome = filepath.Clean(h)
		}
	}

	var found []string
	dir := filepath.Clean(absCwd)
	for {
		// Stop before inspecting $HOME itself (capped below $HOME).
		if absHome != "" && dir == absHome {
			break
		}
		for _, candidate := range []string{".pi-lens.json", "pi-lens.json"} {
			p := filepath.Join(dir, candidate)
			if fileExists(p) {
				found = append(found, p)
				break
			}
		}
		// Stop once we reach a .git root directory/file.
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	// Reverse so outermost (root) is applied first and nearest wins last.
	for i, j := 0, len(found)-1; i < j; i, j = i+1, j-1 {
		found[i], found[j] = found[j], found[i]
	}
	return found
}

// LoadConfig loads global + project pi-lens configs strictly read-only.
// Global config (PI_LENS_CONFIG_PATH -> ~/.pi-lens/config.json ->
// $PI_CODING_AGENT_DIR/extensions/pi-lens.json -> ~/.pi-lens/lsp.json) is always
// applied in full. Project configs (.pi-lens.json / pi-lens.json) are applied in
// full only when projectTrusted is true; otherwise they may only tighten guards
// (never disable pi-lens, loosen readGuard, or exempt paths from scanning).
func LoadConfig(cwd, home string, projectTrusted bool) LensConfig {
	cfg := DefaultConfig()
	cfg.ProjectTrusted = projectTrusted

	globalPath := ResolveGlobalConfigPath(home)
	if globalPath != "" && fileExists(globalPath) {
		cfg.GlobalConfigPath = globalPath
		if raw, err := readRawConfigFile(globalPath); err != nil {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("invalid global config %s: %v", globalPath, err))
		} else {
			mergeRawConfig(&cfg, raw)
		}
	}

	projectFiles := DiscoverProjectConfigFiles(cwd, home)
	cfg.ProjectFiles = projectFiles
	for _, pf := range projectFiles {
		if raw, err := readRawConfigFile(pf); err != nil {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("invalid project config %s: %v", pf, err))
		} else if projectTrusted {
			mergeRawConfig(&cfg, raw)
		} else {
			skipped := mergeRawConfigStricterOnly(&cfg, raw)
			cfg.SkippedProjectFields = unionStrings(cfg.SkippedProjectFields, skipped)
		}
	}

	return cfg
}

func readRawConfigFile(path string) (rawConfigFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return rawConfigFile{}, err
	}
	// Strip UTF-8 BOM so configs saved by Windows editors parse cleanly
	// (mirrors upstream apmantza/pi-lens#6064).
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var raw rawConfigFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return rawConfigFile{}, err
	}
	return raw, nil
}

func mergeRawConfig(dst *LensConfig, src rawConfigFile) {
	if src.Lens != nil && src.Lens.Enabled != nil {
		dst.Enabled = *src.Lens.Enabled
	}
	if src.Enabled != nil {
		dst.Enabled = *src.Enabled
	}
	if len(src.Ignore) > 0 {
		dst.Ignore = unionStrings(dst.Ignore, src.Ignore)
	}
	if len(src.Rules) > 0 {
		if dst.Rules == nil {
			dst.Rules = make(map[string]RuleConfig)
		}
		for name, rc := range src.Rules {
			existing := dst.Rules[name]
			if rc.Threshold > 0 {
				existing.Threshold = rc.Threshold
			}
			if len(rc.Disable) > 0 {
				existing.Disable = unionStrings(existing.Disable, rc.Disable)
			}
			if len(rc.Select) > 0 {
				existing.Select = append([]string(nil), rc.Select...)
			}
			if len(rc.IgnorePaths) > 0 {
				existing.IgnorePaths = unionStrings(existing.IgnorePaths, rc.IgnorePaths)
			}
			dst.Rules[name] = existing
		}
	}
	if src.Format != nil && src.Format.Enabled != nil {
		dst.Format.Enabled = new(*src.Format.Enabled)
	}
	if src.Autofix != nil && src.Autofix.Enabled != nil {
		dst.Autofix.Enabled = new(*src.Autofix.Enabled)
	}
	if src.ReadGuard != nil {
		if src.ReadGuard.Enabled != nil {
			dst.ReadGuard.Enabled = new(*src.ReadGuard.Enabled)
		}
		if src.ReadGuard.Mode != "" {
			dst.ReadGuard.Mode = src.ReadGuard.Mode
		}
		if src.ReadGuard.ContextLines > 0 {
			dst.ReadGuard.ContextLines = src.ReadGuard.ContextLines
		}
		if len(src.ReadGuard.Exemptions) > 0 {
			dst.ReadGuard.Exemptions = append([]ReadGuardExemption(nil), src.ReadGuard.Exemptions...)
		}
	}
	if src.ContextInjection != nil && src.ContextInjection.Enabled != nil {
		dst.ContextInjection.Enabled = new(*src.ContextInjection.Enabled)
	}
	if src.Tools != nil && src.Tools.Lazy != nil {
		dst.Tools.Lazy = new(*src.Tools.Lazy)
	}
	if src.Widget != nil {
		if src.Widget.Visible != nil {
			dst.Widget.Visible = new(*src.Widget.Visible)
		}
		if src.Widget.HideWhenClean != nil {
			dst.Widget.HideWhenClean = new(*src.Widget.HideWhenClean)
		}
		if src.Widget.Position != "" {
			dst.Widget.Position = src.Widget.Position
		}
	}
	if src.MaxProjectFiles != nil && *src.MaxProjectFiles > 0 {
		v := *src.MaxProjectFiles
		if v < 100 {
			v = 100
		}
		if v > 20000 {
			v = 20000
		}
		dst.MaxProjectFiles = v
	}
}

// readGuardModeRank orders read-guard modes from loosest (0) to strictest (2).
func readGuardModeRank(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "allow":
		return 0
	case "warn":
		return 1
	case "block", "":
		return 2
	default:
		return 2
	}
}

// mergeRawConfigStricterOnly applies a project config onto dst (already containing
// defaults + user global config) for an untrusted project. Only settings that make
// guards strictly equal or stricter are applied; loosening settings are ignored and
// reported in the returned slice of field names.
func mergeRawConfigStricterOnly(dst *LensConfig, src rawConfigFile) []string {
	var skipped []string

	// Enabled: project may enable pi-lens, never disable it.
	if src.Lens != nil && src.Lens.Enabled != nil {
		if *src.Lens.Enabled {
			dst.Enabled = true
		} else if dst.Enabled {
			skipped = append(skipped, "lens.enabled=false")
		}
	}
	if src.Enabled != nil {
		if *src.Enabled {
			dst.Enabled = true
		} else if dst.Enabled {
			skipped = append(skipped, "enabled=false")
		}
	}

	// Ignore: adding ignore globs would exempt paths from the secrets scan and pipeline.
	if len(src.Ignore) > 0 {
		skipped = append(skipped, "ignore")
	}

	// Rules: only allow lowering thresholds (stricter). Never disable rules, narrow Select,
	// or add per-rule IgnorePaths.
	if len(src.Rules) > 0 {
		if dst.Rules == nil {
			dst.Rules = make(map[string]RuleConfig)
		}
		for name, rc := range src.Rules {
			existing := dst.Rules[name]
			if rc.Threshold > 0 {
				if existing.Threshold == 0 || rc.Threshold < existing.Threshold {
					existing.Threshold = rc.Threshold
				} else if rc.Threshold > existing.Threshold {
					skipped = append(skipped, fmt.Sprintf("rules.%s.threshold", name))
				}
			}
			if len(rc.Disable) > 0 {
				skipped = append(skipped, fmt.Sprintf("rules.%s.disable", name))
			}
			if len(rc.Select) > 0 {
				skipped = append(skipped, fmt.Sprintf("rules.%s.select", name))
			}
			if len(rc.IgnorePaths) > 0 {
				skipped = append(skipped, fmt.Sprintf("rules.%s.ignorePaths", name))
			}
			dst.Rules[name] = existing
		}
	}

	// ReadGuard: may enable or tighten mode/exemptions, never disable or loosen.
	if src.ReadGuard != nil {
		if src.ReadGuard.Enabled != nil {
			if *src.ReadGuard.Enabled {
				dst.ReadGuard.Enabled = new(true)
			} else if dst.ReadGuardEnabled() {
				skipped = append(skipped, "readGuard.enabled=false")
			}
		}
		if src.ReadGuard.Mode != "" {
			curRank := readGuardModeRank(dst.ReadGuard.Mode)
			newRank := readGuardModeRank(src.ReadGuard.Mode)
			if newRank > curRank {
				dst.ReadGuard.Mode = src.ReadGuard.Mode
			} else if newRank < curRank {
				skipped = append(skipped, "readGuard.mode="+src.ReadGuard.Mode)
			}
		}
		if src.ReadGuard.ContextLines > dst.ReadGuard.ContextLines {
			dst.ReadGuard.ContextLines = src.ReadGuard.ContextLines
		}
		if len(src.ReadGuard.Exemptions) > 0 {
			// Replacing exemptions could weaken existing exemptions or add "allow" exemptions.
			skipped = append(skipped, "readGuard.exemptions")
		}
	}

	// ContextInjection: may enable, never disable.
	if src.ContextInjection != nil && src.ContextInjection.Enabled != nil {
		if *src.ContextInjection.Enabled {
			dst.ContextInjection.Enabled = new(true)
		} else if dst.ContextInjectionEnabled() {
			skipped = append(skipped, "contextInjection.enabled=false")
		}
	}

	// Widget visibility: may show, never hide.
	if src.Widget != nil && src.Widget.Visible != nil {
		if *src.Widget.Visible {
			dst.Widget.Visible = new(true)
		} else if dst.WidgetVisible() {
			skipped = append(skipped, "widget.visible=false")
		}
	}

	return skipped
}

func unionStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// RuleThreshold returns the configured threshold for ruleName or fallback.
func (c LensConfig) RuleThreshold(ruleName string, fallback int) int {
	if rc, ok := c.Rules[ruleName]; ok && rc.Threshold > 0 {
		return rc.Threshold
	}
	return fallback
}

// IsRuleDisabled reports whether a rule (or sub-rule) is disabled for relPath.
func (c LensConfig) IsRuleDisabled(ruleName, relPath string) bool {
	rc, ok := c.Rules[ruleName]
	if !ok {
		return false
	}
	for _, d := range rc.Disable {
		if d == "*" || d == ruleName {
			return true
		}
	}
	for _, pat := range rc.IgnorePaths {
		if matchGlob(pat, relPath) {
			return true
		}
	}
	if len(rc.Select) > 0 {
		selected := false
		for _, s := range rc.Select {
			if s == "*" || s == ruleName {
				selected = true
				break
			}
		}
		if !selected {
			return true
		}
	}
	return false
}

// IsPathIgnored reports whether relPath matches any configured ignore glob.
func (c LensConfig) IsPathIgnored(relPath string) bool {
	norm := filepath.ToSlash(relPath)
	norm = strings.TrimPrefix(norm, "./")
	for _, pat := range c.Ignore {
		if matchGlob(pat, norm) {
			return true
		}
	}
	return false
}

// ReadGuardEnabled reports whether read-before-edit guard is active.
func (c LensConfig) ReadGuardEnabled() bool {
	return c.ReadGuard.Enabled == nil || *c.ReadGuard.Enabled
}

// ContextInjectionEnabled reports whether automatic context injection is active.
func (c LensConfig) ContextInjectionEnabled() bool {
	return c.ContextInjection.Enabled == nil || *c.ContextInjection.Enabled
}

// FormatEnabled reports whether auto-format is enabled.
func (c LensConfig) FormatEnabled() bool {
	return c.Format.Enabled == nil || *c.Format.Enabled
}

// AutofixEnabled reports whether autofix is enabled.
func (c LensConfig) AutofixEnabled() bool {
	return c.Autofix.Enabled == nil || *c.Autofix.Enabled
}

// WidgetVisible reports whether the diagnostics widget is visible.
func (c LensConfig) WidgetVisible() bool {
	return c.Widget.Visible == nil || *c.Widget.Visible
}

// WidgetHideWhenClean reports whether the diagnostics widget hides when zero issues exist.
func (c LensConfig) WidgetHideWhenClean() bool {
	return c.Widget.HideWhenClean != nil && *c.Widget.HideWhenClean
}

// matchGlob matches simple gitignore-style patterns including `**` prefix/suffix and basename globs.
func matchGlob(pattern, relPath string) bool {
	pat := filepath.ToSlash(strings.TrimSpace(pattern))
	rel := filepath.ToSlash(strings.TrimPrefix(relPath, "./"))
	if pat == "" || rel == "" {
		return false
	}
	// Prefix directory glob: "foo/**"
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		return rel == prefix || strings.HasPrefix(rel, prefix+"/") || strings.Contains(rel, "/"+prefix+"/")
	}
	// Suffix glob: "**/foo.go" or "**/*.gen.go"
	if strings.HasPrefix(pat, "**/") {
		sub := strings.TrimPrefix(pat, "**/")
		if ok, _ := filepath.Match(sub, rel); ok {
			return true
		}
		if ok, _ := filepath.Match(sub, filepath.Base(rel)); ok {
			return true
		}
		return strings.HasSuffix(rel, "/"+sub)
	}
	if ok, _ := filepath.Match(pat, rel); ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		if ok, _ := filepath.Match(pat, filepath.Base(rel)); ok {
			return true
		}
	}
	return false
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
