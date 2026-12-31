package piglens

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// ContextInjectionConfig configures automatic finding injection and display.
type ContextInjectionConfig struct {
	Enabled *bool `json:"enabled,omitempty"`
	// Show draws delivered findings in the terminal; the agent always receives
	// the same text. Defaults false.
	Show *bool `json:"show,omitempty"`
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
	// AutoClearTurns retires a footer row after this many full untouched turns.
	// 0 (default) keeps rows until a newer check replaces them.
	AutoClearTurns int `json:"autoClearTurns,omitempty"`
}

// LensConfig is the resolved, effective pi-lens configuration.
type LensConfig struct {
	Enabled          bool                   `json:"enabled"`
	Ignore           []string               `json:"ignore"`
	Rules            map[string]RuleConfig  `json:"rules"`
	Format           ToggleConfig           `json:"format"`
	Autofix          ToggleConfig           `json:"autofix"`
	ReadGuard        ReadGuardConfig        `json:"readGuard"`
	ContextInjection ContextInjectionConfig `json:"contextInjection"`
	Tools            ToolsConfig            `json:"tools"`
	Widget           WidgetConfig           `json:"widget"`
	Opengrep         ToggleConfig           `json:"opengrep"`
	AstGrep          ToggleConfig           `json:"astGrep"`
	Zizmor           ToggleConfig           `json:"zizmor"`
	Typos            ToggleConfig           `json:"typos"`
	MaxProjectFiles  int                    `json:"maxProjectFiles"`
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
	Lens             *ToggleConfig           `json:"lens,omitempty"`
	Enabled          *bool                   `json:"enabled,omitempty"`
	Ignore           []string                `json:"ignore,omitempty"`
	Rules            map[string]RuleConfig   `json:"rules,omitempty"`
	Format           *ToggleConfig           `json:"format,omitempty"`
	Autofix          *ToggleConfig           `json:"autofix,omitempty"`
	ReadGuard        *ReadGuardConfig        `json:"readGuard,omitempty"`
	ContextInjection *ContextInjectionConfig `json:"contextInjection,omitempty"`
	Tools            *ToolsConfig            `json:"tools,omitempty"`
	Widget           *rawWidgetConfig        `json:"widget,omitempty"`
	Opengrep         *ToggleConfig           `json:"opengrep,omitempty"`
	AstGrep          *ToggleConfig           `json:"astGrep,omitempty"`
	Zizmor           *ToggleConfig           `json:"zizmor,omitempty"`
	Typos            *ToggleConfig           `json:"typos,omitempty"`
	MaxProjectFiles  *int                    `json:"maxProjectFiles,omitempty"`
}

// wholeNumberSetting accepts any JSON value and records whether it was a
// non-negative whole number. Wrong-typed or out-of-range values are kept as
// invalid so the loader can warn and ignore them instead of failing the file.
type wholeNumberSetting struct {
	Present bool
	Valid   bool
	Value   int
}

func (w *wholeNumberSetting) UnmarshalJSON(data []byte) error {
	w.Present = true
	if string(bytes.TrimSpace(data)) == "null" {
		return nil
	}
	var n float64
	if err := json.Unmarshal(data, &n); err != nil {
		return nil
	}
	if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) || n > 2147483647 {
		return nil
	}
	w.Value = int(n)
	w.Valid = true
	return nil
}

// rawWidgetConfig is the JSON shape of widget; autoClearTurns is parsed
// leniently so an invalid value warns and is ignored.
type rawWidgetConfig struct {
	Visible        *bool               `json:"visible,omitempty"`
	HideWhenClean  *bool               `json:"hideWhenClean,omitempty"`
	Position       string              `json:"position,omitempty"`
	AutoClearTurns *wholeNumberSetting `json:"autoClearTurns,omitempty"`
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
		ContextInjection: ContextInjectionConfig{Enabled: new(true), Show: new(false)},
		Tools:            ToolsConfig{Lazy: new(true)},
		Widget: WidgetConfig{
			Visible:       new(true),
			HideWhenClean: new(false),
			Position:      "belowEditor",
		},
		Opengrep:        ToggleConfig{Enabled: new(true)},
		AstGrep:         ToggleConfig{Enabled: new(true)},
		Zizmor:          ToggleConfig{Enabled: new(true)},
		Typos:           ToggleConfig{Enabled: new(true)},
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
	if src.ContextInjection != nil {
		if src.ContextInjection.Enabled != nil {
			dst.ContextInjection.Enabled = new(*src.ContextInjection.Enabled)
		}
		if src.ContextInjection.Show != nil {
			dst.ContextInjection.Show = new(*src.ContextInjection.Show)
		}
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
		if src.Widget.AutoClearTurns != nil && src.Widget.AutoClearTurns.Present {
			if src.Widget.AutoClearTurns.Valid {
				dst.Widget.AutoClearTurns = src.Widget.AutoClearTurns.Value
			} else {
				dst.Warnings = append(dst.Warnings, "widget.autoClearTurns must be a whole number of 0 or more; ignored")
			}
		}
	}
	for _, toggle := range []struct {
		src *ToggleConfig
		dst *ToggleConfig
	}{
		{src.Opengrep, &dst.Opengrep},
		{src.AstGrep, &dst.AstGrep},
		{src.Zizmor, &dst.Zizmor},
		{src.Typos, &dst.Typos},
	} {
		if toggle.src != nil && toggle.src.Enabled != nil {
			toggle.dst.Enabled = new(*toggle.src.Enabled)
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

	// ContextInjection: may enable, never disable. Showing findings is display-only.
	if src.ContextInjection != nil {
		if src.ContextInjection.Enabled != nil {
			if *src.ContextInjection.Enabled {
				dst.ContextInjection.Enabled = new(true)
			} else if dst.ContextInjectionEnabled() {
				skipped = append(skipped, "contextInjection.enabled=false")
			}
		}
		if src.ContextInjection.Show != nil {
			dst.ContextInjection.Show = new(*src.ContextInjection.Show)
		}
	}

	// Auxiliary scanners: a project may keep one on, never switch it off in an
	// untrusted project.
	for _, toggle := range []struct {
		name string
		src  *ToggleConfig
		dst  *ToggleConfig
	}{
		{"opengrep", src.Opengrep, &dst.Opengrep},
		{"astGrep", src.AstGrep, &dst.AstGrep},
		{"zizmor", src.Zizmor, &dst.Zizmor},
		{"typos", src.Typos, &dst.Typos},
	} {
		if toggle.src != nil && toggle.src.Enabled != nil {
			if *toggle.src.Enabled {
				toggle.dst.Enabled = new(true)
			} else if toggleEnabled(*toggle.dst) {
				skipped = append(skipped, toggle.name+".enabled=false")
			}
		}
	}

	// Widget autoClearTurns: project override is ignored when untrusted.
	if src.Widget != nil && src.Widget.AutoClearTurns != nil && src.Widget.AutoClearTurns.Present {
		skipped = append(skipped, "widget.autoClearTurns")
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

// ContextInjectionShow reports whether delivered findings are displayed in the
// terminal for the session. Defaults false.
func (c LensConfig) ContextInjectionShow() bool {
	return c.ContextInjection.Show != nil && *c.ContextInjection.Show
}

func toggleEnabled(t ToggleConfig) bool {
	return t.Enabled == nil || *t.Enabled
}

// OpengrepEnabled reports whether the opengrep auxiliary scanner is enabled.
func (c LensConfig) OpengrepEnabled() bool { return toggleEnabled(c.Opengrep) }

// AstGrepEnabled reports whether the ast-grep auxiliary scanner is enabled.
func (c LensConfig) AstGrepEnabled() bool { return toggleEnabled(c.AstGrep) }

// ZizmorEnabled reports whether the zizmor auxiliary scanner is enabled.
func (c LensConfig) ZizmorEnabled() bool { return toggleEnabled(c.Zizmor) }

// TyposEnabled reports whether the typos auxiliary scanner is enabled.
func (c LensConfig) TyposEnabled() bool { return toggleEnabled(c.Typos) }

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

var wholeNumberEnvRe = regexp.MustCompile(`^(\d+)(?:\s*ms)?$`)

// parseWholeNumberEnv implements the shared whole-number text rule for numeric
// PI_LENS_* knobs: the value is a whole decimal number, optionally followed by
// a lowercase `ms` suffix, with surrounding spaces allowed. Anything else
// (`10s`, `2m`, `2e5`, `-5`, `12.5`, `Infinity`, `12MS`, `abc`) is refused.
func parseWholeNumberEnv(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	m := wholeNumberEnvRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// NonNegativeIntEnv reads a non-negative whole-number PI_LENS_* knob. An unset
// or blank value, or a refused value, returns fallback. Zero is a valid value.
// A positive max clamps the result.
func NonNegativeIntEnv(name string, fallback, max int) int {
	raw, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	n, ok := parseWholeNumberEnv(raw)
	if !ok {
		return fallback
	}
	if max > 0 && n > max {
		n = max
	}
	return n
}

// PositiveIntEnv reads a positive whole-number PI_LENS_* knob. Zero, invalid
// text, and an unset/blank value return fallback. A positive max clamps it.
func PositiveIntEnv(name string, fallback, max int) int {
	raw, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	n, ok := parseWholeNumberEnv(raw)
	if !ok || n <= 0 {
		return fallback
	}
	if max > 0 && n > max {
		n = max
	}
	return n
}

var (
	lockfileNames = map[string]struct{}{
		"package-lock.json":   {},
		"packages.lock.json":  {},
		"npm-shrinkwrap.json": {},
		"pnpm-lock.yaml":      {},
		"aube-lock.yaml":      {},
		"yarn.lock":           {},
		"bun.lock":            {},
		"bun.lockb":           {},
		"deno.lock":           {},
		"cargo.lock":          {},
		"composer.lock":       {},
		"gemfile.lock":        {},
		"poetry.lock":         {},
		"pdm.lock":            {},
		"uv.lock":             {},
		"pipfile.lock":        {},
		"mix.lock":            {},
		"pubspec.lock":        {},
		"package.resolved":    {},
		"podfile.lock":        {},
		"cartfile.resolved":   {},
		"gradle.lockfile":     {},
		"renv.lock":           {},
		"conda-lock.yml":      {},
		"stack.yaml.lock":     {},
		"flake.lock":          {},
		"go.sum":              {},
	}
	generatedDirNames = map[string]struct{}{
		"generated":          {},
		"__generated__":      {},
		"codegen":            {},
		"__codegen__":        {},
		"generated-sources":  {},
		"generated_sources":  {},
		"dist":               {},
		"openapi-generated":  {},
		".openapi-generator": {},
	}
	generatedFilePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(^|[._-])generated([._-]|$)`),
		regexp.MustCompile(`(?i)(^|[._-])gen([._-])`),
		regexp.MustCompile(`(?i)_generated\.(go|rs|py|rb|java|kt|ts|tsx|js|jsx|mjs|cjs)$`),
		regexp.MustCompile(`(?i)_gen\.(go|rs|py|rb|java|kt|ts|tsx|js|jsx|mjs|cjs)$`),
		regexp.MustCompile(`(?i)\.pb\.(go|ts|tsx|js|jsx|mjs|cjs)$`),
		regexp.MustCompile(`(?i)_pb2(_grpc)?\.py$`),
		regexp.MustCompile(`(?i)\.sql\.(go|ts|js)$`),
		regexp.MustCompile(`(?i)_sqlc\.go$`),
		regexp.MustCompile(`(?i)\.g\.([jt]sx?|mjs|cjs|rs|go)$`),
		regexp.MustCompile(`(?i)\.min\.(js|mjs|cjs|css)$`),
		regexp.MustCompile(`(?i)\.(bundle|chunk)\.(js|mjs|cjs|css)$`),
	}
	gitAttrLinguistRe = regexp.MustCompile(`(?i)^linguist-generated(?:=(.*))?$`)
)

// IsGeneratedFile reports whether relPath is generated or an artifact, using
// path/lockfile rules plus the repository's .gitattributes linguist-generated
// attribute. Secret scanning still covers generated files.
func IsGeneratedFile(cwd, relPath string) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./"))
	if rel == "" {
		return false
	}
	if isGeneratedArtifactPath(rel) {
		return true
	}
	return isLinguistGenerated(cwd, rel)
}

func isGeneratedArtifactPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if _, ok := lockfileNames[base]; ok {
		return true
	}
	segments := strings.Split(rel, "/")
	for _, seg := range segments[:len(segments)-1] {
		if _, ok := generatedDirNames[strings.ToLower(seg)]; ok {
			return true
		}
	}
	for _, re := range generatedFilePatterns {
		if re.MatchString(base) {
			return true
		}
	}
	return false
}

// isLinguistGenerated evaluates .gitattributes `linguist-generated` for rel.
// A "set" or "true" answer counts; false/unset/unspecified does not. It walks
// ancestor .gitattributes files (outermost first, nearest last so the nearest
// file wins) and .git/info/attributes. Failures fall back to false and leave
// the path/content rules in charge.
func isLinguistGenerated(cwd, rel string) bool {
	if cwd == "" {
		return false
	}
	absRoot := resolvePath(cwd, ".")
	absFile := resolvePath(cwd, rel)
	if absRoot == "" || absFile == "" {
		return false
	}
	// Find the repository root (nearest .git) if any, else cwd.
	root := absRoot
	for dir := filepath.Dir(absFile); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			root = dir
			break
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	fileDir := filepath.Dir(absFile)
	var attrFiles []string
	if infoAttr := filepath.Join(root, ".git", "info", "attributes"); fileExists(infoAttr) {
		attrFiles = append(attrFiles, infoAttr)
	}
	var dirs []string
	for dir := fileDir; ; dir = filepath.Dir(dir) {
		if relToRoot, err := filepath.Rel(root, dir); err == nil && !strings.HasPrefix(relToRoot, "..") {
			dirs = append(dirs, dir)
		} else {
			break
		}
		if dir == root || dir == filepath.Dir(dir) {
			break
		}
	}
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}
	for _, dir := range dirs {
		if p := filepath.Join(dir, ".gitattributes"); fileExists(p) {
			attrFiles = append(attrFiles, p)
		}
	}
	value := false
	set := false
	for _, attrFile := range attrFiles {
		data, err := os.ReadFile(attrFile)
		if err != nil {
			continue
		}
		attrDir := filepath.Dir(attrFile)
		if filepath.Base(attrDir) == "info" && filepath.Base(filepath.Dir(attrDir)) == ".git" {
			attrDir = root
		}
		relForAttr, err := filepath.Rel(attrDir, absFile)
		if err != nil {
			continue
		}
		relForAttr = filepath.ToSlash(relForAttr)
		if strings.HasPrefix(relForAttr, "..") {
			continue
		}
		for _, rawLine := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			pattern := fields[0]
			if !matchGitAttrPattern(pattern, relForAttr) {
				continue
			}
			for _, token := range fields[1:] {
				if token == "-linguist-generated" {
					value, set = false, true
					continue
				}
				if token == "!linguist-generated" {
					value, set = false, false
					continue
				}
				m := gitAttrLinguistRe.FindStringSubmatch(token)
				if m == nil {
					continue
				}
				if m[1] == "" {
					value, set = true, true
				} else {
					switch strings.ToLower(m[1]) {
					case "true", "set":
						value, set = true, true
					case "false", "unset":
						value, set = false, true
					}
				}
			}
		}
	}
	return set && value
}

func matchGitAttrPattern(pattern, rel string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}
	rel = strings.TrimPrefix(rel, "./")
	if strings.HasPrefix(pat, "/") {
		pat = strings.TrimPrefix(pat, "/")
	}
	if !strings.Contains(pat, "/") {
		if ok, _ := filepath.Match(pat, filepath.Base(rel)); ok {
			return true
		}
	}
	if ok, _ := filepath.Match(pat, rel); ok {
		return true
	}
	return matchGlob(pat, rel)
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
