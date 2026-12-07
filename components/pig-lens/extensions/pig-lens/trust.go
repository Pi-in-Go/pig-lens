package piglens

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/MichaelKinsy/PiG/extensions/sdk"
)

// isExplicitlyTrusted implements the fleet explicit project-trust rule for pig-lens:
//
// PiG's own project-trust prompt covers only .pig/.pi resources
// (internal/codingagent/trust_manager.go:33-42) and returns true for an undecided
// project with none of those resources (coding/cli/cli_runtime_build.go:205-211,
// coding/cli/project_trust.go:44-50: `saved == nil || *saved`).
//
// Therefore, a project counts as trusted here only when:
//  1. The host reports IsProjectTrusted() == true with no error; AND
//  2. Either:
//     a. <agentDir>/trust.json contains an explicit `true` decision for cwd or its
//     nearest ancestor (matching ProjectTrustStore.GetEntry in
//     internal/codingagent/trust_manager.go:307-330), OR
//     b. No stored decision applies (nil) and <agentDir>/settings.json sets
//     `"defaultProjectTrust": "always"`.
//
// An explicit stored `false` always wins over `defaultProjectTrust: "always"`.
// Agent dir is PIG_CODING_AGENT_DIR, else ~/.pig/agent.
func isExplicitlyTrusted(ctx sdk.Context, cwd string) bool {
	trusted, err := ctx.IsProjectTrusted()
	if err != nil || !trusted {
		return false
	}
	if cwd == "" {
		cwd = ctx.Cwd()
	}
	return hasExplicitStoredTrust(cwd, resolveAgentDir())
}

func resolveAgentDir() string {
	if env := strings.TrimSpace(os.Getenv("PIG_CODING_AGENT_DIR")); env != "" {
		return expandLeadingTilde(env)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".pig", "agent")
}

func expandLeadingTilde(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// hasExplicitStoredTrust checks <agentDir>/trust.json for cwd or its nearest ancestor
// (matching ProjectTrustStore.GetEntry, internal/codingagent/trust_manager.go:307-330),
// falling back to defaultProjectTrust == "always" in <agentDir>/settings.json when no
// stored decision applies.
func hasExplicitStoredTrust(cwd, agentDir string) bool {
	if cwd == "" || agentDir == "" {
		return false
	}
	if decision, ok := lookupStoredTrustDecision(cwd, filepath.Join(agentDir, "trust.json")); ok {
		return decision
	}
	return hasDefaultProjectTrustAlways(filepath.Join(agentDir, "settings.json"))
}

// lookupStoredTrustDecision returns (decision, true) when trust.json has a non-null boolean
// entry for canonical cwd or its nearest ancestor, or (false, false) when none applies or
// the file is absent/unreadable.
func lookupStoredTrustDecision(cwd, trustPath string) (bool, bool) {
	data, err := os.ReadFile(trustPath)
	if err != nil {
		return false, false
	}
	data = stripUTF8BOM(data)
	var store map[string]*bool
	if err := json.Unmarshal(data, &store); err != nil || len(store) == 0 {
		return false, false
	}

	// Build a lookup keyed by canonical comparison key so symlinks and Windows casing match.
	byKey := make(map[string]bool, len(store))
	for rawKey, val := range store {
		if val == nil {
			continue
		}
		byKey[trustComparisonKey(canonicalTrustPath(rawKey))] = *val
	}
	if len(byKey) == 0 {
		return false, false
	}

	for current := canonicalTrustPath(cwd); ; {
		if decision, ok := byKey[trustComparisonKey(current)]; ok {
			return decision, true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false, false
		}
		current = parent
	}
}

func hasDefaultProjectTrustAlways(settingsPath string) bool {
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return false
	}
	data = stripUTF8BOM(data)
	var settings struct {
		DefaultProjectTrust string `json:"defaultProjectTrust"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return false
	}
	return settings.DefaultProjectTrust == "always"
}

func canonicalTrustPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	return abs
}

func trustComparisonKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func stripUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
