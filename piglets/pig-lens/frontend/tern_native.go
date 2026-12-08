package frontend

import (
	"fmt"
	"strings"

	fe "github.com/MichaelKinsy/PiG/extensions/sdk/frontend"
	ternfe "github.com/MichaelKinsy/pigpen/piglets/pig-tern/frontend"
	"github.com/stencil-hq/tern-sdk/go/tern"
)

const (
	lensBrandName    = "pig-lens"
	lensBrandVersion = "0.1.0"
)

// Frontend is the factory symbol discovered by PiG's fused Piglet builder.
// Inside Tern (TERM_PROGRAM=tern, not inside a multiplexer, PIG_TUI_NATIVE!=0)
// it opens pig-tern's native session with pig-lens's brand and tool/footer
// hooks; outside Tern it returns (nil, nil) so PiG's stock terminal UI runs
// unchanged.
func Frontend() fe.Frontend {
	return lensNativeFrontend{
		inner: ternfe.FrontendWith(ternfe.Options{
			Brand: &ternfe.Brand{
				Name:    lensBrandName,
				Version: lensBrandVersion,
				Welcome: lensWelcomeNode,
			},
			ToolMapper:   lensToolMapper,
			FooterFilter: lensFooterFilter,
			StructuredTranscript: fe.StructuredTranscriptOptions{
				Toasts:         true,
				AssistantTurns: true,
				FormCards:      true,
			},
		}),
	}
}

type lensNativeFrontend struct {
	inner fe.Frontend
}

func (f lensNativeFrontend) Open(env fe.Env) (fe.Session, error) {
	if env.Getenv == nil {
		return nil, nil
	}
	return f.inner.Open(env)
}

func lensWelcomeNode(ctx ternfe.WelcomeContext) (tern.WireNode, bool) {
	name := strings.TrimSpace(ctx.Name)
	if name == "" {
		name = lensBrandName
	}
	head := name
	if v := strings.TrimSpace(ctx.Version); v != "" {
		head += " v" + strings.TrimPrefix(v, "v")
	}
	return tern.WireNode{
		ID: ctx.ID,
		K:  tern.KindCard,
		P: map[string]any{
			"role": "lens.welcome",
			"head": head,
		},
		C: []tern.WireNode{
			{
				ID: ctx.ID + ".sub",
				K:  tern.KindText,
				P: map[string]any{
					"spans": []any{
						map[string]any{"t": "Diagnostics & read-before-edit guard", "s": "muted"},
						map[string]any{"t": " · ", "s": "dim"},
						map[string]any{"t": "/lens-tdi", "s": "mono"},
						map[string]any{"t": " · ", "s": "dim"},
						map[string]any{"t": "/lens-health", "s": "mono"},
						map[string]any{"t": " · ", "s": "dim"},
						map[string]any{"t": "/lens-tools", "s": "mono"},
					},
				},
			},
		},
	}, true
}

// lensToolMapper maps pig-lens's 6 custom diagnostic/symbol tools
// (components/pig-lens/extensions/pig-lens/tools.go:364-670) to native Tern
// tool cards with clear titles and primary targets.
func lensToolMapper(id string, tool fe.ToolCard) (ternfe.ToolPresentation, bool) {
	var title, target, targetKind string
	switch tool.Name {
	case "lens_diagnostics":
		title = "Lens Diagnostics"
		target, _ = tool.Arguments["path"].(string)
		if target == "" {
			target = "workspace"
			targetKind = "text"
		} else {
			targetKind = "path"
		}
	case "symbol_search":
		title = "Symbol Search"
		target, _ = tool.Arguments["query"].(string)
		targetKind = "query"
	case "read_symbol":
		title = "Read Symbol"
		sym, _ := tool.Arguments["symbol"].(string)
		path, _ := tool.Arguments["path"].(string)
		if sym != "" && path != "" {
			target = fmt.Sprintf("%s (%s)", sym, path)
		} else if sym != "" {
			target = sym
		} else {
			target = path
		}
		targetKind = "text"
	case "effective_config":
		title = "Lens Config"
		target = "effective"
		targetKind = "text"
	case "project_report":
		title = "Lens TDI Report"
		target = "workspace"
		targetKind = "text"
	case "lens_diagnostic_mark":
		title = "Lens Mark"
		target, _ = tool.Arguments["action"].(string)
		targetKind = "text"
	default:
		return ternfe.ToolPresentation{}, false
	}

	var badges []any
	switch tool.Status {
	case fe.ToolRunning:
		badges = append(badges, map[string]any{"text": "running", "tone": "accent"})
	case fe.ToolError:
		badges = append(badges, map[string]any{"text": "error", "tone": "error"})
	case fe.ToolDone:
		badges = append(badges, map[string]any{"text": "done", "tone": "success"})
	}

	var body []tern.WireNode
	if out := strings.TrimSpace(tool.Output); out != "" {
		body = append(body, tern.WireNode{
			ID: id + ".out",
			K:  tern.KindCode,
			P: map[string]any{
				"role": "lens.tool.out",
				"lang": "text",
				"text": out,
			},
		})
	}

	tone := ""
	if tool.Status == fe.ToolError {
		tone = "error"
	}

	return ternfe.ToolPresentation{
		Kind:       tern.KindTool,
		Role:       "lens.tool",
		Title:      title,
		Target:     target,
		TargetKind: targetKind,
		Badges:     badges,
		Tone:       tone,
		Body:       body,
	}, true
}

// lensFooterFilter preserves pig-lens's human-readable issues status
// (`✓ clean` / `●NE !MW` from components/pig-lens/extensions/pig-lens/blockers.go:259-272)
// and strips blank entries.
func lensFooterFilter(f fe.Footer) fe.Footer {
	if len(f.ExtensionStatuses) == 0 {
		return f
	}
	filtered := make([]string, 0, len(f.ExtensionStatuses))
	for _, s := range f.ExtensionStatuses {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			filtered = append(filtered, trimmed)
		}
	}
	f.ExtensionStatuses = filtered
	return f
}
