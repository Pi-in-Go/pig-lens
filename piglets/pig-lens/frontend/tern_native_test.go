package frontend

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	fe "github.com/MichaelKinsy/PiG/extensions/sdk/frontend"
	"github.com/MichaelKinsy/pigpen/piglets/pig-tern/frontend/terntest"
)

func mustMarshalLens(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestOpenDeclinesOutsideTern(t *testing.T) {
	sess, err := Frontend().Open(fe.Env{
		Getenv: func(k string) string {
			if k == "TERM_PROGRAM" {
				return "xterm-256color"
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("Open returned error: %v", err)
	}
	if sess != nil {
		t.Fatalf("expected nil session outside Tern, got %T", sess)
	}
}

func TestTernNativeBrandWelcomeToolAndStatus(t *testing.T) {
	host := terntest.NewHost(t)
	sess := host.OpenReady(Frontend(), nil)

	st, ok := sess.(fe.StructuredTranscriptSession)
	if !ok {
		t.Fatalf("native session does not implement fe.StructuredTranscriptSession")
	}
	opts := st.StructuredTranscript()
	if !opts.Toasts || !opts.AssistantTurns || !opts.FormCards {
		t.Fatalf("StructuredTranscript = %+v, want all true", opts)
	}

	ops := host.ApplyOps(
		fe.Op{
			Kind:   fe.Insert,
			Region: fe.RegionDock,
			ID:     "footer",
			Index:  0,
			Node: fe.Footer{
				Model:             "gpt-6.1-sol",
				Cwd:               "/tmp/work",
				ExtensionStatuses: []string{"●2E !1W", "   "},
			},
		},
		fe.Op{
			Kind:   fe.Insert,
			Region: fe.RegionMain,
			ID:     "header",
			Index:  0,
			Node: fe.Lines{
				Lines: []string{"  pig v0.9.0", "  ctrl+o expand · esc interrupt"},
				Click: &fe.Area{Row: 0, Column: 0, Rows: 2, Columns: 6},
			},
		},
		fe.Op{
			Kind:   fe.Insert,
			Region: fe.RegionMain,
			ID:     "tool.lens.1",
			Index:  1,
			Node: fe.ToolCard{
				Name:      "lens_diagnostics",
				Status:    fe.ToolDone,
				Arguments: map[string]any{"path": "main.go"},
				Output:    "Checked 1 file(s): 0 diagnostic(s)",
				Elapsed:   35 * time.Millisecond,
			},
		},
	)

	welcomes := terntest.NodesByRole(ops, "lens.welcome")
	if len(welcomes) != 1 {
		t.Fatalf("expected 1 lens.welcome card, got %d in %s", len(welcomes), mustMarshalLens(t, ops))
	}
	if head := terntest.StringProp(welcomes[0], "head"); !strings.Contains(head, lensBrandName) {
		t.Fatalf("welcome head = %q, want %q", head, lensBrandName)
	}

	tools := terntest.NodesByRole(ops, "lens.tool")
	if len(tools) != 1 {
		t.Fatalf("expected 1 lens.tool node, got %d in %s", len(tools), mustMarshalLens(t, ops))
	}
	if title := terntest.StringProp(tools[0], "title"); title != "Lens Diagnostics" {
		t.Fatalf("tool title = %q, want %q", title, "Lens Diagnostics")
	}
	if target := terntest.StringProp(tools[0], "target"); target != "main.go" {
		t.Fatalf("tool target = %q, want %q", target, "main.go")
	}

	wire := mustMarshalLens(t, ops)
	if !strings.Contains(wire, "●2E !1W") {
		t.Fatalf("expected issues status in wire ops, got: %s", wire)
	}
	if ignored := host.IgnoredActions(); len(ignored) != 0 {
		t.Fatalf("IgnoredActions = %+v, want empty", ignored)
	}
}
