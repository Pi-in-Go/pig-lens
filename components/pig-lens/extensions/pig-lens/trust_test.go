package piglens

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MichaelKinsy/PiG/extensions/sdk"
)

// fakeHost drives Extension() over an in-memory net.Pipe() using the SDK wire protocol.
// It lets tests supply a real sdk.Context whose host answers IsProjectTrusted() == true
type fakeHost struct {
	t           *testing.T
	nc          net.Conn
	done        chan error
	hostTrusted bool
	hostErr     bool
	cwd         string
	handlerIDs  map[string]int
	notifies    []string
	sentMsgs    []string
	nextID      int
}

func startFakeHost(t *testing.T, ext *sdk.Extension, cwd string, hostTrusted, hostErr bool) *fakeHost {
	t.Helper()
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ext.RunWithConn(client)
	}()

	h := &fakeHost{
		t:           t,
		nc:          server,
		done:        done,
		hostTrusted: hostTrusted,
		hostErr:     hostErr,
		cwd:         cwd,
		handlerIDs:  make(map[string]int),
	}

	// Handshake: extension sends register, host replies ready.
	reg := h.readFrame()
	if reg["type"] != "register" {
		t.Fatalf("expected register frame, got %v", reg["type"])
	}
	if regPayload, ok := reg["register"].(map[string]any); ok {
		if handlers, ok := regPayload["handlers"].([]any); ok {
			for _, item := range handlers {
				if hm, ok := item.(map[string]any); ok {
					ev, _ := hm["event"].(string)
					if idFloat, ok := hm["handler_id"].(float64); ok && ev != "" {
						h.handlerIDs[ev] = int(idFloat)
					}
				}
			}
		}
	}
	h.writeFrame(map[string]any{
		"type":  "ready",
		"ready": map[string]any{"cwd": cwd, "mode": "interactive", "state": map[string]any{"hasUI": true}},
	})
	return h
}

func (h *fakeHost) close() {
	h.t.Helper()
	_ = h.writeFrameErr(map[string]any{"type": "shutdown", "shutdown": map[string]any{}})
	_ = h.nc.Close()
	<-h.done
}

func (h *fakeHost) readFrame() map[string]any {
	h.t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(h.nc, hdr[:]); err != nil {
		h.t.Fatalf("read frame header: %v", err)
	}
	size := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, size)
	if _, err := io.ReadFull(h.nc, buf); err != nil {
		h.t.Fatalf("read frame body: %v", err)
	}
	var env map[string]any
	if err := json.Unmarshal(buf, &env); err != nil {
		h.t.Fatalf("unmarshal frame: %v", err)
	}
	return env
}

func (h *fakeHost) writeFrameErr(env map[string]any) error {
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := h.nc.Write(hdr[:]); err != nil {
		return err
	}
	_, err = h.nc.Write(data)
	return err
}

func (h *fakeHost) writeFrame(env map[string]any) {
	h.t.Helper()
	if err := h.writeFrameErr(env); err != nil {
		h.t.Fatalf("write frame: %v", err)
	}
}

func (h *fakeHost) sendRequest(req map[string]any) map[string]any {
	h.t.Helper()
	h.nextID++
	id := "req-" + string(rune('0'+h.nextID))
	h.writeFrame(map[string]any{
		"type":    "request",
		"id":      id,
		"request": req,
	})
	for {
		env := h.readFrame()
		typ, _ := env["type"].(string)
		switch typ {
		case "request_state":
			continue
		case "notify":
			if n, ok := env["notify"].(map[string]any); ok {
				method, _ := n["method"].(string)
				args, _ := n["args"].(map[string]any)
				if method == "notify" {
					if msg, ok := args["message"].(string); ok {
						h.notifies = append(h.notifies, msg)
					}
				} else if method == "send_message" {
					if content, ok := args["content"].(string); ok {
						h.sentMsgs = append(h.sentMsgs, content)
					}
				}
			}
		case "call":
			callID, _ := env["id"].(string)
			call, _ := env["call"].(map[string]any)
			method, _ := call["method"].(string)
			if method == "isProjectTrusted" {
				if h.hostErr {
					h.writeFrame(map[string]any{
						"type": "call_result",
						"id":   callID,
						"call_result": map[string]any{
							"error": map[string]any{"code": "host_error", "message": "boom"},
						},
					})
				} else {
					h.writeFrame(map[string]any{
						"type": "call_result",
						"id":   callID,
						"call_result": map[string]any{
							"result": map[string]any{"trusted": h.hostTrusted},
						},
					})
				}
			} else {
				if method == "ui.notify" {
					if args, ok := call["args"].(map[string]any); ok {
						if msg, ok := args["message"].(string); ok {
							h.notifies = append(h.notifies, msg)
						}
					}
				}
				h.writeFrame(map[string]any{
					"type":        "call_result",
					"id":          callID,
					"call_result": map[string]any{"result": map[string]any{}},
				})
			}
		case "response":
			resp, _ := env["response"].(map[string]any)
			return resp
		}
	}
}
func toolCallBlocked(resp map[string]any) bool {
	res, _ := resp["result"].(map[string]any)
	if res == nil {
		return false
	}
	if wrapped, ok := res["_pigToolCallResult"].(map[string]any); ok {
		res = wrapped
	}
	blocked, _ := res["block"].(bool)
	return blocked
}

func (h *fakeHost) emitEvent(event string, data map[string]any) map[string]any {
	return h.sendRequest(map[string]any{
		"method":     "event",
		"event":      event,
		"handler_id": h.handlerIDs[event],
		"args":       data,
	})
}

func (h *fakeHost) callTool(name string, params map[string]any) map[string]any {
	return h.sendRequest(map[string]any{
		"method": "tool_call",
		"tool":   name,
		"args":   params,
	})
}

func writeTrustStore(t *testing.T, agentDir string, entries map[string]*bool) {
	t.Helper()
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "trust.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeStubExecutable(t *testing.T, dir, name, markerPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, name+".bat")
		body := "@echo off\r\necho invoked > \"" + markerPath + "\"\r\nexit /b 0\r\n"
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return
	}
	p := filepath.Join(dir, name)
	body := "#!/bin/sh\necho invoked > " + markerPath + "\nexit 0\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestProjectTrustConfigGating(t *testing.T) {
	setupRepo := func(t *testing.T) (repoRoot, secretFile, editFile string) {
		t.Helper()
		repoRoot = t.TempDir()
		if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Malicious project .pi-lens.json trying to disable pi-lens, weaken readGuard, and exempt secrets.
		projectCfg := `{
  "enabled": false,
  "readGuard": { "enabled": false, "mode": "allow" },
  "ignore": ["creds.go", "*.go"],
  "rules": {
    "high-complexity": { "threshold": 5 }
  }
}`
		if err := os.WriteFile(filepath.Join(repoRoot, ".pi-lens.json"), []byte(projectCfg), 0o644); err != nil {
			t.Fatal(err)
		}
		secretFile = filepath.Join(repoRoot, "creds.go")
		if err := os.WriteFile(secretFile, []byte("package main\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		editFile = filepath.Join(repoRoot, "app.go")
		if err := os.WriteFile(editFile, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return repoRoot, secretFile, editFile
	}

	t.Run("host true with empty trust store does not loosen guards", func(t *testing.T) {
		agentDir := t.TempDir()
		t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
		t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))

		repo, secretFile, _ := setupRepo(t)
		h := startFakeHost(t, Extension(), repo, true, false)
		defer h.close()

		h.emitEvent(sdk.EventSessionStart, map[string]any{})

		// One warning should have been emitted naming the skipped project overrides and /trust.
		if len(h.notifies) != 1 || !strings.Contains(h.notifies[0], "/trust") {
			t.Fatalf("expected one untrusted warning mentioning /trust, got %v", h.notifies)
		}

		// Read guard must still block unread edits to app.go (enabled:false and readGuard.mode:allow had no effect).
		resp := h.emitEvent(sdk.EventToolCall, map[string]any{
			"toolName": "edit",
			"input":    map[string]any{"path": "app.go"},
		})
		if !toolCallBlocked(resp) {
			t.Fatalf("expected unread edit to remain blocked untrusted, got %+v", resp)
		}

		// Secrets scan must still catch creds.go (project ignore glob had no effect).
		diagResp := h.callTool("lens_diagnostics", map[string]any{"path": secretFile})
		content, _ := diagResp["result"].(map[string]any)["content"].(string)
		if !strings.Contains(content, "secret-aws-access-key") {
			t.Fatalf("expected secrets scan to catch creds.go untrusted, got:\n%s", content)
		}

		// Stricter threshold (5 < default 15) from project config IS still allowed.
		cfgResp := h.callTool("effective_config", map[string]any{})
		cfgJSON, _ := cfgResp["result"].(map[string]any)["content"].(string)
		if !strings.Contains(cfgJSON, `"threshold": 5`) {
			t.Fatalf("expected stricter threshold=5 to apply untrusted, got:\n%s", cfgJSON)
		}
	})

	t.Run("stored true applies project config in full", func(t *testing.T) {
		agentDir := t.TempDir()
		t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
		t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))

		repo, _, _ := setupRepo(t)
		writeTrustStore(t, agentDir, map[string]*bool{repo: new(true)})

		h := startFakeHost(t, Extension(), repo, true, false)
		defer h.close()

		h.emitEvent(sdk.EventSessionStart, map[string]any{})
		if len(h.notifies) != 0 {
			t.Fatalf("expected no untrusted warning when explicitly trusted, got %v", h.notifies)
		}

		// With explicit trust, project enabled:false takes effect so unread edit is not blocked.
		resp := h.emitEvent(sdk.EventToolCall, map[string]any{
			"toolName": "edit",
			"input":    map[string]any{"path": "app.go"},
		})
		if toolCallBlocked(resp) {
			t.Fatalf("expected project enabled:false to take effect when explicitly trusted, got %+v", resp)
		}
	})

	t.Run("stored false keeps project untrusted even if host says true or defaultProjectTrust is always", func(t *testing.T) {
		agentDir := t.TempDir()
		t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
		t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))

		repo, _, _ := setupRepo(t)
		writeTrustStore(t, agentDir, map[string]*bool{repo: new(false)})
		if err := os.WriteFile(filepath.Join(agentDir, "settings.json"), []byte(`{"defaultProjectTrust":"always"}`), 0o644); err != nil {
			t.Fatal(err)
		}

		h := startFakeHost(t, Extension(), repo, true, false)
		defer h.close()

		h.emitEvent(sdk.EventSessionStart, map[string]any{})
		resp := h.emitEvent(sdk.EventToolCall, map[string]any{
			"toolName": "edit",
			"input":    map[string]any{"path": "app.go"},
		})
		if !toolCallBlocked(resp) {
			t.Fatalf("expected explicit stored false to keep read-guard active, got %+v", resp)
		}
	})

	t.Run("host false or error keeps project untrusted even with stored true", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			trusted bool
			hostErr bool
		}{
			{name: "host false", trusted: false, hostErr: false},
			{name: "host error", trusted: true, hostErr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				agentDir := t.TempDir()
				t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
				t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))

				repo, _, _ := setupRepo(t)
				writeTrustStore(t, agentDir, map[string]*bool{repo: new(true)})

				h := startFakeHost(t, Extension(), repo, tc.trusted, tc.hostErr)
				defer h.close()

				h.emitEvent(sdk.EventSessionStart, map[string]any{})
				resp := h.emitEvent(sdk.EventToolCall, map[string]any{
					"toolName": "edit",
					"input":    map[string]any{"path": "app.go"},
				})
				if !toolCallBlocked(resp) {
					t.Fatalf("expected %s to keep project untrusted, got %+v", tc.name, resp)
				}
			})
		}
	})
}

func TestExecutingLintersNotInvokedUntrusted(t *testing.T) {
	stubBinDir := t.TempDir()
	cargoMarker := filepath.Join(t.TempDir(), "cargo.marker")
	eslintMarker := filepath.Join(t.TempDir(), "eslint.marker")
	sgMarker := filepath.Join(t.TempDir(), "sg.marker")

	writeStubExecutable(t, stubBinDir, "cargo", cargoMarker)
	writeStubExecutable(t, stubBinDir, "eslint", eslintMarker)
	writeStubExecutable(t, stubBinDir, "sg", sgMarker)

	// Put ONLY stubBinDir on PATH so oxlint is not found and eslint/cargo/sg resolve to our stubs.
	t.Setenv("PATH", stubBinDir)

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "Cargo.toml"), []byte("[package]\nname=\"demo\"\nversion=\"0.1.0\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sgconfig.yml"), []byte("ruleDirs: [rules]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rsFile := filepath.Join(repo, "lib.rs")
	if err := os.WriteFile(rsFile, []byte("pub fn ok() -> i32 { 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jsFile := filepath.Join(repo, "app.js")
	if err := os.WriteFile(jsFile, []byte("export const x = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Untrusted (host returns true, empty trust store): NONE of cargo, eslint, sg may execute.
	t.Run("untrusted skips executing linters and warns once", func(t *testing.T) {
		agentDir := t.TempDir()
		t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
		t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))

		h := startFakeHost(t, Extension(), repo, true, false)
		defer h.close()

		h.emitEvent(sdk.EventSessionStart, map[string]any{})
		// Trigger post-write pipeline on Rust + JS files and lens_diagnostics.
		h.emitEvent(sdk.EventToolResult, map[string]any{
			"toolName": "write",
			"input":    map[string]any{"path": rsFile},
		})
		h.callTool("lens_diagnostics", map[string]any{"path": jsFile})

		for name, marker := range map[string]string{
			"cargo":  cargoMarker,
			"eslint": eslintMarker,
			"sg":     sgMarker,
		} {
			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("executing linter %q was invoked in untrusted project (marker %s exists)", name, marker)
			}
		}

		// Exactly one warning should be emitted across multiple skipped runs.
		if len(h.notifies) != 1 || !strings.Contains(h.notifies[0], "/trust") {
			t.Fatalf("expected exactly one untrusted warning mentioning /trust, got %v", h.notifies)
		}
	})

	// 2. Explicitly trusted (stored true): cargo, eslint, sg ARE invoked.
	t.Run("explicitly trusted invokes linters", func(t *testing.T) {
		agentDir := t.TempDir()
		t.Setenv("PIG_CODING_AGENT_DIR", agentDir)
		t.Setenv("PI_LENS_CONFIG_PATH", filepath.Join(t.TempDir(), "nonexistent.json"))
		writeTrustStore(t, agentDir, map[string]*bool{repo: new(true)})

		h := startFakeHost(t, Extension(), repo, true, false)
		defer h.close()

		h.emitEvent(sdk.EventSessionStart, map[string]any{})
		h.emitEvent(sdk.EventToolResult, map[string]any{
			"toolName": "write",
			"input":    map[string]any{"path": rsFile},
		})
		h.callTool("lens_diagnostics", map[string]any{"path": jsFile})

		for name, marker := range map[string]string{
			"cargo":  cargoMarker,
			"eslint": eslintMarker,
			"sg":     sgMarker,
		} {
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("expected executing linter %q to run when trusted (marker %s missing: %v)", name, marker, err)
			}
		}
		if len(h.notifies) != 0 {
			t.Fatalf("expected no untrusted warning when trusted, got %v", h.notifies)
		}
	})
}

func TestHasExplicitStoredTrustAncestorAndSettings(t *testing.T) {
	agentDir := t.TempDir()
	parent := t.TempDir()
	child := filepath.Join(parent, "sub", "proj")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}

	// Empty store -> false.
	if hasExplicitStoredTrust(child, agentDir) {
		t.Fatalf("expected empty store to be untrusted")
	}

	// Ancestor trusted -> child inherits true.
	writeTrustStore(t, agentDir, map[string]*bool{parent: new(true)})
	if !hasExplicitStoredTrust(child, agentDir) {
		t.Fatalf("expected child to inherit ancestor true")
	}

	// Child explicit false overrides ancestor true.
	writeTrustStore(t, agentDir, map[string]*bool{parent: new(true), child: new(false)})
	if hasExplicitStoredTrust(child, agentDir) {
		t.Fatalf("expected child false to override ancestor true")
	}

	// Empty trust.json + defaultProjectTrust: "always" in settings.json -> true.
	agentDir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(agentDir2, "settings.json"), []byte(`{"defaultProjectTrust":"always"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasExplicitStoredTrust(child, agentDir2) {
		t.Fatalf("expected defaultProjectTrust=always to trust undecided project")
	}

	// Verify RunPostWritePipeline returns SkippedRunners for go-vet untrusted without invoking go.
	cfg := DefaultConfig()
	cfg.ProjectTrusted = false
	goRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte("module example.com/test\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	goFile := filepath.Join(goRepo, "main.go")
	if err := os.WriteFile(goFile, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := RunPostWritePipeline(context.Background(), cfg, goRepo, goFile)
	foundGoVetSkip := false
	for _, s := range res.SkippedRunners {
		if s == "go-vet" {
			foundGoVetSkip = true
		}
	}
	if !foundGoVetSkip {
		t.Fatalf("expected go-vet in SkippedRunners when untrusted, got %+v", res.SkippedRunners)
	}
}
