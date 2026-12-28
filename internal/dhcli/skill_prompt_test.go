package dhcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOrderHarnessesForPrompt(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".cursor"), 0o755)
	_ = os.MkdirAll(filepath.Join(home, ".openclaw"), 0o755)

	all := DiscoverAgents(home, work, false)
	ordered, detCount := orderHarnessesForPrompt(all)
	if detCount != 3 {
		t.Fatalf("expected 3 detected harnesses (agents,cursor,openclaw), got %d", detCount)
	}
	if len(ordered) != len(supportedAgents) {
		t.Fatalf("expected %d total harnesses, got %d", len(supportedAgents), len(ordered))
	}
	gotDet := []string{ordered[0].Name, ordered[1].Name, ordered[2].Name}
	if strings.Join(gotDet, ",") != "agents,cursor,openclaw" {
		t.Fatalf("unexpected detected order: %v", gotDet)
	}
	for i := detCount; i < len(ordered); i++ {
		if ordered[i].Detected {
			t.Fatalf("undetected section contains detected harness %q at index %d", ordered[i].Name, i)
		}
	}
}

func TestDecodeKeyEvents(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []pickerKey
	}{
		{"arrows-csi", []byte("\x1b[A\x1b[B"), []pickerKey{keyUp, keyDown}},
		{"arrows-ss3", []byte("\x1bOA\x1bOB"), []pickerKey{keyUp, keyDown}},
		{"home-end", []byte("\x1b[H\x1b[F\x1b[1~\x1b[4~"), []pickerKey{keyHome, keyEnd, keyHome, keyEnd}},
		{"burst", []byte("\x1b[B \r\n"), []pickerKey{keyDown, keyToggle, keyConfirm}},
		{"vim-and-shortcuts", []byte("jkad"), []pickerKey{keyDown, keyUp, keyToggleAll, keySelectDetected}},
		{"esc-cancel", []byte{0x1b}, []pickerKey{keyCancel}},
		{"ctrl-c-cancel", []byte{0x03}, []pickerKey{keyCancel}},
		{"q-cancel", []byte("q"), []pickerKey{keyCancel}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decodeKeyEvents(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("decodeKeyEvents(%q) len=%d (%v), want %d (%v)", tc.in, len(got), got, len(tc.want), tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("event[%d]=%v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestHarnessPickerModelInteractionsAndViewport(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	all := DiscoverAgents(home, work, false)

	m := newHarnessPickerModel(all, false, "测试技能-reverse-helper", false)
	if strings.Join(m.selectedNames(), ",") != "agents,claude" {
		t.Fatalf("initial selected = %v, want agents,claude", m.selectedNames())
	}

	// Toggle off agents (index 0), move down twice to first undetected (codex), toggle it on.
	m.handleKey(keyToggle)
	m.handleKey(keyDown)
	m.handleKey(keyDown)
	m.handleKey(keyToggle)
	if strings.Join(m.selectedNames(), ",") != "claude,codex" {
		t.Fatalf("after toggles selected = %v, want claude,codex", m.selectedNames())
	}

	// 'a' selects all, second 'a' deselects all; confirming with 0 selected warns and continues.
	m.handleKey(keyToggleAll)
	if m.selectedCount() != len(supportedAgents) {
		t.Fatalf("expected all %d selected, got %d", len(supportedAgents), m.selectedCount())
	}
	m.handleKey(keyToggleAll)
	if m.selectedCount() != 0 {
		t.Fatalf("expected 0 selected, got %d", m.selectedCount())
	}
	if act := m.handleKey(keyConfirm); act != pickerContinue || m.warning == "" {
		t.Fatalf("expected warning on empty confirm, got action=%v warning=%q", act, m.warning)
	}

	// 'd' restores detected defaults and confirms cleanly.
	m.handleKey(keySelectDetected)
	if strings.Join(m.selectedNames(), ",") != "agents,claude" {
		t.Fatalf("after d selected = %v, want agents,claude", m.selectedNames())
	}
	if act := m.handleKey(keyConfirm); act != pickerConfirm {
		t.Fatalf("expected confirm, got %v", act)
	}

	// Verify viewport scrolling and line width truncation on small terminals.
	m.handleKey(keyEnd)
	lines := m.renderLines(40, 12)
	if len(lines) > 12 {
		t.Fatalf("rendered %d lines, exceeds terminal height 12", len(lines))
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "▲ more above") {
		t.Fatalf("expected scroll-up indicator when cursor at bottom:\n%s", joined)
	}
	for i, line := range lines {
		if w := stringDisplayWidth(line); w > 39 {
			t.Fatalf("line %d display width %d exceeds maxCols 39: %q", i, w, line)
		}
	}
}

func TestRunHarnessPickerTUI(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	all := DiscoverAgents(home, work, false)

	// Move down to claude, uncheck it, move down to codex, check it, press Enter.
	var out bytes.Buffer
	chosen, err := runHarnessPickerTUI(strings.NewReader("\x1b[B \x1b[B \r"), &out, all, false, "demo-skill", 80, 30, false)
	if err != nil {
		t.Fatalf("runHarnessPickerTUI failed: %v", err)
	}
	names := make([]string, 0, len(chosen))
	for _, c := range chosen {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "agents,codex" {
		t.Fatalf("chosen = %v, want agents,codex", names)
	}
	if !strings.Contains(out.String(), "✓ Target harnesses (2): agents, codex") {
		t.Fatalf("missing final summary in output: %s", out.String())
	}

	// Cancel with Esc.
	out.Reset()
	if _, err := runHarnessPickerTUI(strings.NewReader("\x1b"), &out, all, false, "demo-skill", 80, 30, false); !errors.Is(err, errInstallCancelled) {
		t.Fatalf("expected errInstallCancelled, got %v", err)
	}
}

func TestPromptHarnessesLineMode(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	all := DiscoverAgents(home, work, false)

	// 1. Blank Enter accepts detected harnesses.
	var out bytes.Buffer
	chosen, err := promptHarnessesLineMode(strings.NewReader("\n"), &out, all, false, "demo-skill")
	if err != nil {
		t.Fatalf("default enter failed: %v", err)
	}
	if len(chosen) != 2 || chosen[0].Name != "agents" || chosen[1].Name != "claude" {
		t.Fatalf("unexpected default chosen: %+v", chosen)
	}

	// 2. Invalid input then mixed number & name input.
	out.Reset()
	chosen, err = promptHarnessesLineMode(strings.NewReader("bogus\n2, cursor, 2\n"), &out, all, false, "demo-skill")
	if err != nil {
		t.Fatalf("mixed selection failed: %v", err)
	}
	if len(chosen) != 2 || chosen[0].Name != "claude" || chosen[1].Name != "cursor" {
		t.Fatalf("unexpected mixed chosen: %+v", chosen)
	}

	// 3. Cancel with 'q'.
	out.Reset()
	if _, err := promptHarnessesLineMode(strings.NewReader("q\n"), &out, all, false, "demo-skill"); !errors.Is(err, errInstallCancelled) {
		t.Fatalf("expected errInstallCancelled, got %v", err)
	}
}

func TestSkillInstallInteractiveTriggerAndBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/resources/pick-skill":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "ok",
				"data": map[string]any{
					"id": "res_pick", "slug": "pick-skill", "kind": "SKILL",
					"title": "Pick Skill", "version": "1.0.0", "versionId": "ver_1",
					"author": map[string]string{"handle": "alice"},
					"files": []map[string]string{
						{"path": "SKILL.md", "encoding": "utf8", "content": "# Pick Skill\n"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origWD, _ := os.Getwd()
	workDir := t.TempDir()
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Pre-create .claude in project so agents + claude are detected.
	_ = os.MkdirAll(filepath.Join(workDir, ".claude"), 0o755)
	t.Setenv("DECRYPTHUB_CONFIG_DIR", t.TempDir())
	t.Setenv("DECRYPTHUB_API_KEY", "")

	// 1. Interactive TTY prompts and installs ONLY into user-selected harnesses (claude + cursor, skipping agents).
	promptCalls := 0
	var out, errBuf bytes.Buffer
	app := &App{
		In:               strings.NewReader(""),
		Out:              &out,
		Err:              &errBuf,
		InteractiveCheck: func() bool { return true },
		PromptTargets: func(all []agentTarget, project bool, skillLabel string) ([]agentTarget, error) {
			promptCalls++
			if !project || skillLabel != "pick-skill" {
				t.Fatalf("unexpected prompt args: project=%v label=%q", project, skillLabel)
			}
			var picked []agentTarget
			for _, a := range all {
				if a.Name == "claude" || a.Name == "cursor" {
					picked = append(picked, a)
				}
			}
			return picked, nil
		},
	}

	if err := app.Run(context.Background(), []string{"skill", "install", "pick-skill", "--project", "--copy", "--host", srv.URL}); err != nil {
		t.Fatalf("interactive install failed: %v", err)
	}
	if promptCalls != 1 {
		t.Fatalf("expected PromptTargets called once, got %d", promptCalls)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".claude", "skills", "pick-skill", "SKILL.md")); err != nil {
		t.Fatalf("expected skill installed in .claude: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".cursor", "skills", "pick-skill", "SKILL.md")); err != nil {
		t.Fatalf("expected skill installed in .cursor: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".agents", "skills", "pick-skill", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("expected .agents to be skipped when unselected")
	}

	// 2. Explicit --harness skips prompt and installs directly.
	promptCalls = 0
	out.Reset()
	if err := app.Run(context.Background(), []string{"skill", "install", "pick-skill", "--project", "--copy", "--harness", "gemini", "--host", srv.URL}); err != nil {
		t.Fatalf("--harness install failed: %v", err)
	}
	if promptCalls != 0 {
		t.Fatalf("expected --harness to skip prompt, got %d calls", promptCalls)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".gemini", "skills", "pick-skill", "SKILL.md")); err != nil {
		t.Fatalf("expected skill installed in .gemini: %v", err)
	}

	// 3. --yes / --json / --quiet all skip prompt even in interactive TTY.
	for _, flagArg := range []string{"--yes", "--json", "--quiet"} {
		promptCalls = 0
		out.Reset()
		if err := app.Run(context.Background(), []string{"skill", "install", "pick-skill", "--project", "--copy", flagArg, "--host", srv.URL}); err != nil {
			t.Fatalf("install with %s failed: %v", flagArg, err)
		}
		if promptCalls != 0 {
			t.Fatalf("expected %s to skip prompt, got %d calls", flagArg, promptCalls)
		}
	}

	// 4. Missing slug fails BEFORE prompting.
	promptCalls = 0
	if err := app.Run(context.Background(), []string{"skill", "install", "--project"}); err == nil {
		t.Fatal("expected error when slug is missing")
	}
	if promptCalls != 0 {
		t.Fatalf("expected missing slug to fail before prompting, got %d calls", promptCalls)
	}

	// 5. Cancelling prompt aborts cleanly without writing files.
	workDir2 := t.TempDir()
	_ = os.Chdir(workDir2)
	app.PromptTargets = func(_ []agentTarget, _ bool, _ string) ([]agentTarget, error) {
		return nil, errInstallCancelled
	}
	err := app.Run(context.Background(), []string{"skill", "install", "pick-skill", "--project", "--host", srv.URL})
	if !errors.Is(err, errInstallCancelled) {
		t.Fatalf("expected errInstallCancelled, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(workDir2, ".agents")); !os.IsNotExist(serr) {
		t.Fatal("cancelled install should not create target directories")
	}
}
