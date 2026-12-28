package dhcli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type agentSpec struct {
	Name          string
	Label         string
	GlobalParent  func(home string) string
	GlobalSkills  func(home string) string
	ProjectParent func(work string) string
	ProjectSkills func(work string) string
}

var supportedAgents = []agentSpec{
	{
		Name:          "agents",
		Label:         "Universal Agents (Antigravity / Orca / OpenAgents)",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".agents") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".agents", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".agents") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".agents", "skills") },
	},
	{
		Name:          "claude",
		Label:         "Claude Code",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".claude") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".claude", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".claude") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".claude", "skills") },
	},
	{
		Name:          "codex",
		Label:         "OpenAI Codex CLI",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".codex") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".codex", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".codex") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".codex", "skills") },
	},
	{
		Name:          "cursor",
		Label:         "Cursor",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".cursor") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".cursor", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".cursor") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".cursor", "skills") },
	},
	{
		Name:          "windsurf",
		Label:         "Windsurf",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".codeium", "windsurf") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".codeium", "windsurf", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".windsurf") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".windsurf", "skills") },
	},
	{
		Name:          "gemini",
		Label:         "Gemini CLI",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".gemini") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".gemini", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".gemini") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".gemini", "skills") },
	},
	{
		Name:          "opencode",
		Label:         "OpenCode",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".config", "opencode") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".config", "opencode", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".opencode") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".opencode", "skills") },
	},
	{
		Name:          "copilot",
		Label:         "GitHub Copilot",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".copilot") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".copilot", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".github") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".github", "skills") },
	},
	{
		Name:          "cline",
		Label:         "Cline",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".cline") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".cline", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".cline") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".cline", "skills") },
	},
	{
		Name:          "roo",
		Label:         "Roo Code",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".roo") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".roo", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".roo") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".roo", "skills") },
	},
	{
		Name:          "trae",
		Label:         "Trae",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".trae") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".trae", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".trae") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".trae", "skills") },
	},
	{
		Name:          "kiro",
		Label:         "Kiro",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".kiro") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".kiro", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".kiro") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".kiro", "skills") },
	},
	{
		Name:          "qoder",
		Label:         "Qoder",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".qoder") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".qoder", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".qoder") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".qoder", "skills") },
	},
	{
		Name:          "openclaw",
		Label:         "OpenClaw",
		GlobalParent:  func(h string) string { return filepath.Join(h, ".openclaw") },
		GlobalSkills:  func(h string) string { return filepath.Join(h, ".openclaw", "skills") },
		ProjectParent: func(w string) string { return filepath.Join(w, ".openclaw") },
		ProjectSkills: func(w string) string { return filepath.Join(w, ".openclaw", "skills") },
	},
}

type agentTarget struct {
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	SkillsDir string `json:"skillsDir"`
	Detected  bool   `json:"detected,omitempty"`
}

func mergeAgentFlags(agentFlag, harnessFlag string) string {
	a := strings.TrimSpace(agentFlag)
	h := strings.TrimSpace(harnessFlag)
	if a == "" {
		return h
	}
	if h == "" {
		return a
	}
	if strings.EqualFold(a, "all") || strings.EqualFold(h, "all") {
		return "all"
	}
	return a + "," + h
}

func supportedAgentNames() string {
	names := make([]string, 0, len(supportedAgents))
	for _, a := range supportedAgents {
		names = append(names, a.Name)
	}
	return strings.Join(names, ", ")
}

// DiscoverAgents returns all known agents with whether their config directory exists.
func DiscoverAgents(homeDir, workDir string, project bool) []agentTarget {
	out := make([]agentTarget, 0, len(supportedAgents))
	for _, spec := range supportedAgents {
		parent := spec.GlobalParent(homeDir)
		skills := spec.GlobalSkills(homeDir)
		if project {
			parent = spec.ProjectParent(workDir)
			skills = spec.ProjectSkills(workDir)
		}
		detected := spec.Name == "agents"
		if st, err := os.Stat(parent); err == nil && st.IsDir() {
			detected = true
		}
		out = append(out, agentTarget{
			Name:      spec.Name,
			Label:     spec.Label,
			SkillsDir: skills,
			Detected:  detected,
		})
	}
	return out
}

// ResolveSkillTargets determines which agent skill directories to install into.
// Supports --dir (explicit), --agent (comma-separated list or "all"),
// and --project (workspace-local ./.* instead of ~/*).
func ResolveSkillTargets(homeDir, workDir, agentFlag, dirFlag string, project bool) ([]agentTarget, error) {
	if strings.TrimSpace(dirFlag) != "" {
		return []agentTarget{{Name: "custom", Label: "Custom directory", SkillsDir: dirFlag, Detected: true}}, nil
	}
	all := DiscoverAgents(homeDir, workDir, project)
	byName := make(map[string]agentTarget, len(all))
	for _, t := range all {
		byName[t.Name] = t
	}

	agentFlag = strings.TrimSpace(strings.ToLower(agentFlag))
	if agentFlag == "all" {
		return all, nil
	}
	if agentFlag != "" {
		out := []agentTarget{}
		seen := map[string]bool{}
		for _, part := range strings.Split(agentFlag, ",") {
			part = strings.TrimSpace(part)
			if part == "" || seen[part] {
				continue
			}
			t, ok := byName[part]
			if !ok {
				return nil, fmt.Errorf("unknown harness/agent %q (supported: %s, all)", part, supportedAgentNames())
			}
			seen[part] = true
			out = append(out, t)
		}
		if len(out) == 0 {
			return nil, errors.New("no valid agent specified")
		}
		return out, nil
	}

	out := []agentTarget{}
	for _, t := range all {
		if t.Detected {
			out = append(out, t)
		}
	}
	return out, nil
}

type installedPathInfo struct {
	Agent  string `json:"agent"`
	Path   string `json:"path"`
	Method string `json:"method"` // "canonical" | "symlink" | "copy"
}

// writeSkillToTargets writes the skill to targets.
// When copyMode is false and multiple targets include the canonical "agents" store (or multiple targets),
// it writes files once to the primary target and creates symlinks for secondary targets
// (falling back seamlessly to copy if OS symlink permissions are unavailable).
func writeSkillToTargets(folderName string, files []resourceFileDTO, manifest skillManifest, targets []agentTarget, copyMode bool) ([]installedPathInfo, error) {
	type decodedFile struct {
		rel  string
		data []byte
	}
	decoded := make([]decodedFile, 0, len(files))
	for _, f := range files {
		rel, err := ValidateSkillFilePath(f.Path)
		if err != nil {
			return nil, err
		}
		var raw []byte
		switch strings.ToLower(strings.TrimSpace(f.Encoding)) {
		case "", "utf8", "utf-8":
			raw = []byte(f.Content)
		case "base64":
			raw, err = base64.StdEncoding.DecodeString(f.Content)
			if err != nil {
				return nil, fmt.Errorf("decode base64 file %q: %w", rel, err)
			}
		default:
			return nil, fmt.Errorf("unsupported file encoding %q for %q", f.Encoding, rel)
		}
		decoded = append(decoded, decodedFile{rel: rel, data: raw})
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	writeMaterialized := func(destDir string) (string, error) {
		// If destDir was previously a symlink, remove the link before materializing a real directory.
		if fi, lerr := os.Lstat(destDir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(destDir); err != nil {
				return "", err
			}
		}
		if err := os.MkdirAll(destDir, 0o755); err != nil {
			return "", err
		}
		absDest, err := filepath.Abs(destDir)
		if err != nil {
			return "", err
		}
		for _, f := range decoded {
			outPath := filepath.Join(absDest, filepath.FromSlash(f.rel))
			absOut, err := filepath.Abs(outPath)
			if err != nil {
				return "", err
			}
			relCheck, err := filepath.Rel(absDest, absOut)
			if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
				return "", fmt.Errorf("file escapes skill directory: %q", f.rel)
			}
			// Refuse to write through any pre-existing symlink inside the skill directory.
			cur := absDest
			for _, seg := range strings.Split(filepath.ToSlash(relCheck), "/") {
				cur = filepath.Join(cur, seg)
				if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
					return "", fmt.Errorf("refusing to write through symlink inside skill directory: %q", f.rel)
				}
			}
			if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
				return "", err
			}
			if err := os.WriteFile(absOut, f.data, 0o644); err != nil {
				return "", err
			}
		}
		if err := os.WriteFile(filepath.Join(absDest, ".decrypthub-skill.json"), manifestBytes, 0o644); err != nil {
			return "", err
		}
		return absDest, nil
	}

	// Pick canonical primary index: prefer "agents" if present, else index 0.
	primaryIdx := 0
	for i, t := range targets {
		if t.Name == "agents" {
			primaryIdx = i
			break
		}
	}

	results := make([]installedPathInfo, len(targets))
	canonicalPath := ""
	if len(targets) > 0 {
		primaryDest := filepath.Join(targets[primaryIdx].SkillsDir, folderName)
		absPrimary, err := writeMaterialized(primaryDest)
		if err != nil {
			return nil, err
		}
		canonicalPath = absPrimary
		method := "canonical"
		if copyMode || len(targets) == 1 {
			method = "copy"
		}
		results[primaryIdx] = installedPathInfo{
			Agent:  targets[primaryIdx].Name,
			Path:   absPrimary,
			Method: method,
		}
	}

	for i, t := range targets {
		if i == primaryIdx {
			continue
		}
		destDir := filepath.Join(t.SkillsDir, folderName)
		if !copyMode && canonicalPath != "" {
			if absLink, ok := tryInstallSymlink(canonicalPath, destDir); ok {
				results[i] = installedPathInfo{
					Agent:  t.Name,
					Path:   absLink,
					Method: "symlink",
				}
				continue
			}
		}
		absDest, err := writeMaterialized(destDir)
		if err != nil {
			return nil, err
		}
		results[i] = installedPathInfo{
			Agent:  t.Name,
			Path:   absDest,
			Method: "copy",
		}
	}
	return results, nil
}

func tryInstallSymlink(targetPath, linkPath string) (string, bool) {
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return "", false
	}
	absLink, err := filepath.Abs(linkPath)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", false
	}
	if absLink == absTarget {
		return absLink, true
	}
	if fi, err := os.Lstat(absLink); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(absLink)
		} else {
			// Replace previous copy directory so the symlink cleanly takes over.
			if err := os.RemoveAll(absLink); err != nil {
				return "", false
			}
		}
	}
	if err := os.Symlink(absTarget, absLink); err != nil {
		return "", false
	}
	return absLink, true
}
