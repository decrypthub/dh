package dhcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const projectLockFilename = "decrypthub-skills.json"

type ProjectLockFile struct {
	SchemaVersion int                `json:"schemaVersion"`
	Skills        []ProjectLockEntry `json:"skills"`
}

type ProjectLockEntry struct {
	Slug      string `json:"slug"`
	ID        string `json:"id,omitempty"`
	Official  bool   `json:"official,omitempty"`
	Version   string `json:"version,omitempty"`
	VersionID string `json:"versionId,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Host      string `json:"host,omitempty"`
}

func loadProjectLock(workDir string) (*ProjectLockFile, error) {
	p := filepath.Join(workDir, projectLockFilename)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &ProjectLockFile{SchemaVersion: 1, Skills: []ProjectLockEntry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var lf ProjectLockFile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", projectLockFilename, err)
	}
	if lf.SchemaVersion == 0 {
		lf.SchemaVersion = 1
	}
	return &lf, nil
}

func saveProjectLockEntry(workDir string, entry ProjectLockEntry) error {
	lf, err := loadProjectLock(workDir)
	if err != nil {
		return err
	}
	replaced := false
	for i, existing := range lf.Skills {
		if existing.Slug == entry.Slug || (entry.ID != "" && existing.ID == entry.ID) {
			lf.Skills[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		lf.Skills = append(lf.Skills, entry)
	}
	sort.Slice(lf.Skills, func(i, j int) bool { return lf.Skills[i].Slug < lf.Skills[j].Slug })
	raw, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(filepath.Join(workDir, projectLockFilename), raw, 0o644)
}

// parseSkillSpec splits "my-skill@1.2.0" into ("my-skill", "1.2.0").
func parseSkillSpec(raw string) (slugOrID, versionSpec string) {
	raw = strings.TrimSpace(raw)
	if idx := strings.LastIndex(raw, "@"); idx > 0 && idx < len(raw)-1 {
		return raw[:idx], raw[idx+1:]
	}
	return raw, ""
}

func (a *App) resolveVersionSpec(ctx context.Context, host, slugOrID, versionSpec string) (string, error) {
	versionSpec = strings.TrimSpace(versionSpec)
	if versionSpec == "" || strings.EqualFold(versionSpec, "latest") {
		return "", nil
	}
	client := NewClient(host, "")
	var versions []struct {
		ID        string `json:"id"`
		Version   string `json:"version"`
		Published bool   `json:"published"`
	}
	_, err := client.DoJSON(ctx, http.MethodGet, "/api/resources/"+url.PathEscape(slugOrID)+"/versions", nil, &versions, false)
	if err != nil {
		// Fall back to treating versionSpec directly as a versionId if versions endpoint is unavailable.
		return versionSpec, nil
	}
	for _, v := range versions {
		if v.ID == versionSpec || strings.EqualFold(v.Version, versionSpec) || strings.EqualFold("v"+v.Version, versionSpec) {
			return v.ID, nil
		}
	}
	available := make([]string, 0, len(versions))
	for _, v := range versions {
		available = append(available, v.Version)
	}
	return "", fmt.Errorf("version %q not found for %q (available: %s)", versionSpec, slugOrID, strings.Join(available, ", "))
}

// ── dh skill agents ────────────────────────────────────────────────────────

func (a *App) cmdSkillAgents(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("skill agents", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var project, allFlag, asJSON bool
	fs.BoolVar(&project, "project", false, "Inspect project-local agent directories")
	fs.BoolVar(&allFlag, "all", false, "Show all supported agents, including undetected ones")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	discovered := DiscoverAgents(homeDir, workDir, project)
	type agentInfo struct {
		Name       string `json:"name"`
		Label      string `json:"label"`
		SkillsDir  string `json:"skillsDir"`
		Detected   bool   `json:"detected"`
		SkillCount int    `json:"skillCount"`
	}
	items := []agentInfo{}
	for _, ag := range discovered {
		if !allFlag && !ag.Detected {
			continue
		}
		count := 0
		if entries, rerr := os.ReadDir(ag.SkillsDir); rerr == nil {
			for _, e := range entries {
				if _, serr := os.Stat(filepath.Join(ag.SkillsDir, e.Name(), "SKILL.md")); serr == nil {
					count++
				}
			}
		}
		items = append(items, agentInfo{
			Name:       ag.Name,
			Label:      ag.Label,
			SkillsDir:  ag.SkillsDir,
			Detected:   ag.Detected,
			SkillCount: count,
		})
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{"project": project, "agents": items})
	}
	scope := "global"
	if project {
		scope = "project"
	}
	fmt.Fprintf(a.Out, "Supported AI Agents (%s):\n", scope)
	for _, it := range items {
		mark := "·"
		if it.Detected {
			mark = "✓"
		}
		fmt.Fprintf(a.Out, " %s %-10s  (%2d skills)  %s\n", mark, it.Name, it.SkillCount, it.SkillsDir)
	}
	if !allFlag {
		fmt.Fprintln(a.Out, "\nPass `--all` to see all 14 supported AI agent targets.")
	}
	return nil
}

// ── dh skill inspect ───────────────────────────────────────────────────────

func (a *App) cmdSkillInspect(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--version": true})
	fs := flag.NewFlagSet("skill inspect", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, versionFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&versionFlag, "version", "", "Version or version ID")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh skill inspect <slug-or-id>[@version] [--json]")
	}
	slugOrID, verSpec := parseSkillSpec(fs.Arg(0))
	if versionFlag == "" {
		versionFlag = verSpec
	}
	host := ResolveHost(hostFlag)
	resolvedVerID, err := a.resolveVersionSpec(ctx, host, slugOrID, versionFlag)
	if err != nil {
		return err
	}
	detail, err := a.fetchResourceDetail(ctx, host, slugOrID, resolvedVerID)
	if err != nil {
		return err
	}
	files := detail.Files
	if len(files) == 0 && strings.TrimSpace(detail.ContentMD) != "" {
		files = []resourceFileDTO{{Path: "SKILL.md", Encoding: "utf8", Content: detail.ContentMD}}
	}
	report := AuditSkillFiles(files)
	filePaths := make([]string, 0, len(files))
	for _, f := range files {
		filePaths = append(filePaths, f.Path)
	}
	sort.Strings(filePaths)

	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"id":        detail.ID,
			"slug":      detail.Slug,
			"kind":      detail.Kind,
			"title":     detail.Title,
			"summary":   detail.Summary,
			"version":   detail.Version,
			"versionId": detail.VersionID,
			"author":    detail.Author,
			"files":     filePaths,
			"audit":     report,
		})
	}
	fmt.Fprintf(a.Out, "%s (%s · v%s)\n", detail.Title, detail.Kind, detail.Version)
	fmt.Fprintf(a.Out, "  Author:  @%s\n", detail.Author.Handle)
	if detail.Summary != "" {
		fmt.Fprintf(a.Out, "  Summary: %s\n", detail.Summary)
	}
	fmt.Fprintf(a.Out, "  Files (%d):\n", len(filePaths))
	for _, fp := range filePaths {
		fmt.Fprintf(a.Out, "    - %s\n", fp)
	}
	printAuditSummary(a.Out, report)
	return nil
}

func printAuditSummary(w interface{ Write([]byte) (int, error) }, rep AuditReport) {
	if rep.HighCount == 0 && rep.MediumCount == 0 {
		fmt.Fprintln(w, "  Security audit: ✓ No risks detected")
		return
	}
	fmt.Fprintf(w, "  Security audit: %d high, %d medium finding(s)\n", rep.HighCount, rep.MediumCount)
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "    [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Rule, f.File, f.Detail)
	}
}

// ── dh skill audit ─────────────────────────────────────────────────────────

func (a *App) cmdSkillAudit(_ context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill audit", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var agentFlag, harnessFlag, dirFlag string
	var project, asJSON bool
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&project, "project", false, "Audit project-local skill directories")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	targets, err := ResolveSkillTargets(homeDir, workDir, mergeAgentFlags(agentFlag, harnessFlag), dirFlag, project)
	if err != nil {
		return err
	}

	type skillAuditItem struct {
		Agent  string      `json:"agent"`
		Name   string      `json:"name"`
		Path   string      `json:"path"`
		Report AuditReport `json:"report"`
	}
	items := []skillAuditItem{}
	seenReal := map[string]bool{}
	totalHigh, totalMed := 0, 0
	for _, t := range targets {
		entries, err := os.ReadDir(t.SkillsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			dir := filepath.Join(t.SkillsDir, e.Name())
			realDir, err := filepath.EvalSymlinks(dir)
			if err != nil {
				continue
			}
			st, err := os.Stat(realDir)
			if err != nil || !st.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(realDir, "SKILL.md")); err != nil {
				continue
			}
			if seenReal[realDir] {
				continue
			}
			seenReal[realDir] = true
			rep, err := AuditSkillDir(realDir)
			if err != nil {
				continue
			}
			totalHigh += rep.HighCount
			totalMed += rep.MediumCount
			items = append(items, skillAuditItem{Agent: t.Name, Name: e.Name(), Path: dir, Report: rep})
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"audited":     len(items),
			"highCount":   totalHigh,
			"mediumCount": totalMed,
			"items":       items,
		})
	}
	if len(items) == 0 {
		fmt.Fprintln(a.Out, "No installed skills found to audit.")
		return nil
	}
	for _, it := range items {
		if it.Report.HighCount == 0 && it.Report.MediumCount == 0 {
			fmt.Fprintf(a.Out, "✓ %-26s  clean (%s)\n", it.Name, it.Path)
			continue
		}
		fmt.Fprintf(a.Out, "! %-26s  %d high, %d medium (%s)\n", it.Name, it.Report.HighCount, it.Report.MediumCount, it.Path)
		for _, f := range it.Report.Findings {
			fmt.Fprintf(a.Out, "    [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Rule, f.File, f.Detail)
		}
	}
	return nil
}

// ── dh skill link ──────────────────────────────────────────────────────────

func (a *App) cmdSkillLink(_ context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--agent": true, "--harness": true, "--dir": true, "--name": true})
	fs := flag.NewFlagSet("skill link", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var agentFlag, harnessFlag, dirFlag, nameFlag string
	var project, asJSON bool
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.StringVar(&nameFlag, "name", "", "Override linked skill folder name")
	fs.BoolVar(&project, "project", false, "Link into project-local skill directories")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh skill link <local-dir> [--name <slug>] [--agent ...] [--project]")
	}
	srcDir, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	st, err := os.Stat(srcDir)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("local skill directory not found: %s", srcDir)
	}
	if _, err := os.Stat(filepath.Join(srcDir, "SKILL.md")); err != nil {
		return fmt.Errorf("missing SKILL.md in %s", srcDir)
	}
	folderName := nameFlag
	if strings.TrimSpace(folderName) == "" {
		folderName = filepath.Base(srcDir)
	}
	folderName = sanitizeSkillSlug(folderName)

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	targets, err := ResolveSkillTargets(homeDir, workDir, mergeAgentFlags(agentFlag, harnessFlag), dirFlag, project)
	if err != nil {
		return err
	}

	linked := make([]installedPathInfo, 0, len(targets))
	for _, t := range targets {
		dest := filepath.Join(t.SkillsDir, folderName)
		absLink, ok := tryInstallSymlink(srcDir, dest)
		if !ok {
			return fmt.Errorf("failed to create symlink %s -> %s (on Windows, enable Developer Mode or run in an elevated shell)", dest, srcDir)
		}
		linked = append(linked, installedPathInfo{Agent: t.Name, Path: absLink, Method: "symlink"})
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":     true,
			"source": srcDir,
			"slug":   folderName,
			"links":  linked,
		})
	}
	fmt.Fprintf(a.Out, "✓ Linked local skill %q -> %s:\n", folderName, srcDir)
	for _, l := range linked {
		fmt.Fprintf(a.Out, "  - [%s] %s\n", l.Agent, l.Path)
	}
	return nil
}

// ── dh skill sync ──────────────────────────────────────────────────────────

func (a *App) cmdSkillSync(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill sync", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, agentFlag, harnessFlag, dirFlag string
	var frozen, copyMode, yesFlag, globalMode, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Override DecryptHub host URL")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&frozen, "frozen", false, "Verify sha256 checksums strictly against decrypthub-skills.json")
	fs.BoolVar(&copyMode, "copy", false, "Copy files instead of symlinking")
	fs.BoolVar(&yesFlag, "yes", false, "Allow installing skills with audit findings without blocking")
	fs.BoolVar(&yesFlag, "y", false, "Alias for --yes")
	fs.BoolVar(&globalMode, "global", false, "Install lockfile skills globally instead of into project directories")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	lf, err := loadProjectLock(workDir)
	if err != nil {
		return err
	}
	if len(lf.Skills) == 0 {
		if asJSON {
			return writeJSON(a.Out, map[string]any{"ok": true, "synced": 0, "skills": []any{}})
		}
		fmt.Fprintf(a.Out, "No skills declared in %s. Add one with `dh skill install <slug> --project --save`.\n", projectLockFilename)
		return nil
	}
	targets, err := ResolveSkillTargets(homeDir, workDir, mergeAgentFlags(agentFlag, harnessFlag), dirFlag, !globalMode)
	if err != nil {
		return err
	}

	trustedHost := ResolveHost(hostFlag)
	synced := make([]map[string]any, 0, len(lf.Skills))
	for _, entry := range lf.Skills {
		if strings.TrimSpace(hostFlag) == "" && strings.TrimSpace(entry.Host) != "" && !strings.EqualFold(NormalizeHost(entry.Host), trustedHost) {
			return fmt.Errorf("refusing to contact untrusted host %q declared in %s for skill %q (active host is %s; pass --host explicitly to override)", entry.Host, projectLockFilename, entry.Slug, trustedHost)
		}
		host := trustedHost
		if entry.Official {
			if err := a.installOfficialSkill(ctx, host, targets, installOpts{
				copyMode: copyMode,
				quiet:    true,
			}); err != nil {
				return err
			}
			synced = append(synced, map[string]any{"slug": entry.Slug, "official": true, "ok": true})
			continue
		}
		lookup := entry.ID
		if lookup == "" {
			lookup = entry.Slug
		}
		ver := entry.VersionID
		if ver == "" {
			ver = entry.Version
		}
		if frozen && entry.SHA256 != "" {
			detail, derr := a.fetchResourceDetail(ctx, host, lookup, ver)
			if derr != nil {
				return derr
			}
			actualSHA := computeFilesDigest(detail.Files, detail.ContentMD)
			if actualSHA != entry.SHA256 {
				return fmt.Errorf("frozen integrity mismatch for %q: lockfile sha256=%s, remote=%s", entry.Slug, entry.SHA256, actualSHA)
			}
		}
		if err := a.installCommunitySkill(ctx, host, lookup, ver, entry.Slug, targets, installOpts{
			copyMode: copyMode,
			yes:      yesFlag,
			quiet:    true,
		}); err != nil {
			return err
		}
		synced = append(synced, map[string]any{"slug": entry.Slug, "version": entry.Version, "ok": true})
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{"ok": true, "synced": len(synced), "frozen": frozen, "skills": synced})
	}
	fmt.Fprintf(a.Out, "✓ Synced %d skill(s) from %s\n", len(synced), projectLockFilename)
	return nil
}

// ── dh skill doctor ────────────────────────────────────────────────────────

func (a *App) cmdSkillDoctor(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill doctor", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, agentFlag, harnessFlag, dirFlag string
	var project, offline, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&project, "project", false, "Check project-local skill directories")
	fs.BoolVar(&offline, "offline", false, "Skip remote update checks")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	targets, err := ResolveSkillTargets(homeDir, workDir, mergeAgentFlags(agentFlag, harnessFlag), dirFlag, project)
	if err != nil {
		return err
	}

	type doctorIssue struct {
		Severity string `json:"severity"` // "error" | "warn"
		Code     string `json:"code"`
		Agent    string `json:"agent,omitempty"`
		Skill    string `json:"skill,omitempty"`
		Path     string `json:"path,omitempty"`
		Message  string `json:"message"`
		Fix      string `json:"fix,omitempty"`
	}
	issues := []doctorIssue{}
	versionsBySkill := map[string]map[string]bool{}

	for _, t := range targets {
		entries, err := os.ReadDir(t.SkillsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(t.SkillsDir, e.Name())
			fi, lerr := os.Lstat(p)
			if lerr != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				if _, serr := os.Stat(p); serr != nil {
					issues = append(issues, doctorIssue{
						Severity: "error",
						Code:     "broken-symlink",
						Agent:    t.Name,
						Skill:    e.Name(),
						Path:     p,
						Message:  "Symlink target does not exist",
						Fix:      "dh skill remove " + e.Name() + " --agent " + t.Name,
					})
					continue
				}
			} else if !fi.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(p, "SKILL.md")); err != nil {
				issues = append(issues, doctorIssue{
					Severity: "warn",
					Code:     "missing-skill-md",
					Agent:    t.Name,
					Skill:    e.Name(),
					Path:     p,
					Message:  "Directory is missing SKILL.md",
				})
				continue
			}
			if raw, err := os.ReadFile(filepath.Join(p, ".decrypthub-skill.json")); err == nil {
				var m skillManifest
				if json.Unmarshal(raw, &m) == nil && m.Version != "" {
					if versionsBySkill[e.Name()] == nil {
						versionsBySkill[e.Name()] = map[string]bool{}
					}
					versionsBySkill[e.Name()][m.Version] = true
				}
			}
		}
	}

	for name, vers := range versionsBySkill {
		if len(vers) > 1 {
			list := make([]string, 0, len(vers))
			for v := range vers {
				list = append(list, v)
			}
			sort.Strings(list)
			issues = append(issues, doctorIssue{
				Severity: "warn",
				Code:     "version-drift",
				Skill:    name,
				Message:  fmt.Sprintf("Different versions installed across agents: %s", strings.Join(list, ", ")),
				Fix:      "dh skill update " + name,
			})
		}
	}

	if !offline {
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		checked := a.checkInstalledSkills(checkCtx, hostFlag, targets)
		seenOutdated := map[string]bool{}
		for _, ci := range checked {
			if ci.HasUpdate && !seenOutdated[ci.Name] {
				seenOutdated[ci.Name] = true
				issues = append(issues, doctorIssue{
					Severity: "warn",
					Code:     "update-available",
					Skill:    ci.Name,
					Message:  fmt.Sprintf("Newer version available: %s -> %s", fallbackVer(ci.InstalledVersion), fallbackVer(ci.LatestVersion)),
					Fix:      ci.UpdateCommand,
				})
			}
		}
	}

	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"healthy": len(issues) == 0,
			"issues":  issues,
		})
	}
	if len(issues) == 0 {
		fmt.Fprintln(a.Out, "✓ Skill doctor found no issues across detected agent directories.")
		return nil
	}
	for _, iss := range issues {
		fmt.Fprintf(a.Out, "[%s] %s (%s): %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Skill, iss.Message)
		if iss.Fix != "" {
			fmt.Fprintf(a.Out, "  Fix: %s\n", iss.Fix)
		}
	}
	return nil
}
