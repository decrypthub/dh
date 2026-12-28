package dhcli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const officialSkillSlug = "decrypthub-research"

type skillManifest struct {
	ID          string   `json:"id,omitempty"`
	Slug        string   `json:"slug"`
	Title       string   `json:"title"`
	Official    bool     `json:"official,omitempty"`
	Version     string   `json:"version,omitempty"`
	VersionID   string   `json:"versionId,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	Author      string   `json:"author,omitempty"`
	Host        string   `json:"host"`
	InstalledAt string   `json:"installedAt"`
	Files       []string `json:"files"`
}

type officialSkillVersionDTO struct {
	Slug       string `json:"slug"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	CLIVersion string `json:"cliVersion"`
	SkillURL   string `json:"skillUrl"`
}

type skillCheckItem struct {
	Agent            string `json:"agent"`
	Name             string `json:"name"`
	Path             string `json:"path"`
	ID               string `json:"id,omitempty"`
	Official         bool   `json:"official,omitempty"`
	Host             string `json:"host,omitempty"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	InstalledSHA256  string `json:"installedSha256,omitempty"`
	LatestVersion    string `json:"latestVersion,omitempty"`
	LatestVersionID  string `json:"latestVersionId,omitempty"`
	LatestSHA256     string `json:"latestSha256,omitempty"`
	HasUpdate        bool   `json:"hasUpdate"`
	UpdateCommand    string `json:"updateCommand,omitempty"`
	Error            string `json:"error,omitempty"`
}

type resourceDetailDTO struct {
	ID             string `json:"id"`
	Slug           string `json:"slug"`
	Kind           string `json:"kind"`
	Title          string `json:"title"`
	Summary        string `json:"summary"`
	Version        string `json:"version"`
	VersionID      string `json:"versionId"`
	ContentMD      string `json:"contentMd"`
	SourceURL      string `json:"sourceUrl"`
	InstallCommand string `json:"installCommand"`
	Author         struct {
		Handle   string `json:"handle"`
		Nickname string `json:"nickname"`
	} `json:"author"`
	Files []resourceFileDTO `json:"files"`
}

type resourceFileDTO struct {
	Path     string `json:"path"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

type installOpts struct {
	copyMode bool
	dryRun   bool
	saveLock bool
	yes      bool
	quiet    bool
	asJSON   bool
	workDir  string
}

var safeSkillNameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeSkillSlug(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = safeSkillNameRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if s == "" || s == "." || s == ".." {
		return "skill"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func computeFilesDigest(files []resourceFileDTO, fallbackMD string) string {
	if len(files) == 0 && strings.TrimSpace(fallbackMD) != "" {
		files = []resourceFileDTO{{Path: "SKILL.md", Encoding: "utf8", Content: fallbackMD}}
	}
	ordered := make([]resourceFileDTO, len(files))
	copy(ordered, files)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	h := sha256.New()
	for _, f := range ordered {
		clean, err := ValidateSkillFilePath(f.Path)
		if err != nil {
			clean = f.Path
		}
		_, _ = h.Write([]byte(clean + "\x00" + f.Encoding + "\x00" + f.Content + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

var windowsReservedNameRe = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)

// ValidateSkillFilePath enforces strict relative path safety inside a skill directory.
func ValidateSkillFilePath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.Contains(raw, "\\") || strings.Contains(raw, ":") {
		return "", fmt.Errorf("invalid skill file path: %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("absolute skill file path rejected: %q", raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("path traversal rejected: %q", raw)
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if windowsReservedNameRe.MatchString(seg) {
			return "", fmt.Errorf("reserved Windows filename rejected: %q", raw)
		}
	}
	return cleaned, nil
}

func (a *App) cmdSkill(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.printSkillHelp()
	}
	switch args[0] {
	case "install", "add":
		return a.cmdSkillInstall(ctx, args[1:])
	case "check", "outdated":
		return a.cmdSkillCheck(ctx, args[1:])
	case "update", "upgrade":
		return a.cmdSkillUpdate(ctx, args[1:])
	case "search":
		return a.cmdSkillSearch(ctx, args[1:])
	case "list", "ls":
		return a.cmdSkillList(ctx, args[1:])
	case "remove", "rm", "uninstall":
		return a.cmdSkillRemove(ctx, args[1:])
	case "agents", "harnesses":
		return a.cmdSkillAgents(ctx, args[1:])
	case "inspect", "info":
		return a.cmdSkillInspect(ctx, args[1:])
	case "audit":
		return a.cmdSkillAudit(ctx, args[1:])
	case "link":
		return a.cmdSkillLink(ctx, args[1:])
	case "sync":
		return a.cmdSkillSync(ctx, args[1:])
	case "doctor":
		return a.cmdSkillDoctor(ctx, args[1:])
	case "-h", "--help", "help":
		return a.printSkillHelp()
	default:
		return fmt.Errorf("unknown skill subcommand %q (expected install, check, update, search, list, remove, agents, inspect, audit, link, sync, doctor)", args[0])
	}
}

func (a *App) printSkillHelp() error {
	fmt.Fprintln(a.Out, `Usage: dh skill <command> [flags]

Commands:
  install <slug>[@ver]   Install a community Skill (canonical .agents/skills + symlinks by default)
  install --official     Install or update the official decrypthub-research Skill
  check                  Check all installed DecryptHub Skills for newer versions
  update [name|--all]    Update outdated DecryptHub Skills (official and community)
  inspect <slug>[@ver]   Preview files, metadata, and security audit before installing
  audit                  Run static security audit on all locally installed Skills
  agents [--all]         List detected AI agent directories (14 mainstream agents supported)
  link <local-dir>       Symlink a local Skill directory into agents for live development
  sync [--frozen]        Install all Skills declared in ./decrypthub-skills.json
  doctor                 Diagnose broken symlinks, version drift, and available updates
  search <query>         Search public Skills on DecryptHub
  list [--check]         List installed Skills (pass --check to detect available updates)
  remove <name>          Remove an installed Skill from target agent directories

Common Install Flags:
  --agent, --harness <list|all>
                         Target specific harnesses and skip interactive prompt
                         (agents,claude,codex,cursor,windsurf,gemini,opencode,copilot,cline,roo,trae,kiro,qoder,openclaw)
  --project              Target current workspace (./.agents/skills, ./.claude/skills, ...)
  --copy                 Copy files into every harness instead of symlinking to .agents/skills
  --dry-run              Preview install plan and security audit without writing files
  --save                 Record installed Skill in ./decrypthub-skills.json lockfile
  --yes, -y              Skip interactive prompts and confirm even if security audit reports high-risk findings`)
	return nil
}

func readExistingManifest(targets []agentTarget, folderName string) (skillManifest, bool) {
	for _, t := range targets {
		raw, err := os.ReadFile(filepath.Join(t.SkillsDir, folderName, ".decrypthub-skill.json"))
		if err != nil {
			continue
		}
		var m skillManifest
		if json.Unmarshal(raw, &m) == nil {
			return m, true
		}
	}
	return skillManifest{}, false
}

func fetchOfficialSkillVersion(ctx context.Context, host string) (officialSkillVersionDTO, error) {
	client := NewClient(host, "")
	var meta officialSkillVersionDTO
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/skill/version", nil, &meta, false); err == nil && (meta.Version != "" || meta.SHA256 != "") {
		return meta, nil
	}
	body, err := client.FetchBytes(ctx, "/open/v1/skill.md")
	if err != nil {
		return officialSkillVersionDTO{}, err
	}
	return officialSkillVersionDTO{
		Slug:     officialSkillSlug,
		Version:  Version,
		SHA256:   sha256Hex(body),
		SkillURL: NormalizeHost(host) + "/open/v1/skill.md",
	}, nil
}

func (a *App) fetchResourceDetail(ctx context.Context, host, slugOrID, versionID string) (resourceDetailDTO, error) {
	token, _, _, authErr := ResolveAuthFor(host, a.AccountFlag)
	if authErr != nil {
		return resourceDetailDTO{}, authErr
	}
	client := NewClient(host, token)

	q := ""
	if strings.TrimSpace(versionID) != "" {
		q = "?version=" + url.QueryEscape(strings.TrimSpace(versionID))
	}
	escID := url.PathEscape(strings.TrimSpace(slugOrID))

	var detail resourceDetailDTO
	var err error
	if token != "" {
		_, err = client.DoJSON(ctx, http.MethodGet, "/open/v1/resources/"+escID+q, nil, &detail, true)
	}
	if token == "" || err != nil {
		var pubErr error
		_, pubErr = client.DoJSON(ctx, http.MethodGet, "/api/resources/"+escID+q, nil, &detail, false)
		if pubErr != nil {
			if err != nil {
				return resourceDetailDTO{}, err
			}
			return resourceDetailDTO{}, pubErr
		}
	}
	return detail, nil
}

func (a *App) cmdSkillInstall(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{
		"--host": true, "--version": true, "--agent": true, "--harness": true, "--dir": true, "--name": true,
	})
	fs := flag.NewFlagSet("skill install", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, versionFlag, agentFlag, harnessFlag, dirFlag, nameFlag string
	var official, project, copyMode, dryRun, saveLock, yesFlag, quiet, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&versionFlag, "version", "", "Specific version or version ID")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s) or 'all' (skips interactive picker)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Install directly into a custom skills parent directory")
	fs.StringVar(&nameFlag, "name", "", "Override installed skill folder name")
	fs.BoolVar(&official, "official", false, "Install the official decrypthub-research Skill")
	fs.BoolVar(&project, "project", false, "Install into current project (./.agents/skills, ./.claude/skills, etc.)")
	fs.BoolVar(&copyMode, "copy", false, "Copy files into every agent instead of symlinking to canonical .agents/skills")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview install plan and security audit without writing files")
	fs.BoolVar(&saveLock, "save", false, "Record installed skill in ./decrypthub-skills.json")
	fs.BoolVar(&yesFlag, "yes", false, "Skip interactive prompts and proceed even on high-risk security audit findings")
	fs.BoolVar(&yesFlag, "y", false, "Alias for --yes")
	fs.BoolVar(&quiet, "quiet", false, "Suppress verbose output")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	host := ResolveHost(hostFlag)
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}

	pos := fs.Args()
	isOfficial := official || (len(pos) == 1 && (pos[0] == "official" || pos[0] == officialSkillSlug))
	var slugOrID, resolvedVerID, skillLabel string
	if isOfficial {
		skillLabel = officialSkillSlug + " (official)"
	} else {
		if len(pos) == 0 {
			// Convenience: if decrypthub-skills.json exists in cwd, guide user to `dh skill sync`.
			if _, serr := os.Stat(filepath.Join(workDir, projectLockFilename)); serr == nil {
				return errors.New("missing skill slug (found decrypthub-skills.json — run `dh skill sync` to install project skills, or pass `--official`)")
			}
			return errors.New("missing skill slug or ID (or pass --official to install the official DecryptHub Skill)")
		}
		var verSpec string
		slugOrID, verSpec = parseSkillSpec(pos[0])
		if versionFlag == "" {
			versionFlag = verSpec
		}
		resolvedVerID, err = a.resolveVersionSpec(ctx, host, slugOrID, versionFlag)
		if err != nil {
			return err
		}
		skillLabel = slugOrID
		if strings.TrimSpace(versionFlag) != "" {
			skillLabel += "@" + strings.TrimSpace(versionFlag)
		}
	}

	targetFlag := mergeAgentFlags(agentFlag, harnessFlag)
	shouldPrompt := targetFlag == "" &&
		strings.TrimSpace(dirFlag) == "" &&
		!yesFlag &&
		!asJSON &&
		!quiet &&
		a.isInteractiveTerminal()

	var targets []agentTarget
	if shouldPrompt {
		targets, err = a.selectSkillTargetsInteractive(homeDir, workDir, project, skillLabel)
		if err != nil {
			return err
		}
	} else {
		targets, err = ResolveSkillTargets(homeDir, workDir, targetFlag, dirFlag, project)
		if err != nil {
			return err
		}
	}

	opts := installOpts{
		copyMode: copyMode,
		dryRun:   dryRun,
		saveLock: saveLock,
		yes:      yesFlag,
		quiet:    quiet,
		asJSON:   asJSON,
		workDir:  workDir,
	}

	if isOfficial {
		return a.installOfficialSkill(ctx, host, targets, opts)
	}
	return a.installCommunitySkill(ctx, host, slugOrID, resolvedVerID, nameFlag, targets, opts)
}

func (a *App) installOfficialSkill(ctx context.Context, host string, targets []agentTarget, opts installOpts) error {
	prev, hadPrev := readExistingManifest(targets, officialSkillSlug)

	client := NewClient(host, "")
	body, err := client.FetchBytes(ctx, "/open/v1/skill.md")
	if err != nil {
		return fmt.Errorf("download official skill.md failed: %w", err)
	}
	digest := sha256Hex(body)
	remoteVer := Version
	if meta, err := fetchOfficialSkillVersion(ctx, host); err == nil && meta.Version != "" {
		remoteVer = meta.Version
	}

	status := "installed"
	if hadPrev {
		if prev.Version == remoteVer && (prev.SHA256 == "" || prev.SHA256 == digest) {
			status = "up-to-date"
		} else {
			status = "updated"
		}
	}

	if opts.dryRun {
		planned := make([]string, 0, len(targets))
		for _, t := range targets {
			planned = append(planned, filepath.Join(t.SkillsDir, officialSkillSlug))
		}
		if opts.asJSON {
			return writeJSON(a.Out, map[string]any{
				"ok": true, "dryRun": true, "official": true, "slug": officialSkillSlug,
				"status": status, "latestVersion": remoteVer, "sha256": digest, "paths": planned,
			})
		}
		fmt.Fprintf(a.Out, "[dry-run] Would install official skill %q (%s) to:\n", officialSkillSlug, remoteVer)
		for _, p := range planned {
			fmt.Fprintf(a.Out, "  - %s\n", p)
		}
		return nil
	}

	files := []resourceFileDTO{{Path: "SKILL.md", Encoding: "utf8", Content: string(body)}}
	manifest := skillManifest{
		Slug:        officialSkillSlug,
		Title:       "DecryptHub CLI & Open Platform",
		Official:    true,
		Version:     remoteVer,
		SHA256:      digest,
		Host:        host,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files:       []string{"SKILL.md"},
	}
	installed, err := writeSkillToTargets(officialSkillSlug, files, manifest, targets, opts.copyMode)
	if err != nil {
		return err
	}
	if opts.saveLock && opts.workDir != "" {
		if err := saveProjectLockEntry(opts.workDir, ProjectLockEntry{
			Slug: officialSkillSlug, Official: true, Version: remoteVer, SHA256: digest, Host: host,
		}); err != nil {
			return err
		}
	}
	paths := make([]string, 0, len(installed))
	for _, it := range installed {
		paths = append(paths, it.Path)
	}
	if opts.asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":               true,
			"official":         true,
			"slug":             officialSkillSlug,
			"status":           status,
			"previousVersion":  prev.Version,
			"installedVersion": remoteVer,
			"latestVersion":    remoteVer,
			"hasUpdate":        false,
			"sha256":           digest,
			"paths":            paths,
			"targets":          installed,
		})
	}
	if !opts.quiet {
		switch status {
		case "updated":
			fmt.Fprintf(a.Out, "✓ Updated official skill %q (%s -> %s, latest):\n", officialSkillSlug, fallbackVer(prev.Version), remoteVer)
		case "up-to-date":
			fmt.Fprintf(a.Out, "✓ Official skill %q is already on the latest version (%s):\n", officialSkillSlug, remoteVer)
		default:
			fmt.Fprintf(a.Out, "✓ Installed official skill %q (%s, latest):\n", officialSkillSlug, remoteVer)
		}
		for _, it := range installed {
			fmt.Fprintf(a.Out, "  - [%s · %s] %s\n", it.Agent, it.Method, it.Path)
		}
	}
	return nil
}

func (a *App) installCommunitySkill(ctx context.Context, host, slugOrID, versionID, nameOverride string, targets []agentTarget, opts installOpts) error {
	detail, err := a.fetchResourceDetail(ctx, host, slugOrID, versionID)
	if err != nil {
		return err
	}

	if !strings.EqualFold(detail.Kind, "SKILL") {
		if detail.InstallCommand != "" {
			return fmt.Errorf("resource %q is kind %s (not SKILL). Install command:\n  %s", detail.Title, detail.Kind, detail.InstallCommand)
		}
		if detail.SourceURL != "" {
			return fmt.Errorf("resource %q is kind %s (not SKILL). Source URL:\n  %s", detail.Title, detail.Kind, detail.SourceURL)
		}
		return fmt.Errorf("resource %q is kind %s, only SKILL packages can be installed with `dh skill install`", detail.Title, detail.Kind)
	}

	files := detail.Files
	if len(files) == 0 && strings.TrimSpace(detail.ContentMD) != "" {
		files = []resourceFileDTO{{Path: "SKILL.md", Encoding: "utf8", Content: detail.ContentMD}}
	}
	if len(files) == 0 {
		return fmt.Errorf("skill %q contains no files", detail.Title)
	}

	folderName := nameOverride
	if strings.TrimSpace(folderName) == "" {
		if strings.TrimSpace(detail.Slug) != "" {
			folderName = detail.Slug
		} else {
			folderName = detail.ID
		}
	}
	folderName = sanitizeSkillSlug(folderName)

	fileNames := make([]string, 0, len(files))
	for _, f := range files {
		clean, verr := ValidateSkillFilePath(f.Path)
		if verr != nil {
			return verr
		}
		fileNames = append(fileNames, clean)
	}
	sort.Strings(fileNames)
	digest := computeFilesDigest(files, detail.ContentMD)

	auditReport := AuditSkillFiles(files)

	if opts.dryRun {
		planned := make([]string, 0, len(targets))
		for _, t := range targets {
			planned = append(planned, filepath.Join(t.SkillsDir, folderName))
		}
		if opts.asJSON {
			return writeJSON(a.Out, map[string]any{
				"ok": true, "dryRun": true, "id": detail.ID, "slug": folderName,
				"title": detail.Title, "version": detail.Version, "sha256": digest,
				"files": filePathsFrom(fileNames), "paths": planned, "audit": auditReport,
			})
		}
		fmt.Fprintf(a.Out, "[dry-run] Would install %q (%s, %d files) to:\n", detail.Title, detail.Version, len(fileNames))
		for _, p := range planned {
			fmt.Fprintf(a.Out, "  - %s\n", p)
		}
		printAuditSummary(a.Out, auditReport)
		return nil
	}

	// Block silent installation if static security audit detected HIGH-severity patterns unless --yes is passed.
	if auditReport.HighCount > 0 && !opts.yes {
		if !opts.quiet {
			printAuditSummary(a.Err, auditReport)
		}
		return fmt.Errorf("security audit found %d high-risk finding(s) in %q; review with `dh skill inspect %s` or pass `--yes` to proceed", auditReport.HighCount, detail.Title, slugOrID)
	}

	prev, hadPrev := readExistingManifest(targets, folderName)

	latestVer := detail.Version
	hasUpdate := false
	if strings.TrimSpace(versionID) != "" {
		if latestDetail, lerr := a.fetchResourceDetail(ctx, host, detail.ID, ""); lerr == nil && latestDetail.Version != "" {
			latestVer = latestDetail.Version
			hasUpdate = latestDetail.VersionID != detail.VersionID && latestDetail.Version != detail.Version
		}
	}

	status := "installed"
	if hadPrev {
		if prev.Version == detail.Version && (prev.VersionID == "" || prev.VersionID == detail.VersionID) {
			status = "up-to-date"
		} else {
			status = "updated"
		}
	}

	manifest := skillManifest{
		ID:          detail.ID,
		Slug:        folderName,
		Title:       detail.Title,
		Version:     detail.Version,
		VersionID:   detail.VersionID,
		SHA256:      digest,
		Author:      detail.Author.Handle,
		Host:        host,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files:       fileNames,
	}
	installed, err := writeSkillToTargets(folderName, files, manifest, targets, opts.copyMode)
	if err != nil {
		return err
	}
	if opts.saveLock && opts.workDir != "" {
		if err := saveProjectLockEntry(opts.workDir, ProjectLockEntry{
			Slug: folderName, ID: detail.ID, Version: detail.Version, VersionID: detail.VersionID, SHA256: digest, Host: host,
		}); err != nil {
			return err
		}
	}

	paths := make([]string, 0, len(installed))
	for _, it := range installed {
		paths = append(paths, it.Path)
	}
	if opts.asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":               true,
			"id":               detail.ID,
			"slug":             folderName,
			"title":            detail.Title,
			"status":           status,
			"previousVersion":  prev.Version,
			"installedVersion": detail.Version,
			"latestVersion":    latestVer,
			"hasUpdate":        hasUpdate,
			"sha256":           digest,
			"files":            fileNames,
			"paths":            paths,
			"targets":          installed,
			"audit":            auditReport,
		})
	}
	if !opts.quiet {
		verNote := detail.Version + ", latest"
		if hasUpdate {
			verNote = fmt.Sprintf("%s; newer version %s available", detail.Version, latestVer)
		}
		switch status {
		case "updated":
			fmt.Fprintf(a.Out, "✓ Updated skill %q (%s -> %s, %d files):\n", detail.Title, fallbackVer(prev.Version), verNote, len(fileNames))
		case "up-to-date":
			fmt.Fprintf(a.Out, "✓ Skill %q is already on %s (%d files):\n", detail.Title, verNote, len(fileNames))
		default:
			fmt.Fprintf(a.Out, "✓ Installed skill %q (%s, %d files):\n", detail.Title, verNote, len(fileNames))
		}
		for _, it := range installed {
			fmt.Fprintf(a.Out, "  - [%s · %s] %s\n", it.Agent, it.Method, it.Path)
		}
		if auditReport.MediumCount > 0 || auditReport.HighCount > 0 {
			printAuditSummary(a.Out, auditReport)
		}
	}
	return nil
}

func filePathsFrom(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func fallbackVer(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return v
}

func (a *App) checkInstalledSkills(ctx context.Context, hostOverride string, targets []agentTarget) []skillCheckItem {
	type remoteRes struct {
		latestVer   string
		latestVerID string
		latestSHA   string
		err         error
	}
	cache := map[string]remoteRes{}
	items := []skillCheckItem{}

	for _, t := range targets {
		entries, err := os.ReadDir(t.SkillsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			dir := filepath.Join(t.SkillsDir, e.Name())
			st, serr := os.Stat(dir)
			if serr != nil || !st.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, ".decrypthub-skill.json"))
			if err != nil {
				continue
			}
			var m skillManifest
			if json.Unmarshal(raw, &m) != nil {
				continue
			}
			trustedHost := ResolveHost(hostOverride)
			host := trustedHost
			if strings.TrimSpace(m.Host) != "" && !strings.EqualFold(NormalizeHost(m.Host), trustedHost) {
				// Do not silently contact an untrusted host recorded in a local manifest.
				itemHost := NormalizeHost(m.Host)
				if strings.TrimSpace(hostOverride) == "" {
					items = append(items, skillCheckItem{
						Agent:            t.Name,
						Name:             e.Name(),
						Path:             dir,
						ID:               m.ID,
						Official:         m.Official,
						Host:             itemHost,
						InstalledVersion: m.Version,
						Error:            fmt.Sprintf("manifest host %s does not match active host %s (pass --host explicitly to check)", itemHost, trustedHost),
					})
					continue
				}
			}
			installedSHA := m.SHA256
			if m.Official && installedSHA == "" {
				if localBody, rerr := os.ReadFile(filepath.Join(dir, "SKILL.md")); rerr == nil {
					installedSHA = sha256Hex(localBody)
				}
			}

			item := skillCheckItem{
				Agent:            t.Name,
				Name:             e.Name(),
				Path:             dir,
				ID:               m.ID,
				Official:         m.Official,
				Host:             host,
				InstalledVersion: m.Version,
				InstalledSHA256:  installedSHA,
			}

			if m.Official {
				cacheKey := "official:" + host
				res, ok := cache[cacheKey]
				if !ok {
					meta, ferr := fetchOfficialSkillVersion(ctx, host)
					res = remoteRes{latestVer: meta.Version, latestSHA: meta.SHA256, err: ferr}
					cache[cacheKey] = res
				}
				if res.err != nil {
					item.Error = res.err.Error()
				} else {
					item.LatestVersion = res.latestVer
					item.LatestSHA256 = res.latestSHA
					verChanged := res.latestVer != "" && m.Version != res.latestVer
					shaChanged := res.latestSHA != "" && installedSHA != "" && installedSHA != res.latestSHA
					item.HasUpdate = verChanged || shaChanged
					if item.HasUpdate {
						item.UpdateCommand = "dh skill update --official"
					}
				}
			} else if m.ID != "" || m.Slug != "" {
				lookupID := m.ID
				if lookupID == "" {
					lookupID = m.Slug
				}
				cacheKey := "res:" + host + ":" + lookupID
				res, ok := cache[cacheKey]
				if !ok {
					detail, ferr := a.fetchResourceDetail(ctx, host, lookupID, "")
					res = remoteRes{latestVer: detail.Version, latestVerID: detail.VersionID, err: ferr}
					cache[cacheKey] = res
				}
				if res.err != nil {
					item.Error = res.err.Error()
				} else {
					item.LatestVersion = res.latestVer
					item.LatestVersionID = res.latestVerID
					verChanged := res.latestVer != "" && m.Version != res.latestVer
					idChanged := res.latestVerID != "" && m.VersionID != "" && m.VersionID != res.latestVerID
					item.HasUpdate = verChanged || idChanged
					if item.HasUpdate {
						item.UpdateCommand = "dh skill update " + e.Name()
					}
				}
			}
			items = append(items, item)
		}
	}
	return items
}

func (a *App) cmdSkillCheck(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill check", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, agentFlag, harnessFlag, dirFlag string
	var project, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&project, "project", false, "Check project-local skill directories")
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

	items := a.checkInstalledSkills(ctx, hostFlag, targets)
	updates := 0
	for _, it := range items {
		if it.HasUpdate {
			updates++
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"checked":          len(items),
			"updatesAvailable": updates,
			"items":            items,
		})
	}
	if len(items) == 0 {
		fmt.Fprintln(a.Out, "No DecryptHub-managed skills found. Run `dh skill install --official` to install the official skill.")
		return nil
	}
	for _, it := range items {
		if it.Error != "" {
			fmt.Fprintf(a.Out, "[%-8s] %-26s  check failed: %s\n", it.Agent, it.Name, it.Error)
			continue
		}
		if it.HasUpdate {
			fmt.Fprintf(a.Out, "[%-8s] %-26s  UPDATE AVAILABLE: %s -> %s\n", it.Agent, it.Name, fallbackVer(it.InstalledVersion), fallbackVer(it.LatestVersion))
		} else {
			fmt.Fprintf(a.Out, "[%-8s] %-26s  up to date (%s)\n", it.Agent, it.Name, fallbackVer(it.InstalledVersion))
		}
	}
	if updates > 0 {
		fmt.Fprintf(a.Out, "\n%d skill update(s) available. Run `dh skill update --all` to update.\n", updates)
	} else {
		fmt.Fprintln(a.Out, "\n✓ All installed DecryptHub skills are up to date.")
	}
	return nil
}

func (a *App) cmdSkillUpdate(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, agentFlag, harnessFlag, dirFlag string
	var official, allFlag, project, copyMode, yesFlag, force, quiet, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&official, "official", false, "Update the official decrypthub-research Skill")
	fs.BoolVar(&allFlag, "all", false, "Update all outdated DecryptHub Skills (default when no name is given)")
	fs.BoolVar(&project, "project", false, "Update project-local skill directories")
	fs.BoolVar(&copyMode, "copy", false, "Copy files instead of symlinking")
	fs.BoolVar(&yesFlag, "yes", false, "Proceed without blocking on high-risk audit findings")
	fs.BoolVar(&yesFlag, "y", false, "Alias for --yes")
	fs.BoolVar(&force, "force", false, "Reinstall even if already on the latest version")
	fs.BoolVar(&quiet, "quiet", false, "Suppress verbose output")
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

	targetName := ""
	if fs.NArg() > 0 {
		targetName = strings.TrimSpace(fs.Arg(0))
	}
	if official || targetName == "official" || targetName == officialSkillSlug {
		return a.installOfficialSkill(ctx, ResolveHost(hostFlag), targets, installOpts{
			copyMode: copyMode,
			quiet:    quiet,
			asJSON:   asJSON,
		})
	}
	if targetName == "" {
		allFlag = true
	}

	items := a.checkInstalledSkills(ctx, hostFlag, targets)
	type updateResult struct {
		Name             string `json:"name"`
		Official         bool   `json:"official,omitempty"`
		PreviousVersion  string `json:"previousVersion,omitempty"`
		InstalledVersion string `json:"installedVersion,omitempty"`
		Updated          bool   `json:"updated"`
	}
	results := []updateResult{}
	processed := map[string]bool{}
	matchedAny := false

	for _, it := range items {
		if !allFlag && it.Name != targetName && it.ID != targetName {
			continue
		}
		matchedAny = true
		if processed[it.Name] {
			continue
		}
		processed[it.Name] = true
		if it.Error != "" {
			return fmt.Errorf("check %q failed: %s", it.Name, it.Error)
		}
		if !it.HasUpdate && !force {
			results = append(results, updateResult{
				Name:             it.Name,
				Official:         it.Official,
				PreviousVersion:  it.InstalledVersion,
				InstalledVersion: it.InstalledVersion,
				Updated:          false,
			})
			continue
		}
		host := it.Host
		if strings.TrimSpace(hostFlag) != "" {
			host = NormalizeHost(hostFlag)
		}
		if it.Official {
			if err := a.installOfficialSkill(ctx, host, targets, installOpts{copyMode: copyMode, quiet: true}); err != nil {
				return err
			}
		} else {
			lookup := it.ID
			if lookup == "" {
				lookup = it.Name
			}
			if err := a.installCommunitySkill(ctx, host, lookup, "", it.Name, targets, installOpts{copyMode: copyMode, yes: yesFlag, quiet: true}); err != nil {
				return err
			}
		}
		results = append(results, updateResult{
			Name:             it.Name,
			Official:         it.Official,
			PreviousVersion:  it.InstalledVersion,
			InstalledVersion: it.LatestVersion,
			Updated:          true,
		})
	}

	if !matchedAny && targetName != "" {
		return fmt.Errorf("skill %q is not installed locally (install it with `dh skill install %s`)", targetName, targetName)
	}
	if len(results) == 0 {
		if asJSON {
			return writeJSON(a.Out, map[string]any{"ok": true, "updated": 0, "results": results})
		}
		if !quiet {
			fmt.Fprintln(a.Out, "No DecryptHub-managed skills found to update.")
		}
		return nil
	}

	updatedCount := 0
	for _, r := range results {
		if r.Updated {
			updatedCount++
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":      true,
			"updated": updatedCount,
			"results": results,
		})
	}
	if !quiet {
		for _, r := range results {
			if r.Updated {
				fmt.Fprintf(a.Out, "✓ Updated %s (%s -> %s)\n", r.Name, fallbackVer(r.PreviousVersion), fallbackVer(r.InstalledVersion))
			} else {
				fmt.Fprintf(a.Out, "· %s is already up to date (%s)\n", r.Name, fallbackVer(r.InstalledVersion))
			}
		}
	}
	return nil
}

func (a *App) cmdSkillSearch(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--limit": true})
	fs := flag.NewFlagSet("skill search", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var limit int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.IntVar(&limit, "limit", 10, "Max results")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	host := ResolveHost(hostFlag)
	token, _, _, authErr := ResolveAuthFor(host, a.AccountFlag)
	if authErr != nil {
		return authErr
	}
	client := NewClient(host, token)

	params := url.Values{}
	params.Set("kind", "SKILL")
	if query != "" {
		params.Set("q", query)
	}
	if limit > 0 {
		params.Set("size", strconv.Itoa(limit))
	}

	var resp struct {
		Items []struct {
			ID      string `json:"id"`
			Slug    string `json:"slug"`
			Title   string `json:"title"`
			Summary string `json:"summary"`
			Version string `json:"version"`
			Author  struct {
				Handle string `json:"handle"`
			} `json:"author"`
		} `json:"items"`
	}
	var err error
	if token != "" {
		_, err = client.DoJSON(ctx, http.MethodGet, "/open/v1/resources?"+params.Encode(), nil, &resp, true)
	}
	if token == "" || err != nil {
		_, err = client.DoJSON(ctx, http.MethodGet, "/api/resources?"+params.Encode(), nil, &resp, false)
	}
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, resp)
	}
	if len(resp.Items) == 0 {
		fmt.Fprintln(a.Out, "No skills found.")
		return nil
	}
	for _, item := range resp.Items {
		slug := item.Slug
		if slug == "" {
			slug = item.ID
		}
		fmt.Fprintf(a.Out, "%-28s  %-10s  %s (@%s)\n", slug, item.Version, item.Title, item.Author.Handle)
		if item.Summary != "" {
			fmt.Fprintf(a.Out, "  %s\n", truncateText(item.Summary, 90))
		}
	}
	fmt.Fprintln(a.Out, "\nInspect or install with: dh skill inspect <slug> | dh skill install <slug>")
	return nil
}

func (a *App) cmdSkillList(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, agentFlag, harnessFlag, dirFlag string
	var project, checkUpdates, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&project, "project", false, "Inspect project-local skill directories")
	fs.BoolVar(&checkUpdates, "check", false, "Check remote server for newer skill versions")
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

	checkMap := map[string]skillCheckItem{}
	if checkUpdates {
		for _, ci := range a.checkInstalledSkills(ctx, hostFlag, targets) {
			checkMap[ci.Path] = ci
		}
	}

	type listedSkill struct {
		Agent         string `json:"agent"`
		Name          string `json:"name"`
		Path          string `json:"path"`
		Linked        bool   `json:"linked,omitempty"`
		Managed       bool   `json:"managed"`
		Official      bool   `json:"official,omitempty"`
		Version       string `json:"version,omitempty"`
		LatestVersion string `json:"latestVersion,omitempty"`
		HasUpdate     bool   `json:"hasUpdate,omitempty"`
		Title         string `json:"title,omitempty"`
	}
	items := []listedSkill{}
	for _, t := range targets {
		entries, err := os.ReadDir(t.SkillsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			dir := filepath.Join(t.SkillsDir, e.Name())
			lfi, lerr := os.Lstat(dir)
			if lerr != nil {
				continue
			}
			isLink := lfi.Mode()&os.ModeSymlink != 0
			st, serr := os.Stat(dir)
			if serr != nil || !st.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
				continue
			}
			item := listedSkill{Agent: t.Name, Name: e.Name(), Path: dir, Linked: isLink}
			if raw, err := os.ReadFile(filepath.Join(dir, ".decrypthub-skill.json")); err == nil {
				var m skillManifest
				if json.Unmarshal(raw, &m) == nil {
					item.Managed = true
					item.Official = m.Official
					item.Version = m.Version
					item.Title = m.Title
				}
			}
			if ci, ok := checkMap[dir]; ok {
				item.LatestVersion = ci.LatestVersion
				item.HasUpdate = ci.HasUpdate
			}
			items = append(items, item)
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{"items": items})
	}
	if len(items) == 0 {
		fmt.Fprintln(a.Out, "No skills installed in detected agent directories.")
		return nil
	}
	for _, it := range items {
		tag := "local"
		if it.Official {
			tag = "official " + it.Version
		} else if it.Managed {
			tag = "decrypthub " + it.Version
		}
		if it.Linked {
			tag += ", symlink"
		}
		if it.HasUpdate {
			tag += " -> " + it.LatestVersion + " available"
		}
		fmt.Fprintf(a.Out, "[%-8s] %-26s (%s)  %s\n", it.Agent, it.Name, tag, it.Path)
	}
	return nil
}

func (a *App) cmdSkillRemove(_ context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--agent": true, "--harness": true, "--dir": true})
	fs := flag.NewFlagSet("skill remove", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var agentFlag, harnessFlag, dirFlag string
	var project, asJSON bool
	fs.StringVar(&agentFlag, "agent", "", "Target harness/agent(s)")
	fs.StringVar(&harnessFlag, "harness", "", "Alias for --agent")
	fs.StringVar(&dirFlag, "dir", "", "Custom skills directory")
	fs.BoolVar(&project, "project", false, "Remove from project-local skill directories")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("missing skill name to remove")
	}
	name := strings.TrimSpace(fs.Arg(0))
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return fmt.Errorf("invalid skill name %q", name)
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
	removed := []string{}
	for _, t := range targets {
		dir := filepath.Join(t.SkillsDir, name)
		fi, lerr := os.Lstat(dir)
		if lerr != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(dir); err != nil {
				return err
			}
			removed = append(removed, dir)
		} else if fi.IsDir() {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			removed = append(removed, dir)
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{"ok": true, "removed": removed})
	}
	if len(removed) == 0 {
		fmt.Fprintf(a.Out, "Skill %q was not found in target directories.\n", name)
		return nil
	}
	for _, p := range removed {
		fmt.Fprintf(a.Out, "✓ Removed %s\n", p)
	}
	return nil
}
