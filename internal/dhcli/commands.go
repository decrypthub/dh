package dhcli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"
)

type App struct {
	In               io.Reader
	Out              io.Writer
	Err              io.Writer
	AccountFlag      string
	InteractiveCheck func() bool
	PromptTargets    func(all []agentTarget, project bool, skillLabel string) ([]agentTarget, error)
}

func NewApp() *App {
	return &App{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
}

func extractAccountFlag(args []string) (account string, rest []string, err error) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if arg == "--account" || arg == "-a" {
			if i+1 >= len(args) {
				return "", nil, errors.New("flag --account requires a handle value")
			}
			account = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(arg, "--account=") {
			account = strings.TrimPrefix(arg, "--account=")
			continue
		}
		if strings.HasPrefix(arg, "-a=") {
			account = strings.TrimPrefix(arg, "-a=")
			continue
		}
		rest = append(rest, arg)
	}
	return account, rest, nil
}

func (a *App) Run(ctx context.Context, args []string) error {
	account, cleanArgs, err := extractAccountFlag(args)
	if err != nil {
		return err
	}
	a.AccountFlag = account
	args = cleanArgs
	if len(args) == 0 {
		return a.printRootHelp()
	}
	switch args[0] {
	case "auth":
		return a.cmdAuth(ctx, args[1:])
	case "skill", "skills":
		return a.cmdSkill(ctx, args[1:])
	case "me":
		return a.cmdMe(ctx, args[1:])
	case "search":
		return a.cmdSearch(ctx, args[1:])
	case "categories":
		return a.cmdSimpleOpenGet(ctx, "/open/v1/categories", args[1:])
	case "tags":
		return a.cmdSimpleOpenGet(ctx, "/open/v1/tags", args[1:])
	case "article", "articles":
		return a.cmdArticle(ctx, args[1:])
	case "post", "posts", "moment", "moments":
		return a.cmdPost(ctx, args[1:])
	case "resource", "resources":
		return a.cmdResource(ctx, args[1:])
	case "collection", "collections":
		return a.cmdCollection(ctx, args[1:])
	case "upload", "uploads":
		return a.cmdUpload(ctx, args[1:])
	case "update", "upgrade":
		return a.cmdUpdate(ctx, args[1:])
	case "version", "-v", "--version":
		return a.cmdVersion(args[1:])
	case "-h", "--help", "help":
		return a.printRootHelp()
	default:
		return fmt.Errorf("unknown command %q (run `dh --help`)", args[0])
	}
}

func (a *App) printRootHelp() error {
	fmt.Fprintf(a.Out, `dh %s — DecryptHub CLI (cross-agent authentication, research, publishing & skill installer)

Usage: dh <command> [subcommand] [flags]

Core Commands:
  auth          Sign in, list, switch accounts, check status, or log out
  skill         Search, install, list, or remove AI Skills (official & community)
  me            Show current account and granted API scopes
  search        Search published articles
  article       List, read, create, or update articles
  post          List or read public moments and comments (read-only)
  resource      List, inspect, or publish resources (SKILL / MCP / TOOL / PROMPT)
  collection    List, create, edit, delete, or organize personal collections
  upload        Upload local images (JPEG / PNG / WebP / GIF, max 5MB) and get CDN URLs
  categories    List community categories
  tags          List community tags
  update        Self-update dh to the latest release
  version       Print CLI version

Global Flags:
  --account, -a <handle>   Temporarily run command as a specific logged-in account

Quick Start:
  dh auth login                   # Sign in once in browser (shared by all local agents)
  dh auth list                    # List all logged-in accounts on this machine
  dh auth switch <handle>         # Switch active account without re-logging in
  dh auth login --device          # Headless / SSH login with device code
  dh skill install --official     # Install official DecryptHub skill into local agents
  dh skill install <slug-or-id>   # Install a community skill from DecryptHub
`, Version)
	return nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// sanitizeTerminalText strips ASCII control characters and ANSI escape sequences
// (CSI, OSC, and simple 2-byte ESC sequences) from untrusted remote strings before
// printing them to a terminal.
func sanitizeTerminalText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == 0x1b {
			if i+1 >= len(runes) {
				break
			}
			next := runes[i+1]
			switch next {
			case '[': // CSI: ESC [ params/intermediates final(@..~)
				i += 2
				for i < len(runes) && !(runes[i] >= '@' && runes[i] <= '~') {
					i++
				}
			case ']': // OSC: ESC ] ... (BEL or ST)
				i += 2
				for i < len(runes) {
					if runes[i] == 0x07 {
						break
					}
					if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
						i++
						break
					}
					i++
				}
			default: // Simple 2-byte ESC sequence
				i++
			}
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.Join(strings.Fields(b.String()), " ")
	if maxRunes <= 0 {
		return cleaned
	}
	outRunes := []rune(cleaned)
	if len(outRunes) <= maxRunes {
		return cleaned
	}
	return string(outRunes[:maxRunes-1]) + "…"
}

func truncateText(s string, maxRunes int) string {
	return sanitizeTerminalText(s, maxRunes)
}

// reorderFlags moves flags before positional arguments so Go's stdlib flag.FlagSet
// accepts flags in any position (e.g. `dh article get my-slug --json`).
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	pos := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, arg)
	}
	return append(flags, pos...)
}

func (a *App) authedClient(hostFlag string) *Client {
	host := ResolveHost(hostFlag)
	token, _, _, err := ResolveAuthFor(host, a.AccountFlag)
	c := NewClient(host, token)
	c.resolveErr = err
	return c
}

func (a *App) cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, map[string]string{
			"version": Version,
			"os":      runtime.GOOS,
			"arch":    runtime.GOARCH,
		})
	}
	fmt.Fprintf(a.Out, "dh %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
	return nil
}

func (a *App) cmdMe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("me", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/me", nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var me struct {
		User struct {
			Handle   string `json:"handle"`
			Nickname string `json:"nickname"`
		} `json:"user"`
		Key struct {
			Name   string   `json:"name"`
			Prefix string   `json:"prefix"`
			Scopes []string `json:"scopes"`
		} `json:"key"`
	}
	_ = json.Unmarshal(raw, &me)
	fmt.Fprintf(a.Out, "%s (@%s)\nKey:    %s (%s)\nScopes: %s\n", me.User.Nickname, me.User.Handle, me.Key.Name, me.Key.Prefix, strings.Join(me.Key.Scopes, ", "))
	return nil
}

func (a *App) cmdSimpleOpenGet(ctx context.Context, endpoint string, args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, endpoint, nil, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdSearch(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--limit": true})
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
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
	q := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if q == "" {
		return errors.New("usage: dh search <query> [--limit N] [--json]")
	}
	params := url.Values{}
	params.Set("q", q)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/search?"+params.Encode(), nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var resp struct {
		Items []struct {
			Slug    string `json:"slug"`
			Title   string `json:"title"`
			Excerpt string `json:"excerpt"`
			URL     string `json:"url"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &resp)
	if len(resp.Items) == 0 {
		fmt.Fprintln(a.Out, "No articles found.")
		return nil
	}
	for _, it := range resp.Items {
		fmt.Fprintf(a.Out, "- %s  [%s]\n", it.Title, it.Slug)
		if it.Excerpt != "" {
			fmt.Fprintf(a.Out, "  %s\n", truncateText(it.Excerpt, 100))
		}
	}
	return nil
}

// ── Articles ───────────────────────────────────────────────────────────────

func (a *App) cmdArticle(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(a.Out, "Usage: dh article <list|get|mine|create|update|publish> [flags]")
		return nil
	}
	switch args[0] {
	case "list":
		return a.cmdArticleList(ctx, args[1:])
	case "get":
		return a.cmdArticleGet(ctx, args[1:])
	case "mine":
		return a.cmdArticleMine(ctx, args[1:])
	case "create":
		return a.cmdArticleCreate(ctx, args[1:])
	case "update":
		return a.cmdArticleUpdate(ctx, args[1:])
	case "publish":
		return a.cmdArticlePublish(ctx, args[1:])
	default:
		return fmt.Errorf("unknown article subcommand %q", args[0])
	}
}

func (a *App) cmdArticleList(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--q": true, "--category": true, "--tag": true, "--limit": true})
	fs := flag.NewFlagSet("article list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, q, category, tag string
	var limit int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&q, "q", "", "Search query")
	fs.StringVar(&category, "category", "", "Category slug")
	fs.StringVar(&tag, "tag", "", "Tag slug")
	fs.IntVar(&limit, "limit", 10, "Max results")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	params := url.Values{}
	if q != "" {
		params.Set("q", q)
	}
	if category != "" {
		params.Set("category", category)
	}
	if tag != "" {
		params.Set("tag", tag)
	}
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/articles?"+params.Encode(), nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var resp struct {
		Items []struct {
			Slug  string `json:"slug"`
			Title string `json:"title"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &resp)
	for _, it := range resp.Items {
		fmt.Fprintf(a.Out, "- %s  [%s]\n", it.Title, it.Slug)
	}
	return nil
}

func (a *App) cmdArticleGet(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true})
	fs := flag.NewFlagSet("article get", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var own, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.BoolVar(&own, "mine", false, "Fetch own article by ID (includes drafts)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh article get <slug-or-id> [--mine] [--json]")
	}
	id := url.PathEscape(fs.Arg(0))
	endpoint := "/open/v1/articles/" + id
	if own {
		endpoint = "/open/v1/me/articles/" + id
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, endpoint, nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var art struct {
		Title     string `json:"title"`
		ContentMD string `json:"contentMd"`
		URL       string `json:"url"`
	}
	_ = json.Unmarshal(raw, &art)
	fmt.Fprintf(a.Out, "# %s\n\n%s\n", art.Title, art.ContentMD)
	return nil
}

func (a *App) cmdArticleMine(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--limit": true})
	fs := flag.NewFlagSet("article mine", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var limit int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.IntVar(&limit, "limit", 20, "Max results")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, fmt.Sprintf("/open/v1/me/articles?limit=%d", limit), nil, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdArticleCreate(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{
		"--host": true, "--title": true, "--file": true, "--content": true,
		"--status": true, "--visibility": true, "--category": true, "--tags": true,
		"--cover": true, "--source": true,
	})
	fs := flag.NewFlagSet("article create", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, title, filePath, content, status, visibility, category, tags, cover, source string
	var noUploadImages, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&title, "title", "", "Article title (required)")
	fs.StringVar(&filePath, "file", "", "Markdown file path")
	fs.StringVar(&content, "content", "", "Inline Markdown content")
	fs.StringVar(&status, "status", "DRAFT", "DRAFT or PUBLISHED")
	fs.StringVar(&visibility, "visibility", "PRIVATE", "PRIVATE, FOLLOWERS, or PUBLIC")
	fs.StringVar(&category, "category", "", "Category slug")
	fs.StringVar(&tags, "tags", "", "Comma-separated tag names")
	fs.StringVar(&cover, "cover", "", "Cover URL or local image path")
	fs.StringVar(&source, "source", "AI_ASSISTED", "HUMAN, AI_ASSISTED, or AI_GENERATED")
	fs.BoolVar(&noUploadImages, "no-upload-images", false, "Do not auto-upload local images in markdown or --cover")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if strings.TrimSpace(title) == "" {
		return errors.New("--title is required")
	}
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}
		content = string(b)
	}
	if strings.TrimSpace(content) == "" {
		return errors.New("--file or --content is required")
	}
	client := a.authedClient(hostFlag)
	if !noUploadImages {
		baseDir := baseDirForMarkdown(filePath)
		uploadCache := map[string]string{}
		var err error
		content, err = a.rewriteMarkdownLocalImages(ctx, client, content, baseDir, uploadCache)
		if err != nil {
			return err
		}
		if cover != "" {
			cover, err = a.resolveCoverImage(ctx, client, cover, baseDir, true, uploadCache)
			if err != nil {
				return err
			}
		}
	}
	payload := map[string]any{
		"title":          title,
		"contentMd":      content,
		"status":         strings.ToUpper(status),
		"visibility":     strings.ToUpper(visibility),
		"creationSource": strings.ToUpper(source),
	}
	if category != "" {
		payload["categorySlug"] = category
	}
	if tags != "" {
		payload["tagNames"] = parseCSVScopes(tags)
	}
	if cover != "" {
		payload["coverUrl"] = cover
	}
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodPost, "/open/v1/articles", payload, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdArticleUpdate(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{
		"--host": true, "--title": true, "--file": true, "--content": true,
		"--status": true, "--visibility": true, "--category": true, "--tags": true,
		"--cover": true, "--source": true, "--summary": true,
	})
	fs := flag.NewFlagSet("article update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, title, filePath, content, status, visibility, category, tags, cover, source, summary string
	var noUploadImages, direct, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&title, "title", "", "New title")
	fs.StringVar(&filePath, "file", "", "Markdown file path")
	fs.StringVar(&content, "content", "", "Inline Markdown content")
	fs.StringVar(&status, "status", "", "PUBLISHED (omit when editing an already-published article; published articles cannot revert to DRAFT)")
	fs.StringVar(&visibility, "visibility", "", "PUBLIC, FOLLOWERS, or PRIVATE (omit when editing an already-public article)")
	fs.StringVar(&category, "category", "", "Category slug")
	fs.StringVar(&tags, "tags", "", "Comma-separated tag names")
	fs.StringVar(&cover, "cover", "", "Cover URL or local image path")
	fs.StringVar(&source, "source", "", "HUMAN, AI_ASSISTED, or AI_GENERATED")
	fs.StringVar(&summary, "summary", "", "Short change summary shown in the web diff review bar")
	fs.BoolVar(&direct, "direct", false, "Apply directly to a published article instead of staging a pending review diff")
	fs.BoolVar(&noUploadImages, "no-upload-images", false, "Do not auto-upload local images in markdown or --cover")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh article update <articleID> [flags]")
	}
	client := a.authedClient(hostFlag)
	baseDir := baseDirForMarkdown(filePath)
	uploadCache := map[string]string{}
	payload := map[string]any{}
	if title != "" {
		payload["title"] = title
	}
	hasContent := false
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}
		content = string(b)
		hasContent = true
	} else if content != "" {
		hasContent = true
	}
	if hasContent {
		if !noUploadImages {
			var err error
			content, err = a.rewriteMarkdownLocalImages(ctx, client, content, baseDir, uploadCache)
			if err != nil {
				return err
			}
		}
		payload["contentMd"] = content
	}
	if status != "" {
		payload["status"] = strings.ToUpper(status)
	}
	if visibility != "" {
		payload["visibility"] = strings.ToUpper(visibility)
	}
	if category != "" {
		payload["categorySlug"] = category
	}
	if tags != "" {
		payload["tagNames"] = parseCSVScopes(tags)
	}
	if cover != "" {
		if !noUploadImages {
			var err error
			cover, err = a.resolveCoverImage(ctx, client, cover, baseDir, true, uploadCache)
			if err != nil {
				return err
			}
		}
		payload["coverUrl"] = cover
	}
	if source != "" {
		payload["creationSource"] = strings.ToUpper(source)
	}
	if summary != "" {
		payload["changeSummary"] = summary
	}
	if direct {
		payload["applyMode"] = "DIRECT"
	}
	if len(payload) == 0 {
		return errors.New("no fields specified to update")
	}
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodPatch, "/open/v1/me/articles/"+url.PathEscape(fs.Arg(0)), payload, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdArticlePublish(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--visibility": true})
	fs := flag.NewFlagSet("article publish", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, visibility string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&visibility, "visibility", "PUBLIC", "PUBLIC, FOLLOWERS, or PRIVATE")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh article publish <articleID> [--visibility PUBLIC|FOLLOWERS|PRIVATE] [--json]")
	}
	payload := map[string]any{
		"status":     "PUBLISHED",
		"visibility": strings.ToUpper(visibility),
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodPatch, "/open/v1/me/articles/"+url.PathEscape(fs.Arg(0)), payload, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

// ── Resources ──────────────────────────────────────────────────────────────

func (a *App) cmdResource(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(a.Out, "Usage: dh resource <list|get|mine|publish> [flags]")
		return nil
	}
	switch args[0] {
	case "list":
		return a.cmdResourceList(ctx, args[1:])
	case "get":
		return a.cmdResourceGet(ctx, args[1:])
	case "mine":
		return a.cmdResourceMine(ctx, args[1:])
	case "publish":
		return a.cmdResourcePublish(ctx, args[1:])
	default:
		return fmt.Errorf("unknown resource subcommand %q", args[0])
	}
}

func (a *App) cmdResourceList(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--kind": true, "--q": true, "--limit": true})
	fs := flag.NewFlagSet("resource list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, kind, q string
	var limit int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&kind, "kind", "", "SKILL, MCP, TOOL, or PROMPT")
	fs.StringVar(&q, "q", "", "Search query")
	fs.IntVar(&limit, "limit", 10, "Max results")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	params := url.Values{}
	if kind != "" {
		params.Set("kind", strings.ToUpper(kind))
	}
	if q != "" {
		params.Set("q", q)
	}
	if limit > 0 {
		params.Set("size", strconv.Itoa(limit))
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/resources?"+params.Encode(), nil, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdResourceGet(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--version": true})
	fs := flag.NewFlagSet("resource get", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, version string
	var own, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&version, "version", "", "Version ID")
	fs.BoolVar(&own, "mine", false, "Fetch own resource (includes drafts)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh resource get <id-or-slug> [--version ID] [--mine] [--json]")
	}
	endpoint := "/open/v1/resources/" + url.PathEscape(fs.Arg(0))
	if own {
		endpoint = "/open/v1/me/resources/" + url.PathEscape(fs.Arg(0))
	}
	if version != "" {
		endpoint += "?version=" + url.QueryEscape(version)
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, endpoint, nil, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

func (a *App) cmdResourceMine(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("resource mine", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/me/resources", nil, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

// PackResourceDir scans a directory into DecryptHub resource file entries while skipping
// sensitive/noisy directories (.git, node_modules, .env, .DS_Store, credentials).
func PackResourceDir(dir string) ([]resourceFileDTO, error) {
	const (
		maxFiles = 200
		maxBytes = 8 << 20
	)
	files := []resourceFileDTO{}
	totalBytes := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if p != dir && (name == ".git" || name == "node_modules" || name == ".venv" || name == "__pycache__" || name == ".idea" || name == ".vscode") {
				return filepath.SkipDir
			}
			return nil
		}
		lowerName := strings.ToLower(name)
		if name == ".DS_Store" || name == ".env" || strings.HasPrefix(name, ".env.") ||
			name == ".decrypthub-skill.json" || name == "credentials.json" ||
			name == ".npmrc" || name == ".netrc" || name == ".git-credentials" ||
			name == "id_rsa" || name == "id_ed25519" ||
			strings.HasSuffix(lowerName, ".pem") || strings.HasSuffix(lowerName, ".key") ||
			strings.HasSuffix(lowerName, ".p12") || strings.HasSuffix(lowerName, ".pfx") {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if len(files) >= maxFiles {
			return fmt.Errorf("too many files (max %d)", maxFiles)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		totalBytes += len(data)
		if totalBytes > maxBytes {
			return fmt.Errorf("total package size exceeds 8MB limit")
		}
		if utf8.Valid(data) && !bytes.ContainsRune(data, 0) {
			files = append(files, resourceFileDTO{Path: rel, Encoding: "utf8", Content: string(data)})
		} else {
			files = append(files, resourceFileDTO{Path: rel, Encoding: "base64", Content: base64.StdEncoding.EncodeToString(data)})
		}
		return nil
	})
	return files, err
}

func (a *App) cmdResourcePublish(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{
		"--host": true, "--title": true, "--summary": true, "--kind": true,
		"--version": true, "--status": true, "--visibility": true, "--license": true,
		"--source-url": true, "--install-cmd": true, "--id": true,
	})
	fs := flag.NewFlagSet("resource publish", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, title, summary, kind, version, status, visibility, license, sourceURL, installCmd, updateID string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&title, "title", "", "Resource title (required)")
	fs.StringVar(&summary, "summary", "", "Short summary")
	fs.StringVar(&kind, "kind", "SKILL", "SKILL, MCP, TOOL, or PROMPT")
	fs.StringVar(&version, "version", "1.0.0", "Semver/version string")
	fs.StringVar(&status, "status", "DRAFT", "DRAFT or PUBLISHED")
	fs.StringVar(&visibility, "visibility", "PRIVATE", "PRIVATE, FOLLOWERS, or PUBLIC")
	fs.StringVar(&license, "license", "", "License (optional for SKILL)")
	fs.StringVar(&sourceURL, "source-url", "", "Source URL (for MCP/TOOL)")
	fs.StringVar(&installCmd, "install-cmd", "", "Install command (for MCP/TOOL)")
	fs.StringVar(&updateID, "id", "", "Existing resource ID to update (PATCH instead of POST)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if strings.TrimSpace(title) == "" {
		return errors.New("--title is required")
	}
	kind = strings.ToUpper(strings.TrimSpace(kind))
	files := []resourceFileDTO{}
	if kind == "SKILL" || kind == "PROMPT" {
		if fs.NArg() == 0 {
			return errors.New("usage: dh resource publish <dir> --title ... [--version 1.0.0] [--kind SKILL]")
		}
		var err error
		files, err = PackResourceDir(fs.Arg(0))
		if err != nil {
			return err
		}
	}
	payload := map[string]any{
		"kind":       kind,
		"title":      title,
		"summary":    summary,
		"version":    version,
		"status":     strings.ToUpper(status),
		"visibility": strings.ToUpper(visibility),
		"files":      files,
	}
	if license != "" {
		payload["license"] = license
	}
	if sourceURL != "" {
		payload["sourceUrl"] = sourceURL
	}
	if installCmd != "" {
		payload["installCommand"] = installCmd
	}
	client := a.authedClient(hostFlag)
	method := http.MethodPost
	endpoint := "/open/v1/resources"
	if updateID != "" {
		method = http.MethodPatch
		endpoint = "/open/v1/me/resources/" + url.PathEscape(updateID)
	}
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, method, endpoint, payload, &raw, true); err != nil {
		return err
	}
	return writeJSON(a.Out, raw)
}

// ── Collections ────────────────────────────────────────────────────────────

func (a *App) cmdCollection(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(a.Out, "Usage: dh collection <list|get|create|update|delete|add|remove> [flags]")
		return nil
	}
	switch args[0] {
	case "list":
		return a.cmdSimpleOpenGet(ctx, "/open/v1/me/collections", args[1:])
	case "get":
		reordered := reorderFlags(args[1:], map[string]bool{"--host": true})
		fs := flag.NewFlagSet("collection get", flag.ContinueOnError)
		fs.SetOutput(a.Err)
		var hostFlag string
		var asJSON bool
		fs.StringVar(&hostFlag, "host", "", "Host URL")
		fs.BoolVar(&asJSON, "json", false, "Output JSON")
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("usage: dh collection get <collectionID>")
		}
		var raw json.RawMessage
		if _, err := a.authedClient(hostFlag).DoJSON(ctx, http.MethodGet, "/open/v1/me/collections/"+url.PathEscape(fs.Arg(0)), nil, &raw, true); err != nil {
			return err
		}
		return writeJSON(a.Out, raw)
	case "create":
		reordered := reorderFlags(args[1:], map[string]bool{"--host": true, "--title": true, "--kind": true, "--description": true, "--visibility": true, "--cover": true})
		fs := flag.NewFlagSet("collection create", flag.ContinueOnError)
		fs.SetOutput(a.Err)
		var hostFlag, title, kind, desc, vis, cover string
		var noUploadImages, asJSON bool
		fs.StringVar(&hostFlag, "host", "", "Host URL")
		fs.StringVar(&title, "title", "", "Collection title")
		fs.StringVar(&kind, "kind", "ARTICLE", "ARTICLE or RESOURCE")
		fs.StringVar(&desc, "description", "", "Description")
		fs.StringVar(&vis, "visibility", "PRIVATE", "PRIVATE, FOLLOWERS, or PUBLIC")
		fs.StringVar(&cover, "cover", "", "Cover URL or local image path")
		fs.BoolVar(&noUploadImages, "no-upload-images", false, "Do not auto-upload local --cover image")
		fs.BoolVar(&asJSON, "json", false, "Output JSON")
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if strings.TrimSpace(title) == "" {
			return errors.New("--title is required")
		}
		client := a.authedClient(hostFlag)
		payload := map[string]any{
			"title": title, "kind": strings.ToUpper(kind), "description": desc, "visibility": strings.ToUpper(vis),
		}
		if cover != "" {
			var err error
			cover, err = a.resolveCoverImage(ctx, client, cover, baseDirForMarkdown(""), !noUploadImages, map[string]string{})
			if err != nil {
				return err
			}
			payload["coverUrl"] = cover
		}
		var raw json.RawMessage
		if _, err := client.DoJSON(ctx, http.MethodPost, "/open/v1/me/collections", payload, &raw, true); err != nil {
			return err
		}
		return writeJSON(a.Out, raw)
	case "update":
		reordered := reorderFlags(args[1:], map[string]bool{"--host": true, "--title": true, "--description": true, "--visibility": true, "--cover": true})
		fs := flag.NewFlagSet("collection update", flag.ContinueOnError)
		fs.SetOutput(a.Err)
		var hostFlag, title, desc, vis, cover string
		var noUploadImages, asJSON bool
		fs.StringVar(&hostFlag, "host", "", "Host URL")
		fs.StringVar(&title, "title", "", "New collection title")
		fs.StringVar(&desc, "description", "", "New description")
		fs.StringVar(&vis, "visibility", "", "PRIVATE, FOLLOWERS, or PUBLIC")
		fs.StringVar(&cover, "cover", "", "Cover URL or local image path")
		fs.BoolVar(&noUploadImages, "no-upload-images", false, "Do not auto-upload local --cover image")
		fs.BoolVar(&asJSON, "json", false, "Output JSON")
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("usage: dh collection update <collectionID> [flags]")
		}
		client := a.authedClient(hostFlag)
		payload := map[string]any{}
		if title != "" {
			payload["title"] = title
		}
		if desc != "" {
			payload["description"] = desc
		}
		if vis != "" {
			payload["visibility"] = strings.ToUpper(vis)
		}
		if cover != "" {
			var err error
			cover, err = a.resolveCoverImage(ctx, client, cover, baseDirForMarkdown(""), !noUploadImages, map[string]string{})
			if err != nil {
				return err
			}
			payload["coverUrl"] = cover
		}
		if len(payload) == 0 {
			return errors.New("no fields specified to update")
		}
		var raw json.RawMessage
		if _, err := client.DoJSON(ctx, http.MethodPatch, "/open/v1/me/collections/"+url.PathEscape(fs.Arg(0)), payload, &raw, true); err != nil {
			return err
		}
		return writeJSON(a.Out, raw)
	case "delete":
		reordered := reorderFlags(args[1:], map[string]bool{"--host": true})
		fs := flag.NewFlagSet("collection delete", flag.ContinueOnError)
		fs.SetOutput(a.Err)
		var hostFlag string
		fs.StringVar(&hostFlag, "host", "", "Host URL")
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("usage: dh collection delete <collectionID>")
		}
		var raw json.RawMessage
		if _, err := a.authedClient(hostFlag).DoJSON(ctx, http.MethodDelete, "/open/v1/me/collections/"+url.PathEscape(fs.Arg(0)), nil, &raw, true); err != nil {
			return err
		}
		return writeJSON(a.Out, raw)
	case "add", "remove":
		isRemove := args[0] == "remove"
		reordered := reorderFlags(args[1:], map[string]bool{"--host": true, "--article": true, "--resource": true})
		fs := flag.NewFlagSet("collection "+args[0], flag.ContinueOnError)
		fs.SetOutput(a.Err)
		var hostFlag, articleID, resourceID string
		fs.StringVar(&hostFlag, "host", "", "Host URL")
		fs.StringVar(&articleID, "article", "", "Article ID")
		fs.StringVar(&resourceID, "resource", "", "Resource ID")
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		var collID any
		if !isRemove {
			if fs.NArg() == 0 {
				return errors.New("usage: dh collection add <collectionID> (--article ID | --resource ID)")
			}
			collID = fs.Arg(0)
		}
		endpoint := ""
		if articleID != "" {
			endpoint = "/open/v1/me/articles/" + url.PathEscape(articleID) + "/collection"
		} else if resourceID != "" {
			endpoint = "/open/v1/me/resources/" + url.PathEscape(resourceID) + "/collection"
		} else {
			return errors.New("specify --article <id> or --resource <id>")
		}
		var raw json.RawMessage
		if _, err := a.authedClient(hostFlag).DoJSON(ctx, http.MethodPatch, endpoint, map[string]any{"collectionId": collID}, &raw, true); err != nil {
			return err
		}
		return writeJSON(a.Out, raw)
	default:
		return fmt.Errorf("unknown collection subcommand %q", args[0])
	}
}

// ── Self-Update ────────────────────────────────────────────────────────────

func (a *App) cmdUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var noSkill bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&noSkill, "no-skill", false, "Skip checking/updating the official DecryptHub Skill")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host := ResolveHost(hostFlag)
	client := NewClient(host, "")
	var manifest struct {
		Version string `json:"version"`
		Assets  map[string]struct {
			Filename string `json:"filename"`
			URL      string `json:"url"`
			SHA256   string `json:"sha256"`
		} `json:"assets"`
	}
	raw, err := client.FetchBytes(ctx, "/cli/releases/latest.json")
	if err != nil {
		return fmt.Errorf("check latest version failed: %w", err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	if manifest.Version == Version {
		fmt.Fprintf(a.Out, "✓ dh %s is already up to date.\n", Version)
	} else {
		key := runtime.GOOS + "/" + runtime.GOARCH
		asset, ok := manifest.Assets[key]
		if !ok || asset.URL == "" {
			return fmt.Errorf("no release asset found for %s", key)
		}
		fmt.Fprintf(a.Err, "Downloading dh %s (%s)...\n", sanitizeTerminalText(manifest.Version, 32), key)
		archiveBytes, err := client.FetchBytes(ctx, asset.URL)
		if err != nil {
			return err
		}
		expectedSHA := strings.TrimSpace(asset.SHA256)
		if !isSHA256Hex(expectedSHA) {
			return fmt.Errorf("release manifest for %s is missing a valid sha256 checksum; refusing unverified update", key)
		}
		sum := sha256.Sum256(archiveBytes)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, expectedSHA) {
			return fmt.Errorf("checksum mismatch: expected %s, got %s", expectedSHA, got)
		}
		binName := "dh"
		if runtime.GOOS == "windows" {
			binName = "dh.exe"
		}
		binBytes, err := extractBinary(archiveBytes, asset.Filename, binName)
		if err != nil {
			return err
		}
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		tmpFile, err := os.CreateTemp(filepath.Dir(exePath), ".dh-update-*")
		if err != nil {
			return err
		}
		tmpPath := tmpFile.Name()
		if _, err := tmpFile.Write(binBytes); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if runtime.GOOS != "windows" {
			if err := tmpFile.Chmod(0o755); err != nil {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
				return err
			}
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		if runtime.GOOS == "windows" {
			oldPath := exePath + ".old"
			_ = os.Remove(oldPath)
			if err := os.Rename(exePath, oldPath); err != nil {
				_ = os.Remove(tmpPath)
				return err
			}
		}
		if err := os.Rename(tmpPath, exePath); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "✓ Updated dh from %s to %s\n", Version, sanitizeTerminalText(manifest.Version, 32))
	}

	if !noSkill {
		homeDir, herr := os.UserHomeDir()
		workDir, werr := os.Getwd()
		if herr == nil && werr == nil {
			if targets, terr := ResolveSkillTargets(homeDir, workDir, "", "", false); terr == nil {
				if err := a.installOfficialSkill(ctx, host, targets, installOpts{}); err != nil {
					fmt.Fprintf(a.Err, "Warning: could not refresh official skill: %v\n", err)
				}
			}
		}
	}
	return nil
}

const maxExtractedBinaryBytes = 128 << 20

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func readLimitedBinary(r io.Reader, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxExtractedBinaryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxExtractedBinaryBytes {
		return nil, fmt.Errorf("extracted binary %q exceeds %dMB safety limit", name, maxExtractedBinaryBytes>>20)
	}
	return data, nil
}

func extractBinary(archive []byte, filename, binName string) ([]byte, error) {
	if strings.HasSuffix(filename, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if f.Mode()&os.ModeSymlink != 0 || !f.Mode().IsRegular() {
				continue
			}
			if filepath.Base(f.Name) == binName {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return readLimitedBinary(rc, binName)
			}
		}
		return nil, fmt.Errorf("%s not found in zip archive", binName)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) == binName {
			return readLimitedBinary(tr, binName)
		}
	}
	return nil, fmt.Errorf("%s not found in tar.gz archive", binName)
}
