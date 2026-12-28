package dhcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ── Posts / Moments (read-only) ────────────────────────────────────────────

func (a *App) cmdPost(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(a.Out, "Usage: dh post <list|get|comments> [flags]  (read-only; moments cannot be published via CLI/API)")
		return nil
	}
	switch args[0] {
	case "list":
		return a.cmdPostList(ctx, args[1:])
	case "get":
		return a.cmdPostGet(ctx, args[1:])
	case "comments":
		return a.cmdPostComments(ctx, args[1:])
	default:
		return fmt.Errorf("unknown post subcommand %q (supported: list, get, comments)", args[0])
	}
}

func (a *App) cmdPostList(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{
		"--host": true, "--q": true, "--author": true, "--category": true, "--tag": true,
		"--sort": true, "--since": true, "--until": true, "--cursor": true, "--page": true, "--limit": true,
	})
	fs := flag.NewFlagSet("post list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, q, author, category, tag, sortBy, since, until, cursor string
	var page, limit int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&q, "q", "", "Search query")
	fs.StringVar(&author, "author", "", "Author handle")
	fs.StringVar(&category, "category", "", "Category slug")
	fs.StringVar(&tag, "tag", "", "Topic tag slug")
	fs.StringVar(&sortBy, "sort", "", "Sort order: latest or hot")
	fs.StringVar(&since, "since", "", "Start date YYYY-MM-DD (inclusive)")
	fs.StringVar(&until, "until", "", "End date YYYY-MM-DD (inclusive)")
	fs.StringVar(&cursor, "cursor", "", "Cursor ID from previous response")
	fs.IntVar(&page, "page", 0, "Page number (1-based)")
	fs.IntVar(&limit, "limit", 10, "Max results (1-50)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	params := url.Values{}
	if q != "" {
		params.Set("q", q)
	}
	if author != "" {
		params.Set("author", author)
	}
	if category != "" {
		params.Set("category", category)
	}
	if tag != "" {
		params.Set("tag", tag)
	}
	if sortBy != "" {
		params.Set("sort", sortBy)
	}
	if since != "" {
		params.Set("since", since)
	}
	if until != "" {
		params.Set("until", until)
	}
	if page > 0 {
		params.Set("page", strconv.Itoa(page))
	} else if cursor != "" {
		params.Set("cursor", cursor)
	}
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	endpoint := "/open/v1/posts"
	if encoded := params.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, endpoint, nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var resp struct {
		Items []struct {
			ID        string `json:"id"`
			ContentMD string `json:"contentMd"`
			CreatedAt string `json:"createdAt"`
			Author    struct {
				Handle   string `json:"handle"`
				Nickname string `json:"nickname"`
			} `json:"author"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &resp)
	if len(resp.Items) == 0 {
		fmt.Fprintln(a.Out, "No posts found.")
		return nil
	}
	for _, it := range resp.Items {
		fmt.Fprintf(a.Out, "- [%s] @%s: %s\n", it.ID, it.Author.Handle, truncateText(it.ContentMD, 100))
	}
	return nil
}

func (a *App) cmdPostGet(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true})
	fs := flag.NewFlagSet("post get", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh post get <postID> [--json]")
	}
	postID := url.PathEscape(fs.Arg(0))
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/posts/"+postID, nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var post struct {
		ID        string `json:"id"`
		ContentMD string `json:"contentMd"`
		URL       string `json:"url"`
		Author    struct {
			Handle   string `json:"handle"`
			Nickname string `json:"nickname"`
		} `json:"author"`
	}
	_ = json.Unmarshal(raw, &post)
	fmt.Fprintf(a.Out, "@%s (%s) [%s]\n%s\n\n%s\n", post.Author.Handle, post.Author.Nickname, post.ID, post.URL, post.ContentMD)
	return nil
}

func (a *App) cmdPostComments(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true, "--sort": true, "--limit": true, "--page": true})
	fs := flag.NewFlagSet("post comments", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, sortBy string
	var limit, page int
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.StringVar(&sortBy, "sort", "", "Sort order: latest or top")
	fs.IntVar(&limit, "limit", 20, "Max results (1-50)")
	fs.IntVar(&page, "page", 1, "Page number (1-based)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh post comments <postID> [--sort latest|top] [--limit N] [--page N] [--json]")
	}
	postID := url.PathEscape(fs.Arg(0))
	params := url.Values{}
	if sortBy != "" {
		params.Set("sort", sortBy)
	}
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	if page > 0 {
		params.Set("page", strconv.Itoa(page))
	}
	endpoint := "/open/v1/posts/" + postID + "/comments"
	if encoded := params.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	client := a.authedClient(hostFlag)
	var raw json.RawMessage
	if _, err := client.DoJSON(ctx, http.MethodGet, endpoint, nil, &raw, true); err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, raw)
	}
	var resp struct {
		Items []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
			Author  struct {
				Handle string `json:"handle"`
			} `json:"author"`
			ReplyTo *struct {
				Handle string `json:"handle"`
			} `json:"replyTo"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &resp)
	if len(resp.Items) == 0 {
		fmt.Fprintln(a.Out, "No comments found.")
		return nil
	}
	for _, it := range resp.Items {
		reply := ""
		if it.ReplyTo != nil && strings.TrimSpace(it.ReplyTo.Handle) != "" {
			reply = " -> @" + it.ReplyTo.Handle
		}
		fmt.Fprintf(a.Out, "- [%s] @%s%s: %s\n", it.ID, it.Author.Handle, reply, truncateText(it.Content, 120))
	}
	return nil
}
