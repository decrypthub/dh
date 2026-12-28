package dhcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxUploadImageBytes = 5 * 1024 * 1024

type UploadResult struct {
	Key         string `json:"key"`
	URL         string `json:"url"`
	UnsignedURL string `json:"unsigned_url,omitempty"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
}

type uploadCLIItem struct {
	File        string `json:"file"`
	Key         string `json:"key"`
	URL         string `json:"url"`
	UnsignedURL string `json:"unsigned_url,omitempty"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
}

func sniffImageMIME(data []byte) string {
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return "image/jpeg"
	}
	if len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n" {
		return "image/png"
	}
	if len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		return "image/webp"
	}
	if len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a") {
		return "image/gif"
	}
	return ""
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "")

func (c *Client) UploadImage(ctx context.Context, filePath string) (*UploadResult, error) {
	if c.resolveErr != nil {
		return nil, c.resolveErr
	}
	if c.Token == "" {
		return nil, &APIError{HTTPStatus: 401, Code: 401, Message: "未登录：请先运行 `dh auth login` 或设置 DECRYPTHUB_API_KEY"}
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not an image file", filePath)
	}
	if info.Size() > maxUploadImageBytes {
		return nil, fmt.Errorf("image %q exceeds 5MB limit (%d bytes)", filePath, info.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxUploadImageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxUploadImageBytes {
		return nil, fmt.Errorf("image %q exceeds 5MB limit", filePath)
	}
	mimeType := sniffImageMIME(data)
	if mimeType == "" {
		return nil, fmt.Errorf("unsupported image format for %q (supported: JPEG, PNG, WebP, GIF)", filePath)
	}

	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	header := textproto.MIMEHeader{}
	filename := filepath.Base(filePath)
	if filename == "" || filename == "." || filename == string(filepath.Separator) {
		filename = "image"
	}
	header.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, quoteEscaper.Replace(filename)))
	header.Set("Content-Type", mimeType)
	part, err := mw.CreatePart(header)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(data); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	payload := bodyBuf.Bytes()
	contentType := mw.FormDataContentType()

	target := c.Host + "/open/v1/uploads"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "decrypthub-cli/"+Version)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Authorization", "Bearer "+c.Token)

		resp, err := c.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 500 && attempt+1 < 3 {
			lastErr = &APIError{
				HTTPStatus: resp.StatusCode,
				Code:       resp.StatusCode,
				Message:    strings.TrimSpace(string(raw)),
				RequestID:  resp.Header.Get("X-Request-Id"),
			}
			continue
		}

		var env apiEnvelope
		parsed := json.Unmarshal(raw, &env) == nil && (len(env.Data) > 0 || env.Msg != "" || env.Code != 0)
		if resp.StatusCode >= 400 || (parsed && env.Code != 0) {
			msg := env.Msg
			if msg == "" {
				msg = strings.TrimSpace(string(raw))
			}
			return nil, &APIError{
				HTTPStatus: resp.StatusCode,
				Code:       env.Code,
				Message:    msg,
				RequestID:  resp.Header.Get("X-Request-Id"),
				RetryAfter: resp.Header.Get("Retry-After"),
			}
		}

		var res UploadResult
		dataBytes := raw
		if parsed && len(env.Data) > 0 {
			dataBytes = env.Data
		}
		if err := json.Unmarshal(dataBytes, &res); err != nil {
			return nil, fmt.Errorf("invalid upload response: %w", err)
		}
		if strings.TrimSpace(res.URL) == "" {
			return nil, errors.New("upload response missing image url")
		}
		return &res, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("image upload failed")
}

func (a *App) cmdUpload(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true})
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asMarkdown, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "Host URL")
	fs.BoolVar(&asMarkdown, "markdown", false, "Output Markdown image syntax ![alt](url)")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: dh upload <image-file...> [--markdown] [--json]")
	}

	client := a.authedClient(hostFlag)
	items := make([]uploadCLIItem, 0, fs.NArg())
	for _, p := range fs.Args() {
		res, err := client.UploadImage(ctx, p)
		if err != nil {
			return fmt.Errorf("upload %s: %w", p, err)
		}
		items = append(items, uploadCLIItem{
			File:        p,
			Key:         res.Key,
			URL:         res.URL,
			UnsignedURL: res.UnsignedURL,
			ExpiresIn:   res.ExpiresIn,
		})
	}

	if asJSON {
		if len(items) == 1 {
			return writeJSON(a.Out, items[0])
		}
		return writeJSON(a.Out, map[string]any{"items": items})
	}
	for _, item := range items {
		if asMarkdown {
			base := filepath.Base(item.File)
			alt := strings.TrimSuffix(base, filepath.Ext(base))
			if alt == "" {
				alt = "image"
			}
			fmt.Fprintf(a.Out, "![%s](%s)\n", alt, item.URL)
		} else {
			fmt.Fprintln(a.Out, item.URL)
		}
	}
	return nil
}

// ── Local image resolution & Markdown rewriting ────────────────────────────

func statRegularFile(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 3 {
		return false
	}
	c := s[0]
	return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func hasURLScheme(s string) bool {
	if isWindowsDrivePath(s) {
		return false
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}
	for i := 0; i < colon; i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func parseFileURI(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return "", false
	}
	p := u.Path
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		p = "//" + u.Host + p
	}
	if unescaped, err := url.PathUnescape(p); err == nil {
		p = unescaped
	}
	// file:///C:/path/to/img.png -> C:/path/to/img.png
	if len(p) >= 4 && p[0] == '/' && isWindowsDrivePath(p[1:]) {
		p = p[1:]
	}
	return filepath.FromSlash(p), true
}

func expandHomePath(p string) string {
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// resolveLocalImagePath determines whether raw refers to a local filesystem path
// (vs a remote/site-relative URL). When isLocal is true, it resolves the path
// relative to baseDir and verifies the file exists.
func resolveLocalImagePath(raw, baseDir string) (absPath string, isLocal bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return "", false, nil
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"http://", "https://", "data:", "mailto:", "javascript:", "blob:"} {
		if strings.HasPrefix(lower, prefix) {
			return "", false, nil
		}
	}
	if strings.HasPrefix(lower, "file://") {
		p, ok := parseFileURI(trimmed)
		if !ok {
			return "", true, fmt.Errorf("invalid file URI %q", raw)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", true, err
		}
		if !statRegularFile(abs) {
			return "", true, fmt.Errorf("image file not found: %q (resolved: %s)", raw, abs)
		}
		return abs, true, nil
	}
	if hasURLScheme(trimmed) {
		return "", false, nil
	}

	// Build candidate paths: raw, URL-unescaped, and stripped of ?query/#fragment.
	candidates := []string{trimmed}
	if idx := strings.IndexAny(trimmed, "?#"); idx > 0 {
		candidates = append(candidates, trimmed[:idx])
	}
	if unescaped, uerr := url.PathUnescape(trimmed); uerr == nil && unescaped != trimmed {
		candidates = append(candidates, unescaped)
		if idx := strings.IndexAny(unescaped, "?#"); idx > 0 {
			candidates = append(candidates, unescaped[:idx])
		}
	}

	// Leading "/" could be either a site-relative URL (e.g. /article-cover.svg?...)
	// or a POSIX absolute path (e.g. /Users/alice/shot.png). Only treat it as local
	// if it actually exists on disk.
	if strings.HasPrefix(trimmed, "/") && !isWindowsDrivePath(trimmed) {
		for _, cand := range candidates {
			if statRegularFile(cand) {
				abs, aerr := filepath.Abs(cand)
				if aerr != nil {
					return cand, true, nil
				}
				return abs, true, nil
			}
		}
		return "", false, nil
	}

	// Relative path, ~/..., or Windows drive path: always treated as local.
	var firstResolved string
	for _, cand := range candidates {
		p := expandHomePath(cand)
		if !filepath.IsAbs(p) && !isWindowsDrivePath(p) {
			p = filepath.Join(baseDir, filepath.FromSlash(p))
		} else {
			p = filepath.FromSlash(p)
		}
		abs, aerr := filepath.Abs(p)
		if aerr == nil {
			p = abs
		}
		if firstResolved == "" {
			firstResolved = p
		}
		if statRegularFile(p) {
			return p, true, nil
		}
	}
	return "", true, fmt.Errorf("image file not found: %q (resolved: %s)", raw, firstResolved)
}

func (a *App) uploadLocalImageCached(ctx context.Context, client *Client, absPath, displayRef string, cache map[string]string) (string, error) {
	if uploaded, ok := cache[absPath]; ok {
		return uploaded, nil
	}
	res, err := client.UploadImage(ctx, absPath)
	if err != nil {
		return "", fmt.Errorf("upload local image %q: %w", displayRef, err)
	}
	cache[absPath] = res.URL
	if a.Err != nil {
		fmt.Fprintf(a.Err, "Uploaded image: %s -> %s\n", displayRef, res.URL)
	}
	return res.URL, nil
}

func (a *App) resolveCoverImage(ctx context.Context, client *Client, cover, baseDir string, autoUpload bool, cache map[string]string) (string, error) {
	if !autoUpload || strings.TrimSpace(cover) == "" {
		return cover, nil
	}
	absPath, isLocal, err := resolveLocalImagePath(cover, baseDir)
	if !isLocal {
		return cover, nil
	}
	if err != nil {
		return "", fmt.Errorf("cover %w (pass --no-upload-images to keep raw path)", err)
	}
	return a.uploadLocalImageCached(ctx, client, absPath, cover, cache)
}

func baseDirForMarkdown(filePath string) string {
	if strings.TrimSpace(filePath) != "" {
		return filepath.Dir(filePath)
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		return wd
	}
	return "."
}

func (a *App) rewriteMarkdownLocalImages(ctx context.Context, client *Client, md, baseDir string, cache map[string]string) (string, error) {
	var out strings.Builder
	out.Grow(len(md))

	n := len(md)
	i := 0
	atLineStart := true
	inFence := false
	var fenceChar byte
	fenceLen := 0

	for i < n {
		if atLineStart {
			lineEnd := strings.IndexByte(md[i:], '\n')
			var line string
			var nextLineStart int
			if lineEnd == -1 {
				line = md[i:]
				nextLineStart = n
			} else {
				line = md[i : i+lineEnd+1]
				nextLineStart = i + lineEnd + 1
			}
			if ch, flen, ok := matchFenceStart(line); ok {
				if !inFence {
					inFence = true
					fenceChar = ch
					fenceLen = flen
					out.WriteString(line)
					i = nextLineStart
					atLineStart = true
					continue
				}
				if ch == fenceChar && flen >= fenceLen && isFenceClosingLine(line, ch) {
					inFence = false
					out.WriteString(line)
					i = nextLineStart
					atLineStart = true
					continue
				}
			}
			if inFence {
				out.WriteString(line)
				i = nextLineStart
				atLineStart = true
				continue
			}
		}

		c := md[i]
		if c == '\n' {
			out.WriteByte(c)
			i++
			atLineStart = true
			continue
		}
		atLineStart = false

		// Skip inline code spans (`...`, ``...``, etc.).
		if c == '`' {
			ticks := 0
			for i+ticks < n && md[i+ticks] == '`' {
				ticks++
			}
			closePos := findClosingBackticks(md, i+ticks, ticks)
			if closePos != -1 {
				end := closePos + ticks
				out.WriteString(md[i:end])
				atLineStart = md[end-1] == '\n'
				i = end
				continue
			}
			out.WriteString(md[i : i+ticks])
			i += ticks
			continue
		}

		// Markdown image: ![alt](dest "optional title")
		if c == '!' && i+1 < n && md[i+1] == '[' && !isEscapedBackslash(md, i) {
			if end, dest, prefix, suffix, ok := parseMarkdownImage(md, i); ok {
				absPath, isLocal, err := resolveLocalImagePath(dest, baseDir)
				if isLocal {
					if err != nil {
						return "", fmt.Errorf("markdown %w (pass --no-upload-images to skip)", err)
					}
					uploadedURL, err := a.uploadLocalImageCached(ctx, client, absPath, dest, cache)
					if err != nil {
						return "", err
					}
					out.WriteString(prefix)
					out.WriteString(uploadedURL)
					out.WriteString(suffix)
					i = end
					continue
				}
			}
		}

		// HTML <img ... src="...">
		if c == '<' && i+4 < n && strings.EqualFold(md[i:i+4], "<img") && (md[i+4] == ' ' || md[i+4] == '\t' || md[i+4] == '\n' || md[i+4] == '\r' || md[i+4] == '/') {
			if end, replaced, matched, err := rewriteHTMLImgTag(ctx, a, client, md, i, baseDir, cache); err != nil {
				return "", err
			} else if matched {
				out.WriteString(replaced)
				atLineStart = md[end-1] == '\n'
				i = end
				continue
			}
		}

		out.WriteByte(c)
		i++
	}
	return out.String(), nil
}

func matchFenceStart(line string) (byte, int, bool) {
	trimmed := strings.TrimRight(line, "\r\n")
	spaces := 0
	for spaces < len(trimmed) && spaces < 3 && trimmed[spaces] == ' ' {
		spaces++
	}
	rest := trimmed[spaces:]
	if len(rest) < 3 {
		return 0, 0, false
	}
	ch := rest[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	count := 0
	for count < len(rest) && rest[count] == ch {
		count++
	}
	if count < 3 {
		return 0, 0, false
	}
	// Backtick info strings cannot contain backticks per CommonMark.
	if ch == '`' && strings.ContainsRune(rest[count:], '`') {
		return 0, 0, false
	}
	return ch, count, true
}

func isFenceClosingLine(line string, ch byte) bool {
	trimmed := strings.TrimRight(line, "\r\n")
	i := 0
	for i < len(trimmed) && i < 3 && trimmed[i] == ' ' {
		i++
	}
	for i < len(trimmed) && trimmed[i] == ch {
		i++
	}
	for i < len(trimmed) {
		if trimmed[i] != ' ' && trimmed[i] != '\t' {
			return false
		}
		i++
	}
	return true
}

func findClosingBackticks(s string, start, ticks int) int {
	n := len(s)
	for i := start; i < n; i++ {
		if s[i] == '\n' && i+1 < n && s[i+1] == '\n' {
			return -1
		}
		if s[i] == '`' {
			j := i
			for j < n && s[j] == '`' {
				j++
			}
			if j-i == ticks {
				return i
			}
			i = j - 1
		}
	}
	return -1
}

func isEscapedBackslash(s string, idx int) bool {
	count := 0
	for j := idx - 1; j >= 0 && s[j] == '\\'; j-- {
		count++
	}
	return count%2 == 1
}

// parseMarkdownImage parses `![alt](dest ...)` starting at md[start] == '!'.
// Returns the index after ')', the extracted destination string, the literal prefix
// before destination, and the literal suffix after destination.
func parseMarkdownImage(md string, start int) (end int, dest, prefix, suffix string, ok bool) {
	n := len(md)
	// Find matching ']' for alt text.
	i := start + 2
	depth := 1
	for i < n && depth > 0 {
		if md[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if md[i] == '\n' && i+1 < n && md[i+1] == '\n' {
			return 0, "", "", "", false
		}
		if md[i] == '[' {
			depth++
		} else if md[i] == ']' {
			depth--
		}
		i++
	}
	if depth != 0 || i >= n || md[i] != '(' {
		return 0, "", "", "", false
	}
	openParen := i
	i++ // after '('
	for i < n && (md[i] == ' ' || md[i] == '\t') {
		i++
	}
	if i >= n {
		return 0, "", "", "", false
	}

	destTokenStart := i
	var destVal string
	var destTokenEnd int

	if md[i] == '<' {
		j := i + 1
		for j < n && md[j] != '>' && md[j] != '\n' {
			if md[j] == '\\' && j+1 < n {
				j += 2
				continue
			}
			j++
		}
		if j >= n || md[j] != '>' {
			return 0, "", "", "", false
		}
		destVal = md[i+1 : j]
		destTokenEnd = j + 1
		i = destTokenEnd
	} else {
		j := i
		pDepth := 0
		for j < n {
			ch := md[j]
			if ch == '\\' && j+1 < n {
				j += 2
				continue
			}
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
				break
			}
			if ch == '(' {
				pDepth++
			} else if ch == ')' {
				if pDepth == 0 {
					break
				}
				pDepth--
			}
			j++
		}
		if j == i {
			return 0, "", "", "", false
		}
		destVal = md[i:j]
		destTokenEnd = j
		i = j
	}

	// Scan to matching ')' (allowing optional title in quotes or parens).
	var inQuote byte
	for i < n {
		ch := md[i]
		if ch == '\\' && i+1 < n {
			i += 2
			continue
		}
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			i++
			continue
		}
		if ch == ')' {
			closeParen := i
			_ = openParen
			return closeParen + 1, destVal, md[start:destTokenStart], md[destTokenEnd : closeParen+1], true
		}
		if ch == '\n' && i+1 < n && md[i+1] == '\n' {
			return 0, "", "", "", false
		}
		i++
	}
	return 0, "", "", "", false
}

func rewriteHTMLImgTag(ctx context.Context, a *App, client *Client, md string, start int, baseDir string, cache map[string]string) (end int, replaced string, matched bool, err error) {
	n := len(md)
	var inQuote byte
	tagEnd := -1
	for i := start + 4; i < n; i++ {
		ch := md[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '>' {
			tagEnd = i + 1
			break
		}
	}
	if tagEnd == -1 {
		return 0, "", false, nil
	}
	tag := md[start:tagEnd]
	// Find src attribute preceded by whitespace.
	i := 4
	for i < len(tag) {
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r' || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		attrStart := i
		for i < len(tag) && tag[i] != '=' && tag[i] != ' ' && tag[i] != '\t' && tag[i] != '\n' && tag[i] != '\r' && tag[i] != '>' && tag[i] != '/' {
			i++
		}
		attrName := tag[attrStart:i]
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r') {
			i++
		}
		if i >= len(tag) || tag[i] != '=' {
			continue
		}
		i++ // skip '='
		for i < len(tag) && (tag[i] == ' ' || tag[i] == '\t' || tag[i] == '\n' || tag[i] == '\r') {
			i++
		}
		if i >= len(tag) {
			break
		}
		var valStart, valEnd int
		if tag[i] == '"' || tag[i] == '\'' {
			q := tag[i]
			valStart = i + 1
			i++
			for i < len(tag) && tag[i] != q {
				i++
			}
			valEnd = i
			if i < len(tag) {
				i++
			}
		} else {
			valStart = i
			for i < len(tag) && tag[i] != ' ' && tag[i] != '\t' && tag[i] != '\n' && tag[i] != '\r' && tag[i] != '>' {
				i++
			}
			valEnd = i
		}
		if strings.EqualFold(attrName, "src") {
			rawSrc := tag[valStart:valEnd]
			absPath, isLocal, rerr := resolveLocalImagePath(rawSrc, baseDir)
			if !isLocal {
				return tagEnd, tag, true, nil
			}
			if rerr != nil {
				return 0, "", false, fmt.Errorf("html <img> %w (pass --no-upload-images to skip)", rerr)
			}
			uploadedURL, uerr := a.uploadLocalImageCached(ctx, client, absPath, rawSrc, cache)
			if uerr != nil {
				return 0, "", false, uerr
			}
			return tagEnd, tag[:valStart] + uploadedURL + tag[valEnd:], true, nil
		}
	}
	return tagEnd, tag, true, nil
}
