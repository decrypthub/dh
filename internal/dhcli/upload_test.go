package dhcli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

var (
	samplePNGBytes  = []byte("\x89PNG\r\n\x1a\nfake-png-body-1234")
	sampleJPEGBytes = []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}
)

func TestUploadCommandSingleMultipleAndValidation(t *testing.T) {
	var uploadSeq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/open/v1/uploads" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer dhk_test_upload_token" {
			http.Error(w, `{"code":401,"msg":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, `{"code":400,"msg":"bad multipart"}`, http.StatusBadRequest)
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			http.Error(w, `{"code":400,"msg":"missing file"}`, http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		declared := hdr.Header.Get("Content-Type")
		actual := sniffImageMIME(data)
		if actual == "" || actual != declared {
			http.Error(w, fmt.Sprintf(`{"code":400,"msg":"mime mismatch: declared=%s actual=%s"}`, declared, actual), http.StatusBadRequest)
			return
		}
		idx := uploadSeq.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": map[string]any{
				"key":          fmt.Sprintf("img/decrypthub/articles/%d-%s", idx, hdr.Filename),
				"url":          fmt.Sprintf("https://cdn.decrypthub.test/img/%d-%s", idx, hdr.Filename),
				"unsigned_url": fmt.Sprintf("https://cdn.decrypthub.test/img/%d-%s", idx, hdr.Filename),
				"expires_in":   600,
			},
		})
	}))
	defer srv.Close()

	t.Setenv("DECRYPTHUB_API_KEY", "dhk_test_upload_token")
	dir := t.TempDir()
	pngPath := filepath.Join(dir, "diagram.png")
	jpgPath := filepath.Join(dir, "photo.jpg")
	badPath := filepath.Join(dir, "fake.png")
	if err := os.WriteFile(pngPath, samplePNGBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jpgPath, sampleJPEGBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("not really a png"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Single upload plain output.
	var out, errBuf bytes.Buffer
	app := &App{In: strings.NewReader(""), Out: &out, Err: &errBuf}
	if err := app.Run(context.Background(), []string{"upload", pngPath, "--host", srv.URL}); err != nil {
		t.Fatalf("upload single failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "https://cdn.decrypthub.test/img/1-diagram.png" {
		t.Fatalf("unexpected stdout: %q", got)
	}

	// Single upload --json returns object with url.
	out.Reset()
	if err := app.Run(context.Background(), []string{"upload", pngPath, "--json", "--host", srv.URL}); err != nil {
		t.Fatalf("upload json failed: %v", err)
	}
	var single struct {
		File string `json:"file"`
		URL  string `json:"url"`
	}
	if err := json.Unmarshal(out.Bytes(), &single); err != nil || single.URL != "https://cdn.decrypthub.test/img/2-diagram.png" {
		t.Fatalf("unexpected json output: %s (%v)", out.String(), err)
	}

	// Multiple upload --markdown.
	out.Reset()
	if err := app.Run(context.Background(), []string{"upload", pngPath, jpgPath, "--markdown", "--host", srv.URL}); err != nil {
		t.Fatalf("upload multiple markdown failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || lines[0] != "![diagram](https://cdn.decrypthub.test/img/3-diagram.png)" || lines[1] != "![photo](https://cdn.decrypthub.test/img/4-photo.jpg)" {
		t.Fatalf("unexpected markdown lines: %v", lines)
	}

	// Invalid file fails locally without hitting server.
	before := uploadSeq.Load()
	if err := app.Run(context.Background(), []string{"upload", badPath, "--host", srv.URL}); err == nil {
		t.Fatal("expected error for invalid image bytes")
	}
	if uploadSeq.Load() != before {
		t.Fatal("invalid image should fail before sending request")
	}
}

func TestArticleCreateAndUpdateAutoUploadLocalImages(t *testing.T) {
	var uploadCalls atomic.Int32
	var articleCalls atomic.Int32
	var lastArticlePayload map[string]any
	var lastMethod, lastPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/open/v1/uploads":
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				http.Error(w, `{"code":400,"msg":"bad multipart"}`, http.StatusBadRequest)
				return
			}
			f, hdr, err := r.FormFile("file")
			if err != nil {
				http.Error(w, `{"code":400,"msg":"missing file"}`, http.StatusBadRequest)
				return
			}
			data, _ := io.ReadAll(f)
			f.Close()
			if sniffImageMIME(data) != hdr.Header.Get("Content-Type") {
				http.Error(w, `{"code":400,"msg":"bad mime"}`, http.StatusBadRequest)
				return
			}
			n := uploadCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "ok",
				"data": map[string]any{
					"key": fmt.Sprintf("k/%d", n),
					"url": fmt.Sprintf("https://cdn.decrypthub.test/u/%d/%s", n, strings.ReplaceAll(hdr.Filename, " ", "_")),
				},
			})
		case (r.Method == http.MethodPost && r.URL.Path == "/open/v1/articles") ||
			(r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/open/v1/me/articles/")):
			articleCalls.Add(1)
			lastMethod = r.Method
			lastPath = r.URL.Path
			body, _ := io.ReadAll(r.Body)
			lastArticlePayload = map[string]any{}
			_ = json.Unmarshal(body, &lastArticlePayload)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "ok",
				"data": map[string]any{"id": "art_1", "status": "DRAFT"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("DECRYPTHUB_API_KEY", "dhk_test_article_img")
	dir := t.TempDir()
	imgDir := filepath.Join(dir, "assets")
	if err := os.MkdirAll(imgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fig1 := filepath.Join(imgDir, "fig(1).png")
	spaced := filepath.Join(imgDir, "my shot.jpg")
	cover := filepath.Join(imgDir, "cover.png")
	if err := os.WriteFile(fig1, samplePNGBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spaced, sampleJPEGBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cover, samplePNGBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	mdPath := filepath.Join(dir, "post.md")
	mdContent := strings.Join([]string{
		"# Title",
		"",
		`![first](assets/fig(1).png "Figure 1")`,
		`![dup](./assets/fig(1).png)`,
		`![spaced](<assets/my shot.jpg>)`,
		`![encoded](assets/my%20shot.jpg)`,
		`<img class="shot" src="assets/cover.png" alt="cover">`,
		`![remote](https://example.com/already-remote.png)`,
		`![site](/article-cover.svg?style=tiles&title=Demo)`,
		"Inline example: `![not-uploaded](./missing-inline.png)` and `<img src=\"./missing-inline.png\">`",
		"",
		"```markdown",
		"![code-block](./missing-in-fence.png)",
		`<img src="./missing-in-fence.png">`,
		"```",
		"",
		"~~~html",
		`<img src="./missing-in-tilde.png">`,
		"~~~",
	}, "\n")
	if err := os.WriteFile(mdPath, []byte(mdContent), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	app := &App{In: strings.NewReader(""), Out: &out, Err: &errBuf}
	if err := app.Run(context.Background(), []string{
		"article", "create",
		"--host", srv.URL,
		"--title", "With Images",
		"--file", mdPath,
		"--cover", filepath.Join(imgDir, "cover.png"),
	}); err != nil {
		t.Fatalf("article create with local images failed: %v\nstderr: %s", err, errBuf.String())
	}

	// Only 3 distinct local files (fig(1).png, my shot.jpg, cover.png) even though referenced 6 times across body + cover!
	if got := uploadCalls.Load(); got != 3 {
		t.Fatalf("expected exactly 3 deduplicated uploads, got %d (stderr: %s)", got, errBuf.String())
	}
	if lastMethod != http.MethodPost || lastPath != "/open/v1/articles" {
		t.Fatalf("unexpected article request: %s %s", lastMethod, lastPath)
	}

	gotMD, _ := lastArticlePayload["contentMd"].(string)
	gotCover, _ := lastArticlePayload["coverUrl"].(string)
	if !strings.HasPrefix(gotCover, "https://cdn.decrypthub.test/u/3/cover.png") {
		t.Fatalf("coverUrl = %q, want deduplicated CDN URL for cover.png", gotCover)
	}
	for _, want := range []string{
		`![first](https://cdn.decrypthub.test/u/1/fig(1).png "Figure 1")`,
		`![dup](https://cdn.decrypthub.test/u/1/fig(1).png)`,
		`![spaced](https://cdn.decrypthub.test/u/2/my_shot.jpg)`,
		`![encoded](https://cdn.decrypthub.test/u/2/my_shot.jpg)`,
		`<img class="shot" src="https://cdn.decrypthub.test/u/3/cover.png" alt="cover">`,
		`![remote](https://example.com/already-remote.png)`,
		`![site](/article-cover.svg?style=tiles&title=Demo)`,
		"`![not-uploaded](./missing-inline.png)`",
		"![code-block](./missing-in-fence.png)",
		`<img src="./missing-in-tilde.png">`,
	} {
		if !strings.Contains(gotMD, want) {
			t.Fatalf("rewritten markdown missing %q\ngot:\n%s", want, gotMD)
		}
	}

	// Missing local image must abort BEFORE posting the article.
	missingMD := filepath.Join(dir, "broken.md")
	if err := os.WriteFile(missingMD, []byte("![oops](./does-not-exist.png)"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeArticles := articleCalls.Load()
	if err := app.Run(context.Background(), []string{
		"article", "create", "--host", srv.URL, "--title", "Broken", "--file", missingMD,
	}); err == nil {
		t.Fatal("expected error for missing local image")
	}
	if articleCalls.Load() != beforeArticles {
		t.Fatal("article creation should abort before POST when a local image is missing")
	}

	// --no-upload-images bypasses auto-upload and preserves raw markdown.
	beforeUploads := uploadCalls.Load()
	out.Reset()
	if err := app.Run(context.Background(), []string{
		"article", "update", "art_1",
		"--host", srv.URL,
		"--file", missingMD,
		"--cover", "/article-cover.svg?style=tiles",
		"--no-upload-images",
	}); err != nil {
		t.Fatalf("article update --no-upload-images failed: %v", err)
	}
	if uploadCalls.Load() != beforeUploads {
		t.Fatal("--no-upload-images must not upload images")
	}
	if lastMethod != http.MethodPatch || lastPath != "/open/v1/me/articles/art_1" {
		t.Fatalf("unexpected patch target: %s %s", lastMethod, lastPath)
	}
	if got, _ := lastArticlePayload["contentMd"].(string); got != "![oops](./does-not-exist.png)" {
		t.Fatalf("expected raw markdown preserved, got %q", got)
	}
}

func TestCollectionCreateAndUpdateCoverUpload(t *testing.T) {
	var uploaded bool
	var lastMethod, lastPath string
	var lastPayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/open/v1/uploads":
			uploaded = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "ok",
				"data": map[string]any{"key": "k/col", "url": "https://cdn.decrypthub.test/u/col-cover.png"},
			})
		case (r.Method == http.MethodPost && r.URL.Path == "/open/v1/me/collections") ||
			(r.Method == http.MethodPatch && r.URL.Path == "/open/v1/me/collections/col_1"):
			lastMethod = r.Method
			lastPath = r.URL.Path
			body, _ := io.ReadAll(r.Body)
			lastPayload = map[string]any{}
			_ = json.Unmarshal(body, &lastPayload)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "ok", "data": map[string]any{"id": "col_1", "ok": true}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("DECRYPTHUB_API_KEY", "dhk_test_col_cover")
	coverPath := filepath.Join(t.TempDir(), "col.png")
	if err := os.WriteFile(coverPath, samplePNGBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	app := &App{In: strings.NewReader(""), Out: &out, Err: &errBuf}
	if err := app.Run(context.Background(), []string{
		"collection", "create", "--host", srv.URL, "--title", "My Series", "--cover", coverPath,
	}); err != nil {
		t.Fatalf("collection create failed: %v", err)
	}
	if !uploaded || lastMethod != http.MethodPost || lastPath != "/open/v1/me/collections" || lastPayload["coverUrl"] != "https://cdn.decrypthub.test/u/col-cover.png" {
		t.Fatalf("unexpected collection create state: uploaded=%v method=%s path=%s payload=%v", uploaded, lastMethod, lastPath, lastPayload)
	}

	uploaded = false
	out.Reset()
	if err := app.Run(context.Background(), []string{
		"collection", "update", "col_1", "--host", srv.URL, "--title", "Renamed", "--cover", coverPath,
	}); err != nil {
		t.Fatalf("collection update failed: %v", err)
	}
	if !uploaded || lastMethod != http.MethodPatch || lastPath != "/open/v1/me/collections/col_1" || lastPayload["title"] != "Renamed" || lastPayload["coverUrl"] != "https://cdn.decrypthub.test/u/col-cover.png" {
		t.Fatalf("unexpected collection update state: uploaded=%v method=%s path=%s payload=%v", uploaded, lastMethod, lastPath, lastPayload)
	}
}
