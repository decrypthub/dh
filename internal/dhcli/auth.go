package dhcli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const defaultCLIScopesCSV = "articles:read,posts:read,resources:read,articles:write,resources:write,collections:read,collections:write"

type cliTokenResp struct {
	Status      string   `json:"status,omitempty"`
	AccessToken string   `json:"access_token"`
	TokenType   string   `json:"token_type"`
	KeyID       string   `json:"key_id"`
	KeyName     string   `json:"key_name"`
	Prefix      string   `json:"prefix"`
	Scopes      []string `json:"scopes"`
	ExpiresAt   *string  `json:"expires_at"`
	User        struct {
		ID       string `json:"id"`
		Handle   string `json:"handle"`
		Nickname string `json:"nickname"`
	} `json:"user"`
}

func GeneratePKCE() (verifier, challenge string, err error) {
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomState() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func isLoopbackHost(host string) bool {
	h := host
	if strings.Contains(h, ":") {
		if parsed, err := url.Parse("http://" + h); err == nil {
			h = parsed.Hostname()
		}
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func validateSafeBrowserURL(raw string) error {
	if strings.ContainsAny(raw, "\r\n\t \x00") {
		return fmt.Errorf("unsafe browser URL (contains whitespace or control characters)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid browser URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" && u.Host != "" {
		return nil
	}
	if scheme == "http" && isLoopbackHost(u.Host) {
		return nil
	}
	return fmt.Errorf("refusing to open non-HTTPS browser URL scheme %q", u.Scheme)
}

func openBrowser(targetURL string) error {
	if err := validateSafeBrowserURL(targetURL); err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

func isHeadlessEnv() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return true
	}
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return true
	}
	return false
}

func defaultDeviceName() string {
	h, err := os.Hostname()
	if err != nil {
		return runtime.GOOS
	}
	h = strings.TrimSpace(h)
	if h == "" {
		return runtime.GOOS
	}
	return h
}

func parseCSVScopes(raw string) []string {
	out := []string{}
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (a *App) cmdAuth(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.printAuthHelp()
	}
	switch args[0] {
	case "login":
		return a.cmdAuthLogin(ctx, args[1:])
	case "list", "ls":
		return a.cmdAuthList(args[1:])
	case "switch", "use":
		return a.cmdAuthSwitch(args[1:])
	case "status":
		return a.cmdAuthStatus(ctx, args[1:])
	case "logout":
		return a.cmdAuthLogout(ctx, args[1:])
	case "-h", "--help", "help":
		return a.printAuthHelp()
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected login, list, switch, status, logout)", args[0])
	}
}

func (a *App) printAuthHelp() error {
	fmt.Fprintln(a.Out, `Usage: dh auth <command> [flags]

Commands:
  login             Sign in via browser (PKCE), device code (--device), or token (--with-token)
  list              List all logged-in accounts on this machine
  switch [handle]   Switch active account (toggles automatically if 2 accounts are saved)
  status            Show active account, scopes, and credential source
  logout [handle]   Revoke and remove the active account, a specific handle, or --all`)
	return nil
}

func (a *App) cmdAuthLogin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag, scopesFlag, nameFlag string
	var deviceMode, withToken, noBrowser, asJSON bool
	var expiresDays int
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL (default https://decrypthub.cn)")
	fs.StringVar(&scopesFlag, "scopes", defaultCLIScopesCSV, "Comma-separated Open API scopes to request")
	fs.StringVar(&nameFlag, "name", defaultDeviceName(), "Device label shown in /developer/keys")
	fs.IntVar(&expiresDays, "expires", 90, "Token expiry in days (30, 90, 180, 365)")
	fs.BoolVar(&deviceMode, "device", false, "Use headless device code flow (for SSH/containers)")
	fs.BoolVar(&withToken, "with-token", false, "Read an existing dhk_ API key from stdin")
	fs.BoolVar(&noBrowser, "no-browser", false, "Print authorization URL without opening a browser")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	host := ResolveHost(hostFlag)
	if withToken {
		return a.authLoginWithToken(ctx, host, asJSON)
	}
	if deviceMode || (!noBrowser && isHeadlessEnv()) {
		if !deviceMode {
			fmt.Fprintln(a.Err, "Detected headless/SSH environment; switching to device code login.")
		}
		return a.authLoginDevice(ctx, host, parseCSVScopes(scopesFlag), nameFlag, expiresDays, noBrowser, asJSON)
	}
	return a.authLoginPKCE(ctx, host, parseCSVScopes(scopesFlag), nameFlag, expiresDays, noBrowser, asJSON)
}

func (a *App) authLoginWithToken(ctx context.Context, host string, asJSON bool) error {
	scanner := bufio.NewScanner(a.In)
	var token string
	if scanner.Scan() {
		token = strings.TrimSpace(scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if !strings.HasPrefix(token, "dhk_") {
		return errors.New("invalid token: expected a dhk_ API key on stdin")
	}
	client := NewClient(host, token)
	var me struct {
		User struct {
			ID       string `json:"id"`
			Handle   string `json:"handle"`
			Nickname string `json:"nickname"`
		} `json:"user"`
		Key struct {
			ID        string   `json:"id"`
			Name      string   `json:"name"`
			Prefix    string   `json:"prefix"`
			Scopes    []string `json:"scopes"`
			ExpiresAt *string  `json:"expiresAt"`
		} `json:"key"`
	}
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/me", nil, &me, true); err != nil {
		return fmt.Errorf("verify token failed: %w", err)
	}
	exp := ""
	if me.Key.ExpiresAt != nil {
		exp = *me.Key.ExpiresAt
	}
	cred := HostCred{
		Token:     token,
		KeyID:     me.Key.ID,
		KeyName:   me.Key.Name,
		Prefix:    me.Key.Prefix,
		Handle:    me.User.Handle,
		Nickname:  me.User.Nickname,
		Scopes:    me.Key.Scopes,
		ExpiresAt: exp,
	}
	if err := SaveHostCredential(host, cred); err != nil {
		return err
	}
	return a.printLoginSuccess(host, cred, asJSON)
}

func (a *App) authLoginPKCE(ctx context.Context, host string, scopes []string, deviceName string, expiresDays int, noBrowser, asJSON bool) error {
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return err
	}
	state, err := randomState()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("failed to start local callback listener: %w", err)
	}
	defer ln.Close()

	addr := ln.Addr().(*net.TCPAddr)
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", addr.Port)

	type cbResult struct {
		code string
		err  error
	}
	resultCh := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		if q.Get("state") != state {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, callbackHTML("授权校验失败", "状态参数不匹配，请回到终端重新运行 dh auth login。", false))
			select {
			case resultCh <- cbResult{err: errors.New("state mismatch on callback")}:
			default:
			}
			return
		}
		if errMsg := q.Get("error"); errMsg != "" {
			_, _ = io.WriteString(w, callbackHTML("已取消授权", "你已取消本次 CLI 登录，可以关闭此页面。", false))
			select {
			case resultCh <- cbResult{err: fmt.Errorf("authorization cancelled (%s)", sanitizeTerminalText(errMsg, 64))}:
			default:
			}
			return
		}
		code := q.Get("code")
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, callbackHTML("授权未完成", "未收到授权码，请回到终端重试。", false))
			select {
			case resultCh <- cbResult{err: errors.New("missing authorization code")}:
			default:
			}
			return
		}
		_, _ = io.WriteString(w, callbackHTML("DecryptHub CLI 登录成功", "授权已完成，你可以关闭此标签页并返回终端。", true))
		select {
		case resultCh <- cbResult{code: code}:
		default:
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	q := url.Values{}
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if len(scopes) > 0 {
		q.Set("scopes", strings.Join(scopes, ","))
	}
	if strings.TrimSpace(deviceName) != "" {
		q.Set("device", strings.TrimSpace(deviceName))
	}
	if expiresDays > 0 {
		q.Set("expires", strconv.Itoa(expiresDays))
	}
	authURL := host + "/cli/authorize?" + q.Encode()

	fmt.Fprintf(a.Err, "Opening browser to authorize DecryptHub CLI:\n  %s\n\nWaiting for confirmation in browser (Ctrl+C to cancel)...\n", authURL)
	if !noBrowser {
		_ = openBrowser(authURL)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var code string
	select {
	case <-waitCtx.Done():
		return errors.New("timed out waiting for browser authorization (tip: try `dh auth login --device`)")
	case res := <-resultCh:
		if res.err != nil {
			return res.err
		}
		code = res.code
	}

	client := NewClient(host, "")
	var tok cliTokenResp
	_, err = client.DoJSON(ctx, http.MethodPost, "/auth/cli/token", map[string]string{
		"code":          code,
		"code_verifier": verifier,
		"redirect_uri":  redirectURI,
	}, &tok, false)
	if err != nil {
		return fmt.Errorf("token exchange failed: %w", err)
	}
	return a.persistCLIToken(host, tok, asJSON)
}

func (a *App) authLoginDevice(ctx context.Context, host string, scopes []string, deviceName string, expiresDays int, noBrowser, asJSON bool) error {
	client := NewClient(host, "")
	var start struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	_, err := client.DoJSON(ctx, http.MethodPost, "/auth/cli/device/start", map[string]any{
		"scopes":          scopes,
		"device_name":     deviceName,
		"expires_in_days": expiresDays,
	}, &start, false)
	if err != nil {
		return fmt.Errorf("start device login failed: %w", err)
	}
	if start.Interval < 2 {
		start.Interval = 3
	}
	if start.ExpiresIn < 30 {
		start.ExpiresIn = 600
	}

	if err := validateSafeBrowserURL(start.VerificationURI); err != nil {
		return fmt.Errorf("invalid verification_uri from server: %w", err)
	}
	fmt.Fprintf(a.Err, "1. Open this URL in any browser:\n   %s\n2. Confirm the code matches: %s\n\nWaiting for authorization...\n", start.VerificationURI, sanitizeTerminalText(start.UserCode, 32))
	if !noBrowser && !isHeadlessEnv() {
		_ = openBrowser(start.VerificationURI)
	}

	deadline := time.Now().Add(time.Duration(start.ExpiresIn) * time.Second)
	ticker := time.NewTicker(time.Duration(start.Interval) * time.Second)
	defer ticker.Stop()

	for {
		if time.Now().After(deadline) {
			return errors.New("device code expired; please run `dh auth login --device` again")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		var tok cliTokenResp
		_, err := client.DoJSON(ctx, http.MethodPost, "/auth/cli/device/token", map[string]string{
			"device_code": start.DeviceCode,
		}, &tok, false)
		if err != nil {
			return err
		}
		switch tok.Status {
		case "pending":
			continue
		case "denied":
			return errors.New("authorization was declined in browser")
		case "approved":
			return a.persistCLIToken(host, tok, asJSON)
		default:
			return fmt.Errorf("unexpected device auth status %q", tok.Status)
		}
	}
}

func (a *App) persistCLIToken(host string, tok cliTokenResp, asJSON bool) error {
	exp := ""
	if tok.ExpiresAt != nil {
		exp = *tok.ExpiresAt
	}
	cred := HostCred{
		Token:     tok.AccessToken,
		KeyID:     tok.KeyID,
		KeyName:   tok.KeyName,
		Prefix:    tok.Prefix,
		Handle:    tok.User.Handle,
		Nickname:  tok.User.Nickname,
		Scopes:    tok.Scopes,
		ExpiresAt: exp,
	}
	if err := SaveHostCredential(host, cred); err != nil {
		return err
	}
	return a.printLoginSuccess(host, cred, asJSON)
}

func (a *App) printLoginSuccess(host string, cred HostCred, asJSON bool) error {
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"authenticated": true,
			"host":          host,
			"handle":        cred.Handle,
			"nickname":      cred.Nickname,
			"keyName":       cred.KeyName,
			"prefix":        cred.Prefix,
			"scopes":        cred.Scopes,
			"expiresAt":     cred.ExpiresAt,
		})
	}
	fmt.Fprintf(a.Out, "✓ Logged in to %s as %s (@%s)\n", host, cred.Nickname, cred.Handle)
	fmt.Fprintf(a.Out, "  Key:    %s (%s)\n", cred.KeyName, cred.Prefix)
	fmt.Fprintf(a.Out, "  Scopes: %s\n", strings.Join(cred.Scopes, ", "))
	if cred.ExpiresAt != "" {
		fmt.Fprintf(a.Out, "  Expiry: %s\n", cred.ExpiresAt)
	}
	return nil
}

func (a *App) cmdAuthList(args []string) error {
	fs := flag.NewFlagSet("auth list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host := ResolveHost(hostFlag)
	accounts, err := ListHostAccounts(host)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{"host": host, "accounts": accounts})
	}
	if len(accounts) == 0 {
		fmt.Fprintf(a.Out, "No accounts logged in for %s.\nRun `dh auth login` to sign in.\n", host)
		return nil
	}
	fmt.Fprintf(a.Out, "Logged-in accounts for %s:\n", host)
	for _, acc := range accounts {
		mark := " "
		if acc.Active {
			mark = "*"
		}
		fmt.Fprintf(a.Out, " %s @%-20s  %s  (%s)\n", mark, acc.Handle, acc.Nickname, acc.Prefix)
	}
	if len(accounts) > 1 {
		fmt.Fprintln(a.Out, "\nSwitch account with: dh auth switch <handle>")
	}
	return nil
}

func (a *App) cmdAuthSwitch(args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true})
	fs := flag.NewFlagSet("auth switch", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	host := ResolveHost(hostFlag)
	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	cred, err := SwitchHostAccount(host, target)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":       true,
			"host":     host,
			"handle":   cred.Handle,
			"nickname": cred.Nickname,
			"prefix":   cred.Prefix,
			"scopes":   cred.Scopes,
		})
	}
	fmt.Fprintf(a.Out, "✓ Switched active account for %s to %s (@%s)\n", host, cred.Nickname, cred.Handle)
	return nil
}

func (a *App) cmdAuthStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("auth status", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host := ResolveHost(hostFlag)
	token, source, _, err := ResolveAuthFor(host, a.AccountFlag)
	if err != nil {
		return err
	}
	accounts, _ := ListHostAccounts(host)
	if token == "" {
		if asJSON {
			return writeJSON(a.Out, map[string]any{"authenticated": false, "host": host, "accounts": accounts})
		}
		fmt.Fprintf(a.Out, "Not logged in to %s.\nRun `dh auth login` to sign in.\n", host)
		return nil
	}
	client := NewClient(host, token)
	var me struct {
		User struct {
			ID       string `json:"id"`
			Handle   string `json:"handle"`
			Nickname string `json:"nickname"`
		} `json:"user"`
		Key struct {
			ID        string   `json:"id"`
			Name      string   `json:"name"`
			Prefix    string   `json:"prefix"`
			Scopes    []string `json:"scopes"`
			ExpiresAt *string  `json:"expiresAt"`
		} `json:"key"`
	}
	if _, err := client.DoJSON(ctx, http.MethodGet, "/open/v1/me", nil, &me, true); err != nil {
		return fmt.Errorf("stored credential check failed (%s): %w", source, err)
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"authenticated": true,
			"host":          host,
			"source":        source,
			"user":          me.User,
			"key":           me.Key,
			"accounts":      accounts,
		})
	}
	fmt.Fprintf(a.Out, "✓ Logged in to %s as %s (@%s)\n", host, me.User.Nickname, me.User.Handle)
	fmt.Fprintf(a.Out, "  Source: %s\n", source)
	fmt.Fprintf(a.Out, "  Key:    %s (%s)\n", me.Key.Name, me.Key.Prefix)
	fmt.Fprintf(a.Out, "  Scopes: %s\n", strings.Join(me.Key.Scopes, ", "))
	if me.Key.ExpiresAt != nil && *me.Key.ExpiresAt != "" {
		fmt.Fprintf(a.Out, "  Expiry: %s\n", *me.Key.ExpiresAt)
	}
	others := []string{}
	for _, acc := range accounts {
		if NormalizeAccountKey(acc.Handle) != NormalizeAccountKey(me.User.Handle) {
			others = append(others, "@"+acc.Handle)
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(a.Out, "  Other accounts: %s (switch with `dh auth switch <handle>`)\n", strings.Join(others, ", "))
	}
	return nil
}

func (a *App) cmdAuthLogout(ctx context.Context, args []string) error {
	reordered := reorderFlags(args, map[string]bool{"--host": true})
	fs := flag.NewFlagSet("auth logout", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var hostFlag string
	var allFlag, asJSON bool
	fs.StringVar(&hostFlag, "host", "", "DecryptHub host URL")
	fs.BoolVar(&allFlag, "all", false, "Log out and revoke all accounts for this host")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	host := ResolveHost(hostFlag)

	if allFlag {
		cfg, err := LoadCredentials()
		if err != nil {
			return err
		}
		bucket := cfg.Accounts[host]
		revokedHandles := []string{}
		for _, cred := range bucket.Items {
			if cred.Token != "" {
				client := NewClient(host, cred.Token)
				if _, err := client.DoJSON(ctx, http.MethodPost, "/open/v1/auth/revoke", nil, nil, true); err == nil {
					revokedHandles = append(revokedHandles, cred.Handle)
				}
			}
		}
		if err := DeleteHostCredential(host); err != nil {
			return err
		}
		if asJSON {
			return writeJSON(a.Out, map[string]any{"ok": true, "host": host, "all": true, "revoked": revokedHandles})
		}
		fmt.Fprintf(a.Out, "✓ Logged out of all accounts for %s.\n", host)
		return nil
	}

	target := a.AccountFlag
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	removed, existed, nextActive, err := DeleteHostAccount(host, target)
	if err != nil {
		return err
	}
	revoked := false
	if existed && removed.Token != "" {
		client := NewClient(host, removed.Token)
		if _, err := client.DoJSON(ctx, http.MethodPost, "/open/v1/auth/revoke", nil, nil, true); err == nil {
			revoked = true
		}
	}
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"ok":              true,
			"host":            host,
			"handle":          removed.Handle,
			"revokedOnServer": revoked,
			"nextActive":      nextActive,
		})
	}
	if !existed {
		if target != "" {
			return fmt.Errorf("account @%s is not logged in for %s", NormalizeAccountKey(target), host)
		}
		fmt.Fprintf(a.Out, "No active account stored for %s.\n", host)
		return nil
	}
	if revoked {
		fmt.Fprintf(a.Out, "✓ Logged out @%s from %s and revoked CLI key on server.\n", removed.Handle, host)
	} else {
		fmt.Fprintf(a.Out, "✓ Removed local credentials for @%s on %s.\n", removed.Handle, host)
	}
	if nextActive != "" {
		fmt.Fprintf(a.Out, "  Active account switched to @%s.\n", nextActive)
	}
	return nil
}

func callbackHTML(title, message string, success bool) string {
	escTitle := html.EscapeString(title)
	escMessage := html.EscapeString(message)
	sealClass := "seal fail"
	sealIcon := `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>`
	cmdHint := "dh auth login"
	statusTag := "INCOMPLETE"
	if success {
		sealClass = "seal ok"
		sealIcon = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`
		cmdHint = "dh auth status"
		statusTag = "AUTHORIZED"
	}
	const ravenSVG = `<svg width="18" height="18" viewBox="0 0 281 251" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M8,36L4,46L19,45L33,48L41,48L50,50L50,52L53,51L55,53L54,56L58,57L57,65L59,66L58,72L54,78L56,77L60,78L56,90L54,93L49,97L53,97L57,95L60,92L60,95L58,98L55,107L55,112L54,114L56,110L60,109L58,115L58,129L61,138L62,127L64,121L66,119L68,121L68,132L70,141L77,158L82,165L80,156L81,137L84,147L90,158L92,160L100,177L101,181L101,188L103,182L103,169L101,163L102,159L106,164L110,172L109,166L111,165L124,178L127,184L127,189L110,205L106,207L96,206L90,207L86,211L86,215L89,212L95,213L125,212L128,211L154,211L165,212L169,214L168,210L165,207L146,204L156,196L163,189L164,194L167,186L169,188L171,180L175,180L184,183L191,187L205,202L223,227L232,236L238,240L247,244L257,246L266,246L268,245L268,242L264,237L267,236L276,237L276,233L263,220L236,189L239,189L247,193L249,193L256,197L265,200L273,201L258,185L228,157L231,156L234,158L239,159L239,156L237,151L224,134L207,115L196,95L188,84L176,73L160,64L158,62L155,61L150,56L145,46L147,46L139,37L142,36L146,38L129,21L127,20L130,19L128,17L122,14L120,12L106,6L95,4L79,5L69,8L61,15L50,17L44,17L27,22L16,28Z"/></svg>`
	return fmt.Sprintf(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>%s · DecryptHub CLI</title><style>:root{--paper:#ffffff;--ink:#17191c;--soft:#60656b;--wash:#f2f4f5;--rule:#e1e4e7;--pos:#147451;--pos-bg:#ebf6f1;--err:#bd2531;--err-bg:#fdf0f1}@media(prefers-color-scheme:dark){:root{--paper:#111315;--ink:#f1f3f5;--soft:#a6adb4;--wash:#1c2024;--rule:#2d3339;--pos:#4ac697;--pos-bg:rgba(74,198,151,.14);--err:#fa7983;--err-bg:rgba(250,121,131,.14)}}*{box-sizing:border-box}body{margin:0;min-height:100vh;padding:24px;display:flex;align-items:center;justify-content:center;background:var(--wash);color:var(--ink);font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Noto Sans SC",sans-serif;-webkit-font-smoothing:antialiased}.card{width:100%%;max-width:440px;background:var(--paper);border:1px solid var(--rule);border-radius:14px;padding:28px}.head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding-bottom:18px;margin-bottom:22px;border-bottom:1px solid var(--rule)}.brand{display:inline-flex;align-items:center;gap:8px;font-size:13px;font-weight:700;letter-spacing:-.01em}.tag{font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;font-size:11px;font-weight:600;color:var(--soft);letter-spacing:.06em}.seal{width:44px;height:44px;border-radius:999px;display:inline-flex;align-items:center;justify-content:center;margin-bottom:14px}.seal.ok{color:var(--pos);background:var(--pos-bg)}.seal.fail{color:var(--err);background:var(--err-bg)}h1{margin:0 0 8px;font-size:20px;font-weight:680;letter-spacing:-.02em;line-height:1.3}p{margin:0;font-size:14px;line-height:1.65;color:var(--soft)}.cmd{margin-top:20px;padding:11px 14px;border-radius:9px;border:1px solid var(--rule);background:var(--wash);font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;font-size:12.5px;color:var(--ink)}.cmd span{color:var(--soft);user-select:none;margin-right:8px}.foot{margin-top:16px;font-size:12px;color:var(--soft)}</style></head><body><main class="card"><div class="head"><span class="brand">%s<span>DecryptHub CLI</span></span><span class="tag">%s</span></div><div class="%s">%s</div><h1>%s</h1><p>%s</p><div class="cmd"><span>$</span>%s</div><p class="foot">127.0.0.1 · Localhost OAuth Callback</p></main></body></html>`,
		escTitle, ravenSVG, statusTag, sealClass, sealIcon, escTitle, escMessage, cmdHint)
}
