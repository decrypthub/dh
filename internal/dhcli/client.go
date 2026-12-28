package dhcli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type APIError struct {
	HTTPStatus int
	Code       int
	Message    string
	RequestID  string
	RetryAfter string
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.HTTPStatus)
	}
	if e.RetryAfter != "" {
		return fmt.Sprintf("HTTP %d: %s (retry after %ss)", e.HTTPStatus, msg, e.RetryAfter)
	}
	return fmt.Sprintf("HTTP %d: %s", e.HTTPStatus, msg)
}

type Client struct {
	Host       string
	Token      string
	HTTP       *http.Client
	resolveErr error
}

func NewClient(host, token string) *Client {
	return &Client{
		Host:  NormalizeHost(host),
		Token: strings.TrimSpace(token),
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if len(via) > 0 {
					prev := via[0].URL
					// Never allow downgrading HTTPS to plaintext HTTP on redirect.
					if strings.EqualFold(prev.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
						return fmt.Errorf("refusing insecure redirect from %s to %s", prev.Scheme, req.URL.Scheme)
					}
					// Never forward credentials across origins.
					if !strings.EqualFold(req.URL.Host, prev.Host) {
						req.Header.Del("Authorization")
						req.Header.Del("X-API-Key")
					}
				}
				return nil
			},
		},
	}
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "dhcli-" + hex.EncodeToString(b[:])
}

type apiEnvelope struct {
	Code int             `json:"code"`
	Data json.RawMessage `json:"data"`
	Msg  string          `json:"msg"`
}

func (c *Client) DoJSON(ctx context.Context, method, path string, body any, dst any, auth bool) (http.Header, error) {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	isWrite := method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut || method == http.MethodDelete
	idemKey := ""
	if isWrite && strings.HasPrefix(path, "/open/v1/") {
		idemKey = newIdempotencyKey()
	}

	target := c.Host + path
	if err := validateEndpointURL(target); err != nil {
		return nil, err
	}
	var lastErr error
	maxAttempts := 1
	if method == http.MethodGet || idemKey != "" {
		maxAttempts = 3
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, reader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "decrypthub-cli/"+Version)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		if auth {
			if c.resolveErr != nil {
				return nil, c.resolveErr
			}
			if c.Token == "" {
				return nil, &APIError{HTTPStatus: 401, Code: 401, Message: "未登录：请先运行 `dh auth login` 或设置 DECRYPTHUB_API_KEY"}
			}
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}

		resp, err := c.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 500 && attempt+1 < maxAttempts {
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
			code := env.Code
			if code == 0 {
				code = resp.StatusCode
			}
			return resp.Header, &APIError{
				HTTPStatus: resp.StatusCode,
				Code:       code,
				Message:    msg,
				RequestID:  resp.Header.Get("X-Request-Id"),
				RetryAfter: resp.Header.Get("Retry-After"),
			}
		}
		if dst != nil {
			targetBytes := raw
			if parsed && len(env.Data) > 0 {
				targetBytes = env.Data
			}
			if rawPtr, ok := dst.(*json.RawMessage); ok {
				cp := make(json.RawMessage, len(targetBytes))
				copy(cp, targetBytes)
				*rawPtr = cp
			} else if err := json.Unmarshal(targetBytes, dst); err != nil {
				return resp.Header, fmt.Errorf("decode response: %w", err)
			}
		}
		return resp.Header, nil
	}
	return nil, lastErr
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" && u.Host != "" {
		return nil
	}
	if scheme == "http" && isLoopbackHost(u.Host) {
		return nil
	}
	return fmt.Errorf("refusing insecure non-HTTPS connection to %q (use https://, or http:// only for localhost/127.0.0.1)", u.Host)
}

func (c *Client) FetchBytes(ctx context.Context, fullOrRel string) ([]byte, error) {
	u := fullOrRel
	if strings.HasPrefix(u, "/") {
		u = c.Host + u
	}
	if err := validateEndpointURL(u); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "decrypthub-cli/"+Version)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &APIError{HTTPStatus: resp.StatusCode, Code: resp.StatusCode, Message: strings.TrimSpace(string(body))}
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}
