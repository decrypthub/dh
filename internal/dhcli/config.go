package dhcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Version is overridden at release build time via -ldflags.
var Version = "0.3.5"

const DefaultHost = "https://decrypthub.cn"

type CredentialsFile struct {
	DefaultHost string                  `json:"defaultHost,omitempty"`
	Hosts       map[string]HostCred     `json:"hosts,omitempty"`
	Accounts    map[string]HostAccounts `json:"accounts,omitempty"`
}

type HostAccounts struct {
	Active string              `json:"active,omitempty"`
	Items  map[string]HostCred `json:"items,omitempty"`
}

type HostCred struct {
	Token     string   `json:"token"`
	KeyID     string   `json:"keyId,omitempty"`
	KeyName   string   `json:"keyName,omitempty"`
	Prefix    string   `json:"prefix,omitempty"`
	Handle    string   `json:"handle,omitempty"`
	Nickname  string   `json:"nickname,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	UpdatedAt string   `json:"updatedAt,omitempty"`
}

type AccountSummary struct {
	Handle    string   `json:"handle"`
	Nickname  string   `json:"nickname,omitempty"`
	KeyName   string   `json:"keyName,omitempty"`
	Prefix    string   `json:"prefix,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	Active    bool     `json:"active"`
}

func NormalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultHost
	}
	raw = strings.TrimRight(raw, "/")
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	return raw
}

func NormalizeAccountKey(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "@")
	return s
}

func accountKeyFor(cred HostCred) string {
	if k := NormalizeAccountKey(cred.Handle); k != "" {
		return k
	}
	if k := NormalizeAccountKey(cred.Prefix); k != "" {
		return k
	}
	return "default"
}

func ConfigDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("DECRYPTHUB_CONFIG_DIR")); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".decrypthub"), nil
}

func CredentialsPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "credentials.json"), nil
}

func normalizeCredentials(cfg *CredentialsFile) {
	if cfg.Hosts == nil {
		cfg.Hosts = map[string]HostCred{}
	}
	if cfg.Accounts == nil {
		cfg.Accounts = map[string]HostAccounts{}
	}
	// Migrate legacy v0.1.0 single-account Hosts entries into Accounts seamlessly.
	for host, legacy := range cfg.Hosts {
		if strings.TrimSpace(legacy.Token) == "" {
			continue
		}
		h := NormalizeHost(host)
		bucket := cfg.Accounts[h]
		if bucket.Items == nil {
			bucket.Items = map[string]HostCred{}
		}
		if len(bucket.Items) == 0 {
			key := accountKeyFor(legacy)
			bucket.Items[key] = legacy
			bucket.Active = key
			cfg.Accounts[h] = bucket
		}
	}
	// Keep active pointers valid and mirror active account to Hosts for backward compatibility.
	for host, bucket := range cfg.Accounts {
		if len(bucket.Items) == 0 {
			delete(cfg.Accounts, host)
			delete(cfg.Hosts, host)
			continue
		}
		if _, ok := bucket.Items[bucket.Active]; !ok {
			keys := sortedAccountKeys(bucket.Items)
			bucket.Active = keys[0]
			cfg.Accounts[host] = bucket
		}
		cfg.Hosts[host] = bucket.Items[bucket.Active]
	}
}

func sortedAccountKeys(items map[string]HostCred) []string {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func LoadCredentials() (*CredentialsFile, error) {
	path, err := CredentialsPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &CredentialsFile{
			Hosts:    map[string]HostCred{},
			Accounts: map[string]HostAccounts{},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg CredentialsFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	normalizeCredentials(&cfg)
	return &cfg, nil
}

func SaveCredentials(cfg *CredentialsFile) error {
	normalizeCredentials(cfg)
	path, err := CredentialsPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmpFile, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanupTmp()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(0o600); err != nil {
			cleanupTmp()
			return err
		}
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func ResolveHost(flagHost string) string {
	if strings.TrimSpace(flagHost) != "" {
		return NormalizeHost(flagHost)
	}
	if envHost := strings.TrimSpace(os.Getenv("DECRYPTHUB_HOST")); envHost != "" {
		return NormalizeHost(envHost)
	}
	if cfg, err := LoadCredentials(); err == nil && strings.TrimSpace(cfg.DefaultHost) != "" {
		return NormalizeHost(cfg.DefaultHost)
	}
	return DefaultHost
}

// ResolveAuth resolves the active token for host without an explicit --account override.
func ResolveAuth(host string) (token string, source string, cred HostCred) {
	tok, src, c, _ := ResolveAuthFor(host, "")
	return tok, src, c
}

// ResolveAuthFor resolves credentials for an explicitly targeted host with precedence:
//  1. Explicit --account flag (or DECRYPTHUB_ACCOUNT env var) -> stored account on host
//  2. DECRYPTHUB_API_KEY env var -> source "env"
//  3. Active stored account on host -> source "file"
func ResolveAuthFor(host, accountFlag string) (token string, source string, cred HostCred, err error) {
	return ResolveAuthForHost(host, accountFlag, true)
}

// ResolveAuthForHost resolves credentials with explicit control over whether
// DECRYPTHUB_API_KEY may be sent to host. Callers handling hosts loaded from
// untrusted metadata (e.g. lockfiles or manifests) should pass allowEnvKey=false.
func ResolveAuthForHost(host, accountFlag string, allowEnvKey bool) (token string, source string, cred HostCred, err error) {
	host = NormalizeHost(host)
	requested := NormalizeAccountKey(accountFlag)
	if requested == "" {
		requested = NormalizeAccountKey(os.Getenv("DECRYPTHUB_ACCOUNT"))
	}
	if requested != "" {
		cfg, loadErr := LoadCredentials()
		if loadErr != nil {
			return "", "", HostCred{}, loadErr
		}
		bucket := cfg.Accounts[host]
		if c, ok := bucket.Items[requested]; ok && strings.TrimSpace(c.Token) != "" {
			return c.Token, "file", c, nil
		}
		return "", "", HostCred{}, fmt.Errorf("account @%s is not logged in for %s (run `dh auth list` to see available accounts)", requested, host)
	}
	if allowEnvKey {
		if envKey := strings.TrimSpace(os.Getenv("DECRYPTHUB_API_KEY")); envKey != "" {
			return envKey, "env", HostCred{Token: envKey}, nil
		}
	}
	cfg, loadErr := LoadCredentials()
	if loadErr != nil {
		return "", "", HostCred{}, nil
	}
	bucket := cfg.Accounts[host]
	if c, ok := bucket.Items[bucket.Active]; ok && strings.TrimSpace(c.Token) != "" {
		return c.Token, "file", c, nil
	}
	return "", "", HostCred{}, nil
}

func SaveHostCredential(host string, cred HostCred) error {
	host = NormalizeHost(host)
	cfg, err := LoadCredentials()
	if err != nil {
		cfg = &CredentialsFile{Hosts: map[string]HostCred{}, Accounts: map[string]HostAccounts{}}
	}
	cred.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	bucket := cfg.Accounts[host]
	if bucket.Items == nil {
		bucket.Items = map[string]HostCred{}
	}
	key := accountKeyFor(cred)
	bucket.Items[key] = cred
	bucket.Active = key
	cfg.Accounts[host] = bucket
	cfg.Hosts[host] = cred
	cfg.DefaultHost = host
	return SaveCredentials(cfg)
}

func ListHostAccounts(host string) ([]AccountSummary, error) {
	host = NormalizeHost(host)
	cfg, err := LoadCredentials()
	if err != nil {
		return nil, err
	}
	bucket := cfg.Accounts[host]
	keys := sortedAccountKeys(bucket.Items)
	out := make([]AccountSummary, 0, len(keys))
	for _, k := range keys {
		c := bucket.Items[k]
		handle := c.Handle
		if handle == "" {
			handle = k
		}
		out = append(out, AccountSummary{
			Handle:    handle,
			Nickname:  c.Nickname,
			KeyName:   c.KeyName,
			Prefix:    c.Prefix,
			Scopes:    c.Scopes,
			ExpiresAt: c.ExpiresAt,
			Active:    k == bucket.Active,
		})
	}
	return out, nil
}

func SwitchHostAccount(host, target string) (HostCred, error) {
	host = NormalizeHost(host)
	cfg, err := LoadCredentials()
	if err != nil {
		return HostCred{}, err
	}
	bucket := cfg.Accounts[host]
	if len(bucket.Items) == 0 {
		return HostCred{}, fmt.Errorf("no logged-in accounts for %s (run `dh auth login`)", host)
	}

	key := NormalizeAccountKey(target)
	if key == "" {
		// Convenience toggle when exactly 2 accounts are logged in.
		if len(bucket.Items) == 2 {
			for k := range bucket.Items {
				if k != bucket.Active {
					key = k
					break
				}
			}
		} else {
			return HostCred{}, fmt.Errorf("specify an account handle to switch to (available: %s)", strings.Join(sortedAccountKeys(bucket.Items), ", "))
		}
	}
	cred, ok := bucket.Items[key]
	if !ok {
		return HostCred{}, fmt.Errorf("account @%s not found for %s (available: %s)", key, host, strings.Join(sortedAccountKeys(bucket.Items), ", "))
	}
	bucket.Active = key
	cfg.Accounts[host] = bucket
	cfg.Hosts[host] = cred
	cfg.DefaultHost = host
	if err := SaveCredentials(cfg); err != nil {
		return HostCred{}, err
	}
	return cred, nil
}

// DeleteHostAccount removes one account (or the active account if target is empty) and returns
// the removed credential plus the new active handle (if any remains).
func DeleteHostAccount(host, target string) (removed HostCred, existed bool, nextActive string, err error) {
	host = NormalizeHost(host)
	cfg, err := LoadCredentials()
	if err != nil {
		return HostCred{}, false, "", err
	}
	bucket := cfg.Accounts[host]
	if len(bucket.Items) == 0 {
		return HostCred{}, false, "", nil
	}
	key := NormalizeAccountKey(target)
	if key == "" {
		key = bucket.Active
	}
	cred, ok := bucket.Items[key]
	if !ok {
		return HostCred{}, false, bucket.Active, nil
	}
	delete(bucket.Items, key)
	if len(bucket.Items) == 0 {
		delete(cfg.Accounts, host)
		delete(cfg.Hosts, host)
		if cfg.DefaultHost == host {
			cfg.DefaultHost = ""
			for k := range cfg.Accounts {
				cfg.DefaultHost = k
				break
			}
		}
		nextActive = ""
	} else {
		if bucket.Active == key {
			keys := sortedAccountKeys(bucket.Items)
			bucket.Active = keys[0]
		}
		cfg.Accounts[host] = bucket
		cfg.Hosts[host] = bucket.Items[bucket.Active]
		nextActive = bucket.Active
	}
	if err := SaveCredentials(cfg); err != nil {
		return HostCred{}, false, "", err
	}
	return cred, true, nextActive, nil
}

// DeleteHostCredential removes all accounts for host.
func DeleteHostCredential(host string) error {
	host = NormalizeHost(host)
	cfg, err := LoadCredentials()
	if err != nil {
		return err
	}
	delete(cfg.Accounts, host)
	delete(cfg.Hosts, host)
	if cfg.DefaultHost == host {
		cfg.DefaultHost = ""
		for k := range cfg.Accounts {
			cfg.DefaultHost = k
			break
		}
	}
	return SaveCredentials(cfg)
}
