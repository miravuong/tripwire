// Package vault is a minimal client for the two things Tripwire needs from
// HashiCorp Vault: logging in, and reading and writing KV v2 secrets.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultKVMount  = "secret"
	maxResponseSize = 1 << 20
)

// Config holds the Vault connection settings. Either Token or both RoleID and
// SecretID must be set; AppRole wins when both are present.
type Config struct {
	Addr     string
	Token    string
	RoleID   string
	SecretID string
	KVMount  string
}

// ConfigFromEnv reads VAULT_ADDR, VAULT_TOKEN, VAULT_ROLE_ID, VAULT_SECRET_ID
// and VAULT_KV_MOUNT.
func ConfigFromEnv() Config {
	get := func(key string) string { return strings.TrimSpace(os.Getenv(key)) }
	return Config{
		Addr:     get("VAULT_ADDR"),
		Token:    get("VAULT_TOKEN"),
		RoleID:   get("VAULT_ROLE_ID"),
		SecretID: get("VAULT_SECRET_ID"),
		KVMount:  get("VAULT_KV_MOUNT"),
	}
}

// Client reads and writes KV v2 secrets.
type Client struct {
	http *http.Client
	cfg  Config
	now  func() time.Time

	mu          sync.Mutex
	token       string
	tokenExpiry time.Time
}

func NewClient(httpClient *http.Client, cfg Config) (*Client, error) {
	addr, err := url.Parse(cfg.Addr)
	if err != nil || addr.Host == "" || (addr.Scheme != "http" && addr.Scheme != "https") {
		return nil, errors.New("vault: VAULT_ADDR must be an http(s) URL")
	}
	if cfg.Token == "" && (cfg.RoleID == "" || cfg.SecretID == "") {
		return nil, errors.New("vault: set VAULT_ROLE_ID and VAULT_SECRET_ID, or VAULT_TOKEN")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.KVMount == "" {
		cfg.KVMount = defaultKVMount
	}
	cfg.Addr = strings.TrimRight(cfg.Addr, "/")
	cfg.KVMount = strings.Trim(cfg.KVMount, "/")
	return &Client{http: httpClient, cfg: cfg, now: time.Now}, nil
}

// Read returns the latest version of the secret at path, or nil if there is
// none.
func (c *Client) Read(ctx context.Context, path string) (map[string]string, error) {
	token, err := c.login(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	status, err := c.do(ctx, http.MethodGet, c.dataPath(path), token, nil, &out)
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vault: read %s: %w", path, err)
	}
	return out.Data.Data, nil
}

// Write stores data as a new version of the secret at path.
func (c *Client) Write(ctx context.Context, path string, data map[string]string) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	if _, err := c.do(ctx, http.MethodPost, c.dataPath(path), token, map[string]any{"data": data}, nil); err != nil {
		return fmt.Errorf("vault: write %s: %w", path, err)
	}
	return nil
}

func (c *Client) dataPath(path string) string {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return c.cfg.KVMount + "/data/" + strings.Join(segments, "/")
}

// login returns a usable token, exchanging the AppRole credentials for a new
// one when the cached token is close to expiring.
func (c *Client) login(ctx context.Context) (string, error) {
	if c.cfg.RoleID == "" || c.cfg.SecretID == "" {
		return c.cfg.Token, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.tokenExpiry) {
		return c.token, nil
	}

	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	body := map[string]string{"role_id": c.cfg.RoleID, "secret_id": c.cfg.SecretID}
	if _, err := c.do(ctx, http.MethodPost, "auth/approle/login", "", body, &out); err != nil {
		return "", fmt.Errorf("vault: approle login: %w", err)
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("vault: approle login returned no token")
	}
	c.token = out.Auth.ClientToken
	// Renew at half the lease so a token never expires partway through a rotation.
	c.tokenExpiry = c.now().Add(time.Duration(out.Auth.LeaseDuration) * time.Second / 2)
	return c.token, nil
}

// do performs one API call. Errors carry the status code only: response bodies
// are never included because they may echo secret material.
func (c *Client) do(ctx context.Context, method, path, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.Addr+"/v1/"+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(out); err != nil {
		return resp.StatusCode, errors.New("invalid JSON response")
	}
	return resp.StatusCode, nil
}
