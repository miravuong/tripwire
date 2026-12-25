package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeVault implements AppRole login and a KV v2 mount at "secret".
type fakeVault struct {
	logins  int
	secrets map[string]json.RawMessage
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/auth/approle/login" {
		f.logins++
		w.Write([]byte(`{"auth":{"client_token":"issued","lease_duration":3600}}`))
		return
	}
	if r.Header.Get("X-Vault-Token") != "issued" {
		http.Error(w, "permission denied: secret-detail", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Data json.RawMessage `json:"data"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		f.secrets[r.URL.Path] = body.Data
		w.Write([]byte(`{"data":{"version":1}}`))
	case http.MethodGet:
		data, ok := f.secrets[r.URL.Path]
		if !ok {
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": data}})
	}
}

func newTestClient(t *testing.T, cfg Config) (*Client, *fakeVault) {
	t.Helper()
	fake := &fakeVault{secrets: map[string]json.RawMessage{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	cfg.Addr = srv.URL + "/"
	client, err := NewClient(srv.Client(), cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client, fake
}

func TestWriteThenReadWithAppRole(t *testing.T) {
	client, fake := newTestClient(t, Config{RoleID: "r", SecretID: "s"})
	now := time.Now()
	client.now = func() time.Time { return now }
	ctx := context.Background()

	if got, err := client.Read(ctx, "tripwire/aws/svc"); err != nil || got != nil {
		t.Fatalf("missing secret: got %v, %v; want nil, nil", got, err)
	}
	if err := client.Write(ctx, "tripwire/aws/svc", map[string]string{"access_key_id": "AKIA_NEW"}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, ok := fake.secrets["/v1/secret/data/tripwire/aws/svc"]; !ok {
		t.Fatalf("secret stored at the wrong path: %v", fake.secrets)
	}
	got, err := client.Read(ctx, "tripwire/aws/svc")
	if err != nil || got["access_key_id"] != "AKIA_NEW" {
		t.Fatalf("Read = %v, %v", got, err)
	}
	if fake.logins != 1 {
		t.Fatalf("logins = %d, want the token to be reused", fake.logins)
	}

	now = now.Add(time.Hour)
	if _, err := client.Read(ctx, "tripwire/aws/svc"); err != nil {
		t.Fatalf("Read after expiry: %v", err)
	}
	if fake.logins != 2 {
		t.Fatalf("logins = %d, want a new login after expiry", fake.logins)
	}
}

func TestErrorsDoNotIncludeResponseBody(t *testing.T) {
	client, _ := newTestClient(t, Config{Token: "wrong"})
	err := client.Write(context.Background(), "p", map[string]string{"k": "v"})
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "secret-detail") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewClientValidatesConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no address":      {Token: "t"},
		"bad address":     {Addr: "vault:8200", Token: "t"},
		"no credentials":  {Addr: "http://vault:8200"},
		"partial approle": {Addr: "http://vault:8200", RoleID: "r"},
	} {
		if _, err := NewClient(nil, cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
