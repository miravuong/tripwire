package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miravuong/tripwire/rotation"
)

// Built in pieces so that scanning this repository does not flag the test.
const (
	fakeKeyID = "AKIA" + "Q3EGRZ7XN5T2WLMB"
	fakeOther = "not-to-be-sent"
)

func report(t *testing.T, findings ...finding) []byte {
	t.Helper()
	out, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeliver(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected authorization header %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), "vault-token") {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	aws := finding{RuleID: awsAccessKeyRule, Secret: fakeKeyID, File: "a.py", Commit: "c1", Author: "Dev"}
	var log strings.Builder
	err := deliver(t.Context(), srv.Client(), target{url: srv.URL, token: "tok", repository: "acme/app", branch: "main"}, report(t,
		finding{RuleID: "vault-token", Secret: fakeOther, File: "b.py", Commit: "c1"},
		aws, aws,
		finding{RuleID: awsAccessKeyRule, Secret: fakeOther, File: "c.py", Commit: "c1"},
	), &log)

	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("expected the failed delivery to be reported, got %v", err)
	}
	if len(bodies) != 3 {
		t.Fatalf("sent %d events, want 3: duplicates dropped, failures not blocking the rest", len(bodies))
	}
	if strings.Contains(strings.Join(bodies, "")+log.String()+err.Error(), fakeOther) {
		t.Error("a secret was sent or logged")
	}
	if strings.Contains(log.String(), fakeKeyID) {
		t.Error("the access key ID ended up in the CI log")
	}

	var event rotation.DetectionEvent
	if err := json.Unmarshal([]byte(bodies[1]), &event); err != nil {
		t.Fatal(err)
	}
	if event.AccessKeyID != fakeKeyID || event.Rule != awsAccessKeyRule || event.FilePath != "a.py" ||
		event.CommitSHA != "c1" || event.Repository != "acme/app" || event.Author != "Dev" {
		t.Errorf("unexpected event: %+v", event)
	}
	if err := event.Validate(); err != nil {
		t.Errorf("event would be rejected by the server: %v", err)
	}
}

func TestDeliverRejectsInvalidReport(t *testing.T) {
	if err := deliver(t.Context(), http.DefaultClient, target{}, []byte("{"), io.Discard); err == nil {
		t.Fatal("expected an error")
	}
}
