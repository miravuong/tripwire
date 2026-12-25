// Command report-findings sends the findings of a Gitleaks JSON report to the
// Tripwire detection webhook, one event per finding. CI runs it after a scan
// that found leaks.
//
// The report contains the leaked secrets. The only value taken from them is the
// AWS access key ID, which is an identifier and tells Tripwire which key to
// rotate; no secret is ever sent or printed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/miravuong/tripwire/internal/server"
	"github.com/miravuong/tripwire/rotation"
)

// awsAccessKeyRule is the default Gitleaks rule whose match is a key ID.
const awsAccessKeyRule = "aws-access-token"

var awsAccessKeyID = regexp.MustCompile(`^A[A-Z0-9]{3}[A-Z0-9]{16}$`)

// finding is the subset of a Gitleaks report entry that Tripwire needs.
type finding struct {
	RuleID string
	Secret string
	File   string
	Commit string
	Author string
}

type target struct {
	url        string
	token      string
	repository string
	branch     string
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: report-findings <gitleaks-report.json>")
		os.Exit(2)
	}
	to := target{
		url:        strings.TrimSpace(os.Getenv("TRIPWIRE_EVENT_WEBHOOK_URL")),
		token:      strings.TrimSpace(os.Getenv("TRIPWIRE_WEBHOOK_TOKEN")),
		repository: os.Getenv("GITHUB_REPOSITORY"),
		branch:     os.Getenv("SCAN_BRANCH"),
	}
	if to.url == "" || to.token == "" {
		fmt.Println("TRIPWIRE_EVENT_WEBHOOK_URL or TRIPWIRE_WEBHOOK_TOKEN is not set; skipping event delivery.")
		return
	}
	report, err := os.ReadFile(os.Args[1])
	if err == nil {
		// Tripwire answers only after alerting and rotating.
		client := &http.Client{Timeout: server.MaxHandlingTime + 10*time.Second}
		err = deliver(context.Background(), client, to, report, os.Stdout)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "report-findings: %v\n", err)
		os.Exit(1)
	}
}

// deliver sends every distinct finding, continuing past failures.
func deliver(ctx context.Context, client *http.Client, to target, report []byte, log io.Writer) error {
	var findings []finding
	if err := json.Unmarshal(report, &findings); err != nil {
		return errors.New("report is not valid Gitleaks JSON")
	}

	var errs []error
	sent := make(map[rotation.DetectionEvent]bool)
	now := time.Now().UTC()
	for _, f := range findings {
		event := toEvent(f, to, now)
		if sent[event] {
			continue
		}
		sent[event] = true
		if err := send(ctx, client, to, event); err != nil {
			errs = append(errs, fmt.Errorf("%s in %s: %w", event.Rule, event.FilePath, err))
			continue
		}
		fmt.Fprintf(log, "delivered: %s in %s\n", event.Rule, event.FilePath)
	}
	return errors.Join(errs...)
}

func toEvent(f finding, to target, now time.Time) rotation.DetectionEvent {
	event := rotation.DetectionEvent{
		Repository: to.repository,
		Branch:     to.branch,
		CommitSHA:  f.Commit,
		Rule:       f.RuleID,
		FilePath:   f.File,
		Author:     f.Author,
		Source:     "github-actions",
		DetectedAt: now,
	}
	if f.RuleID == awsAccessKeyRule && awsAccessKeyID.MatchString(f.Secret) {
		event.AccessKeyID = f.Secret
	}
	return event
}

func send(ctx context.Context, client *http.Client, to target, event rotation.DetectionEvent) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("TRIPWIRE_EVENT_WEBHOOK_URL is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+to.token)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("tripwire returned status %d", resp.StatusCode)
	}
	return nil
}
