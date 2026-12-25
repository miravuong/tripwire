package main

import (
	"testing"
	"time"
)

func TestRotationEnabled(t *testing.T) {
	for value, want := range map[string]bool{
		"": true, "true": true, "1": true, "YES": true, " on ": true,
		"false": false, "0": false, "No": false, "off": false, "OFF": false,
	} {
		t.Setenv("ROTATION_ENABLED", value)
		if got, err := rotationEnabled(); err != nil || got != want {
			t.Errorf("ROTATION_ENABLED=%q: got %v, %v; want %v", value, got, err, want)
		}
	}
	t.Setenv("ROTATION_ENABLED", "disabled")
	if _, err := rotationEnabled(); err == nil {
		t.Error("an unrecognized value must be an error, not silently enabled")
	}
}

func TestScheduledRotationEventIsMarkedScheduled(t *testing.T) {
	event := scheduledRotationEvent(time.Now())
	if !event.Scheduled {
		t.Error("scheduled event is not marked as scheduled, so providers would skip it")
	}
	if err := event.Validate(); err != nil {
		t.Errorf("scheduled event is invalid: %v", err)
	}
}

func TestBuildRotationProviders(t *testing.T) {
	for _, key := range []string{"VAULT_ADDR", "VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID", "AWS_ROTATION_MAX_KEY_AGE", "AWS_ROTATION_GRACE_PERIOD"} {
		t.Setenv(key, "")
	}
	t.Setenv("AWS_ROTATION_IAM_USER", "")
	if providers, err := buildRotationProviders(t.Context()); err != nil || len(providers) != 1 {
		t.Fatalf("without an IAM user: %d providers, %v; want noop only", len(providers), err)
	}

	t.Setenv("AWS_ROTATION_IAM_USER", "svc")
	if _, err := buildRotationProviders(t.Context()); err == nil {
		t.Fatal("AWS rotation without Vault must fail at startup")
	}

	t.Setenv("VAULT_ADDR", "http://vault:8200")
	t.Setenv("VAULT_TOKEN", "t")
	if providers, err := buildRotationProviders(t.Context()); err != nil || len(providers) != 2 {
		t.Fatalf("fully configured: %d providers, %v; want 2", len(providers), err)
	}

	t.Setenv("AWS_ROTATION_MAX_KEY_AGE", "90 days")
	if _, err := buildRotationProviders(t.Context()); err == nil {
		t.Fatal("an invalid duration must fail at startup")
	}
}
