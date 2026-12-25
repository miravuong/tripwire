package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miravuong/tripwire/alerting"
	"github.com/miravuong/tripwire/internal/server"
	"github.com/miravuong/tripwire/internal/vault"
	"github.com/miravuong/tripwire/rotation"
	awsprovider "github.com/miravuong/tripwire/rotation/providers/aws"
	"github.com/miravuong/tripwire/rotation/providers/noop"
)

const (
	modeServe  = "serve"
	modeRotate = "rotate"

	defaultScheduledRepository = "scheduled-rotation"
	defaultScheduledBranch     = "scheduled"
	defaultScheduledCommitSHA  = "cron"
	defaultScheduledRule       = "scheduled-rotation"
	defaultScheduledSource     = "cron"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatalf("tripwire failed: %v", err)
	}
}

func run(ctx context.Context, args []string) error {
	mode, err := parseMode(args)
	if err != nil {
		return err
	}

	switch mode {
	case modeServe:
		return runServer(ctx)
	case modeRotate:
		return runScheduledRotation(ctx)
	default:
		return fmt.Errorf("unsupported mode %q", mode)
	}
}

func parseMode(args []string) (string, error) {
	if len(args) > 0 {
		switch args[0] {
		case modeServe, modeRotate:
			if len(args) > 1 {
				return "", fmt.Errorf("%s mode does not accept arguments", args[0])
			}
			return args[0], nil
		}
	}

	flags := flag.NewFlagSet("tripwire", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	mode := flags.String("mode", modeServe, "execution mode: serve or rotate")
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	if flags.NArg() > 0 {
		return "", fmt.Errorf("unsupported command %q", flags.Arg(0))
	}
	if *mode != modeServe && *mode != modeRotate {
		return "", fmt.Errorf("unsupported mode %q", *mode)
	}
	return *mode, nil
}

func runServer(ctx context.Context) error {
	log.Println("tripwire starting")

	config, err := server.LoadConfigFromEnv()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	sender := alerting.NewSender(httpClient)

	providers, err := buildRotationProviders(ctx)
	if err != nil {
		return fmt.Errorf("build rotation providers: %w", err)
	}
	rotationSvc := rotation.NewService(providers...)

	handler, err := server.NewHandler(server.Dependencies{
		Config:   config,
		Sender:   sender,
		Rotation: rotationSvc,
		Logger:   log.Default(),
	})
	if err != nil {
		return fmt.Errorf("build handler: %w", err)
	}

	srv := &http.Server{
		Addr:         config.ListenAddr,
		Handler:      handler,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: server.MaxHandlingTime + 5*time.Second,
		IdleTimeout:  60 * time.Second,
	}

	serverErr := make(chan error, 1)

	go func() {
		log.Printf("listening on %s", config.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("server error: %w", err)
		}
		return nil
	case <-ctx.Done():
	}

	log.Println("shutting down")

	// Give an in-flight rotation time to finish rather than cutting it off
	// between creating the new credential and retiring the old one.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), server.MaxHandlingTime+5*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown server: %w", err)
	}

	log.Println("tripwire stopped")
	return nil
}

func runScheduledRotation(ctx context.Context) error {
	enabled, err := rotationEnabled()
	if err != nil {
		return err
	}
	if !enabled {
		log.Println("scheduled rotation disabled")
		return nil
	}

	providers, err := buildRotationProviders(ctx)
	if err != nil {
		return fmt.Errorf("build rotation providers: %w", err)
	}
	rotationSvc := rotation.NewService(providers...)
	results, err := rotationSvc.RotateAll(ctx, scheduledRotationEvent(time.Now().UTC()))
	for _, result := range results {
		log.Printf("rotation result: provider=%s status=%s credential_id=%s message=%s",
			result.Provider,
			result.Status,
			result.CredentialID,
			result.Message,
		)
	}
	if err != nil {
		return fmt.Errorf("scheduled rotation: %w", err)
	}
	log.Printf("scheduled rotation completed: rotations_count=%d", len(results))
	return nil
}

// rotationEnabled reads ROTATION_ENABLED. An unrecognized value is an error: this
// is an off switch, so guessing "on" could rotate credentials against the
// operator's wishes.
func rotationEnabled() (bool, error) {
	value := os.Getenv("ROTATION_ENABLED")
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("ROTATION_ENABLED: unrecognized value %q, use true or false", value)
	}
}

func scheduledRotationEvent(detectedAt time.Time) rotation.DetectionEvent {
	return rotation.DetectionEvent{
		Repository: getenvDefault("ROTATION_REPOSITORY", defaultScheduledRepository),
		Branch:     getenvDefault("ROTATION_BRANCH", defaultScheduledBranch),
		CommitSHA:  getenvDefault("ROTATION_COMMIT_SHA", defaultScheduledCommitSHA),
		Rule:       getenvDefault("ROTATION_RULE", defaultScheduledRule),
		Source:     getenvDefault("ROTATION_SOURCE", defaultScheduledSource),
		DetectedAt: detectedAt,
		Scheduled:  true,
	}
}

// buildRotationProviders assembles the rotation provider chain from the
// environment. The noop provider is always present; the AWS provider is added
// when AWS_ROTATION_IAM_USER is set, and then needs Vault to store new keys in.
func buildRotationProviders(ctx context.Context) ([]rotation.Provider, error) {
	providers := []rotation.Provider{noop.NewProvider()}

	iamUser := strings.TrimSpace(os.Getenv("AWS_ROTATION_IAM_USER"))
	if iamUser == "" {
		return providers, nil
	}

	store, err := vault.NewClient(nil, vault.ConfigFromEnv())
	if err != nil {
		return nil, fmt.Errorf("AWS rotation stores new keys in Vault: %w", err)
	}
	maxKeyAge, err := getenvDuration("AWS_ROTATION_MAX_KEY_AGE")
	if err != nil {
		return nil, err
	}
	gracePeriod, err := getenvDuration("AWS_ROTATION_GRACE_PERIOD")
	if err != nil {
		return nil, err
	}
	awsProv, err := awsprovider.NewProvider(ctx, awsprovider.Config{
		IAMUser:      iamUser,
		RulePrefixes: splitCSV(os.Getenv("AWS_ROTATION_RULE_PREFIXES")),
		MaxKeyAge:    maxKeyAge,
		GracePeriod:  gracePeriod,
		Store:        store,
	})
	if err != nil {
		return nil, fmt.Errorf("aws provider: %w", err)
	}
	log.Printf("aws rotation provider enabled for IAM user %q", iamUser)
	return append(providers, awsProv), nil
}

func splitCSV(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// getenvDuration parses a duration such as "2160h". Unset means zero, which
// selects the provider's default.
func getenvDuration(key string) (time.Duration, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return parsed, nil
}

func getenvDefault(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}
