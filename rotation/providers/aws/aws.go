// Package aws implements the AWS IAM access-key rotation provider.
//
// The provider owns the access keys of one IAM user. The secret store holds the
// key that consumers should be using ("current"); every rotation writes the new
// key there before touching an old one, so consumers always have a working
// credential to pick up. Old keys are deactivated first, which is reversible,
// and deleted by a later scheduled run once the grace period has passed.
//
// SecretAccessKey values go to the store and nowhere else: they are never
// logged, returned, or included in errors.
package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/miravuong/tripwire/rotation"
)

const (
	providerName = "aws-iam"

	// maxKeysPerUser is an IAM limit that cannot be raised.
	maxKeysPerUser = 2

	defaultMaxKeyAge   = 90 * 24 * time.Hour
	defaultGracePeriod = 24 * time.Hour

	rollbackTimeout = 10 * time.Second

	fieldAccessKeyID     = "access_key_id"
	fieldSecretAccessKey = "secret_access_key"
)

var defaultRulePrefixes = []string{"aws-"}

// Config controls which IAM user is rotated and when.
type Config struct {
	// IAMUser is the AWS IAM user whose access keys will be rotated.
	IAMUser string
	// RulePrefixes gates rotation to detection events whose Rule starts with
	// one of these prefixes. Defaults to {"aws-"} when empty.
	RulePrefixes []string
	// MaxKeyAge is how old the current key may get before a scheduled run
	// replaces it. Defaults to 90 days.
	MaxKeyAge time.Duration
	// GracePeriod is how long after a replacement was issued old keys are kept
	// before scheduled runs retire them. Defaults to 24 hours.
	GracePeriod time.Duration
	// Store receives new credentials and records which key is current.
	Store SecretStore
}

// SecretStore persists credentials for downstream consumers. Read returns nil
// when nothing is stored at path.
type SecretStore interface {
	Read(ctx context.Context, path string) (map[string]string, error)
	Write(ctx context.Context, path string, data map[string]string) error
}

// IAMAPI captures the IAM operations the provider needs. Defined as an
// interface so tests can substitute a fake without hitting AWS.
type IAMAPI interface {
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, opts ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	CreateAccessKey(ctx context.Context, in *iam.CreateAccessKeyInput, opts ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error)
	UpdateAccessKey(ctx context.Context, in *iam.UpdateAccessKeyInput, opts ...func(*iam.Options)) (*iam.UpdateAccessKeyOutput, error)
	DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, opts ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error)
}

// Provider rotates IAM access keys for a single configured user.
type Provider struct {
	client IAMAPI
	cfg    Config
	now    func() time.Time

	// mu serializes rotations: two at once would fight over the two key slots.
	mu sync.Mutex
}

// NewProvider builds a Provider backed by a real IAM client using the AWS
// default credential chain (env vars, shared config, IMDS, etc.).
func NewProvider(ctx context.Context, cfg Config) (*Provider, error) {
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws provider: load default config: %w", err)
	}
	return NewProviderWithClient(iam.NewFromConfig(awsCfg), cfg)
}

// NewProviderWithClient builds a Provider with an injected IAM client. Used
// by tests to substitute a fake.
func NewProviderWithClient(client IAMAPI, cfg Config) (*Provider, error) {
	if client == nil {
		return nil, errors.New("aws provider: IAM client is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("aws provider: a secret store is required")
	}
	cfg.IAMUser = strings.TrimSpace(cfg.IAMUser)
	if cfg.IAMUser == "" {
		return nil, errors.New("aws provider: IAMUser is required")
	}
	if cfg.MaxKeyAge < 0 || cfg.GracePeriod < 0 {
		return nil, errors.New("aws provider: durations must not be negative")
	}
	if len(cfg.RulePrefixes) == 0 {
		cfg.RulePrefixes = defaultRulePrefixes
	}
	if cfg.MaxKeyAge == 0 {
		cfg.MaxKeyAge = defaultMaxKeyAge
	}
	if cfg.GracePeriod == 0 {
		cfg.GracePeriod = defaultGracePeriod
	}
	return &Provider{client: client, cfg: cfg, now: time.Now}, nil
}

func (p *Provider) Name() string { return providerName }

// Rotate handles a leaked key, or performs routine maintenance when the event
// is scheduled.
func (p *Provider) Rotate(ctx context.Context, event rotation.DetectionEvent) (rotation.RotationResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if event.Scheduled {
		return p.rotateScheduled(ctx)
	}

	rule := strings.TrimSpace(event.Rule)
	if !p.ruleMatches(rule) {
		return p.result("skipped", "", "rule %q not in allowed prefixes %v", rule, p.cfg.RulePrefixes), nil
	}
	leakedID := strings.TrimSpace(event.AccessKeyID)
	if leakedID == "" {
		return p.result("skipped", "", "event has no access_key_id, so the leaked key cannot be identified"), nil
	}
	return p.rotateLeaked(ctx, leakedID)
}

// rotateLeaked disables the leaked key, first issuing a replacement if
// consumers do not already have one.
func (p *Provider) rotateLeaked(ctx context.Context, leakedID string) (rotation.RotationResult, error) {
	keys, current, err := p.state(ctx)
	if err != nil {
		return rotation.RotationResult{}, err
	}

	leaked := findKey(keys, leakedID)
	if leaked == nil {
		return p.result("skipped", "", "leaked key does not belong to %s", p.cfg.IAMUser), nil
	}
	if leaked.Status != iamtypes.StatusTypeActive {
		return p.result("skipped", "", "leaked key of %s is already inactive", p.cfg.IAMUser), nil
	}

	if current != nil && keyID(*current) != leakedID {
		if err := p.deactivate(ctx, leakedID); err != nil {
			return rotation.RotationResult{}, err
		}
		return p.result("revoked", keyID(*current), "deactivated the leaked key of %s; its replacement was already stored", p.cfg.IAMUser), nil
	}

	newID, err := p.issue(ctx, keys, current)
	if err != nil {
		return rotation.RotationResult{}, fmt.Errorf("leaked key is still active: %w", err)
	}
	if err := p.deactivate(ctx, leakedID); err != nil {
		return rotation.RotationResult{}, err
	}
	return p.result("rotated", newID, "issued and stored a new key for %s, deactivated the leaked key", p.cfg.IAMUser), nil
}

// rotateScheduled retires keys whose replacement has been out for the grace
// period, then replaces the current key if it is too old. A key that is merely
// old keeps working until a later run retires it, giving consumers time to move.
func (p *Provider) rotateScheduled(ctx context.Context) (rotation.RotationResult, error) {
	keys, current, err := p.state(ctx)
	if err != nil {
		return rotation.RotationResult{}, err
	}

	retired := 0
	if current != nil && p.age(*current) >= p.cfg.GracePeriod {
		if keys, retired, err = p.retireSuperseded(ctx, keys, *current); err != nil {
			return rotation.RotationResult{}, err
		}
	}

	if current != nil && p.age(*current) < p.cfg.MaxKeyAge {
		status := "skipped"
		if retired > 0 {
			status = "retired"
		}
		return p.result(status, keyID(*current), "current key of %s is not due for rotation; retired %d old keys", p.cfg.IAMUser, retired), nil
	}

	newID, err := p.issue(ctx, keys, current)
	if err != nil {
		return rotation.RotationResult{}, err
	}
	return p.result("rotated", newID, "issued and stored a new key for %s; the previous key stays active for at least %s", p.cfg.IAMUser, p.cfg.GracePeriod), nil
}

// retireSuperseded moves every key older than current one step closer to
// removal: active keys are deactivated, inactive ones deleted. Keys newer than
// current were not issued by Tripwire and are left alone.
func (p *Provider) retireSuperseded(ctx context.Context, keys []iamtypes.AccessKeyMetadata, current iamtypes.AccessKeyMetadata) ([]iamtypes.AccessKeyMetadata, int, error) {
	remaining := make([]iamtypes.AccessKeyMetadata, 0, len(keys))
	retired := 0
	for _, key := range keys {
		if !supersededBy(key, current) {
			remaining = append(remaining, key)
			continue
		}
		retired++
		if key.Status == iamtypes.StatusTypeActive {
			if err := p.deactivate(ctx, keyID(key)); err != nil {
				return nil, 0, err
			}
			key.Status = iamtypes.StatusTypeInactive
			remaining = append(remaining, key)
			continue
		}
		if err := p.delete(ctx, keyID(key)); err != nil {
			return nil, 0, err
		}
	}
	return remaining, retired, nil
}

// issue creates a key and stores it, returning its ID. If the store rejects the
// key, the key is deleted again, since nobody could ever learn its secret.
func (p *Provider) issue(ctx context.Context, keys []iamtypes.AccessKeyMetadata, current *iamtypes.AccessKeyMetadata) (string, error) {
	if len(keys) >= maxKeysPerUser {
		if err := p.freeSlot(ctx, keys, current); err != nil {
			return "", err
		}
	}

	created, err := p.client.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: &p.cfg.IAMUser})
	if err != nil {
		return "", fmt.Errorf("create access key for %s: %w", p.cfg.IAMUser, err)
	}
	if created.AccessKey == nil || awssdk.ToString(created.AccessKey.AccessKeyId) == "" {
		return "", errors.New("create access key returned no AccessKeyId")
	}
	newID := *created.AccessKey.AccessKeyId

	storeErr := p.cfg.Store.Write(ctx, p.storePath(), map[string]string{
		"iam_user":           p.cfg.IAMUser,
		fieldAccessKeyID:     newID,
		fieldSecretAccessKey: awssdk.ToString(created.AccessKey.SecretAccessKey),
		"rotated_at":         p.now().UTC().Format(time.RFC3339),
	})
	if storeErr == nil {
		return newID, nil
	}

	// ctx may be what failed, so roll back on a fresh deadline.
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	// A write can succeed even though its response was lost. Deleting the key
	// then would leave consumers with a dead credential.
	if stored, err := p.cfg.Store.Read(rollbackCtx, p.storePath()); err == nil && stored[fieldAccessKeyID] == newID {
		return newID, nil
	}
	err = fmt.Errorf("store new access key for %s: %w", p.cfg.IAMUser, storeErr)
	if deleteErr := p.delete(rollbackCtx, newID); deleteErr != nil {
		err = errors.Join(err, fmt.Errorf("roll back: %w", deleteErr))
	}
	return "", err
}

// freeSlot removes one key so that a new one can be created. It only removes
// keys that are inactive or that a stored replacement has superseded; anything
// else may be in use, so a human has to decide.
func (p *Provider) freeSlot(ctx context.Context, keys []iamtypes.AccessKeyMetadata, current *iamtypes.AccessKeyMetadata) error {
	for _, key := range keys {
		if key.Status == iamtypes.StatusTypeInactive {
			return p.delete(ctx, keyID(key))
		}
	}
	if current != nil {
		for _, key := range keys {
			if supersededBy(key, *current) {
				if err := p.deactivate(ctx, keyID(key)); err != nil {
					return err
				}
				return p.delete(ctx, keyID(key))
			}
		}
	}
	return fmt.Errorf("%s already has %d active access keys and none is known to be unused; remove one manually", p.cfg.IAMUser, len(keys))
}

// state lists the user's keys and finds the one consumers are using. current is
// nil when the store is empty or names a key that no longer works. Reading the
// store first also proves it is reachable before any key is changed.
func (p *Provider) state(ctx context.Context) (keys []iamtypes.AccessKeyMetadata, current *iamtypes.AccessKeyMetadata, err error) {
	stored, err := p.cfg.Store.Read(ctx, p.storePath())
	if err != nil {
		return nil, nil, fmt.Errorf("read current key of %s: %w", p.cfg.IAMUser, err)
	}
	out, err := p.client.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &p.cfg.IAMUser})
	if err != nil {
		return nil, nil, fmt.Errorf("list access keys for %s: %w", p.cfg.IAMUser, err)
	}
	keys = out.AccessKeyMetadata
	if key := findKey(keys, stored[fieldAccessKeyID]); key != nil && key.Status == iamtypes.StatusTypeActive {
		current = key
	}
	return keys, current, nil
}

func (p *Provider) storePath() string { return "tripwire/aws/" + p.cfg.IAMUser }

func (p *Provider) age(key iamtypes.AccessKeyMetadata) time.Duration {
	return p.now().Sub(awssdk.ToTime(key.CreateDate))
}

func (p *Provider) ruleMatches(rule string) bool {
	return slices.ContainsFunc(p.cfg.RulePrefixes, func(prefix string) bool {
		return strings.HasPrefix(rule, prefix)
	})
}

func (p *Provider) result(status, credentialID, format string, args ...any) rotation.RotationResult {
	return rotation.RotationResult{
		Provider:     providerName,
		Status:       status,
		CredentialID: credentialID,
		Message:      fmt.Sprintf(format, args...),
		RotatedAt:    p.now().UTC(),
	}
}

func (p *Provider) deactivate(ctx context.Context, id string) error {
	if _, err := p.client.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{
		UserName:    &p.cfg.IAMUser,
		AccessKeyId: &id,
		Status:      iamtypes.StatusTypeInactive,
	}); err != nil {
		return fmt.Errorf("deactivate access key %s: %w", id, err)
	}
	return nil
}

func (p *Provider) delete(ctx context.Context, id string) error {
	if _, err := p.client.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{
		UserName:    &p.cfg.IAMUser,
		AccessKeyId: &id,
	}); err != nil {
		return fmt.Errorf("delete access key %s: %w", id, err)
	}
	return nil
}

func keyID(key iamtypes.AccessKeyMetadata) string { return awssdk.ToString(key.AccessKeyId) }

func findKey(keys []iamtypes.AccessKeyMetadata, id string) *iamtypes.AccessKeyMetadata {
	if id == "" {
		return nil
	}
	for i := range keys {
		if keyID(keys[i]) == id {
			return &keys[i]
		}
	}
	return nil
}

func supersededBy(key, current iamtypes.AccessKeyMetadata) bool {
	return keyID(key) != keyID(current) &&
		awssdk.ToTime(key.CreateDate).Before(awssdk.ToTime(current.CreateDate))
}
