package aws

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/miravuong/tripwire/rotation"
)

const (
	testUser   = "tripwire-svc"
	testPath   = "tripwire/aws/tripwire-svc"
	testSecret = "plaintext-secret"
	day        = 24 * time.Hour
)

var testNow = time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC)

// fakeIAM behaves like IAM for one user, including the two-key limit, and
// records every mutation in order.
type fakeIAM struct {
	keys      []iamtypes.AccessKeyMetadata
	ops       *[]string
	listErr   error
	createErr error
	updateErr error
	deleteErr error
}

func (f *fakeIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: slices.Clone(f.keys)}, f.listErr
}

func (f *fakeIAM) CreateAccessKey(context.Context, *iam.CreateAccessKeyInput, ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	if len(f.keys) >= 2 {
		return nil, &iamtypes.LimitExceededException{}
	}
	*f.ops = append(*f.ops, "create NEW")
	f.keys = append(f.keys, key("NEW", iamtypes.StatusTypeActive, 0))
	return &iam.CreateAccessKeyOutput{AccessKey: &iamtypes.AccessKey{
		AccessKeyId:     awssdk.String("NEW"),
		SecretAccessKey: awssdk.String(testSecret),
	}}, nil
}

func (f *fakeIAM) UpdateAccessKey(_ context.Context, in *iam.UpdateAccessKeyInput, _ ...func(*iam.Options)) (*iam.UpdateAccessKeyOutput, error) {
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	*f.ops = append(*f.ops, "deactivate "+*in.AccessKeyId)
	findKey(f.keys, *in.AccessKeyId).Status = in.Status
	return &iam.UpdateAccessKeyOutput{}, nil
}

func (f *fakeIAM) DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, _ ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	if err := errors.Join(f.deleteErr, ctx.Err()); err != nil {
		return nil, err
	}
	*f.ops = append(*f.ops, "delete "+*in.AccessKeyId)
	f.keys = slices.DeleteFunc(f.keys, func(k iamtypes.AccessKeyMetadata) bool { return keyID(k) == *in.AccessKeyId })
	return &iam.DeleteAccessKeyOutput{}, nil
}

type fakeStore struct {
	data     map[string]map[string]string
	ops      *[]string
	readErr  error
	writeErr error
	// lostResponse makes Write store the data and still report writeErr.
	lostResponse bool
}

func (s *fakeStore) Read(_ context.Context, path string) (map[string]string, error) {
	return s.data[path], s.readErr
}

func (s *fakeStore) Write(_ context.Context, path string, data map[string]string) error {
	if s.writeErr == nil || s.lostResponse {
		*s.ops = append(*s.ops, "store "+data[fieldAccessKeyID])
		s.data[path] = maps.Clone(data)
	}
	return s.writeErr
}

func key(id string, status iamtypes.StatusType, age time.Duration) iamtypes.AccessKeyMetadata {
	return iamtypes.AccessKeyMetadata{AccessKeyId: &id, Status: status, CreateDate: awssdk.Time(testNow.Add(-age))}
}

func active(id string, age time.Duration) iamtypes.AccessKeyMetadata {
	return key(id, iamtypes.StatusTypeActive, age)
}

func inactive(id string, age time.Duration) iamtypes.AccessKeyMetadata {
	return key(id, iamtypes.StatusTypeInactive, age)
}

type fixture struct {
	*Provider
	iam   *fakeIAM
	store *fakeStore
	ops   []string
}

// newFixture sets up a user with the given keys; stored is the key ID the store
// names as current, or empty.
func newFixture(t *testing.T, stored string, keys ...iamtypes.AccessKeyMetadata) *fixture {
	t.Helper()
	f := &fixture{}
	f.iam = &fakeIAM{keys: keys, ops: &f.ops}
	f.store = &fakeStore{data: map[string]map[string]string{}, ops: &f.ops}
	if stored != "" {
		f.store.data[testPath] = map[string]string{fieldAccessKeyID: stored}
	}
	p, err := NewProviderWithClient(f.iam, Config{IAMUser: testUser, Store: f.store})
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	p.now = func() time.Time { return testNow }
	f.Provider = p
	return f
}

func leak(id string) rotation.DetectionEvent {
	return rotation.DetectionEvent{Rule: "aws-access-token", AccessKeyID: id}
}

var scheduled = rotation.DetectionEvent{Rule: "scheduled-rotation", Scheduled: true}

func TestRotate(t *testing.T) {
	tests := []struct {
		name   string
		event  rotation.DetectionEvent
		stored string
		keys   []iamtypes.AccessKeyMetadata
		status string
		ops    []string
	}{
		// Leaks.
		{"leak: unmanaged key is replaced, stored, then deactivated", leak("OLD"), "",
			[]iamtypes.AccessKeyMetadata{active("OLD", 30*day)}, "rotated",
			[]string{"create NEW", "store NEW", "deactivate OLD"}},
		{"leak: current key is replaced", leak("CUR"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 30*day)}, "rotated",
			[]string{"create NEW", "store NEW", "deactivate CUR"}},
		{"leak: superseded key only needs deactivating", leak("OLD"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("OLD", 91*day), active("CUR", day)}, "revoked",
			[]string{"deactivate OLD"}},
		{"leak: inactive key makes room", leak("CUR"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 5*day), inactive("OLD", 90*day)}, "rotated",
			[]string{"delete OLD", "create NEW", "store NEW", "deactivate CUR"}},
		{"leak: superseded key makes room", leak("CUR"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", day), active("OLD", 91*day)}, "rotated",
			[]string{"deactivate OLD", "delete OLD", "create NEW", "store NEW", "deactivate CUR"}},
		{"leak: someone else's key is ignored", leak("OTHER"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", day)}, "skipped", nil},
		{"leak: handled key is not rotated again", leak("OLD"), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", day), inactive("OLD", 9*day)}, "skipped", nil},
		{"leak: missing key ID is ignored", leak(""), "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", day)}, "skipped", nil},
		{"leak: other rules are ignored", rotation.DetectionEvent{Rule: "slack-webhook-url", AccessKeyID: "CUR"}, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", day)}, "skipped", nil},

		// Scheduled runs.
		{"scheduled: young key is left alone", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 89*day)}, "skipped", nil},
		{"scheduled: old key is replaced but stays active", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 90*day)}, "rotated",
			[]string{"create NEW", "store NEW"}},
		{"scheduled: first run takes over an unmanaged user", scheduled, "",
			[]iamtypes.AccessKeyMetadata{active("OLD", day)}, "rotated",
			[]string{"create NEW", "store NEW"}},
		{"scheduled: user without keys gets one", scheduled, "", nil, "rotated",
			[]string{"create NEW", "store NEW"}},
		{"scheduled: superseded key is kept during the grace period", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 23*time.Hour), active("OLD", 91*day)}, "skipped", nil},
		{"scheduled: superseded key is deactivated after the grace period", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 7*day), active("OLD", 97*day)}, "retired",
			[]string{"deactivate OLD"}},
		{"scheduled: inactive superseded key is deleted", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 14*day), inactive("OLD", 104*day)}, "retired",
			[]string{"delete OLD"}},
		{"scheduled: key newer than current is not touched", scheduled, "CUR",
			[]iamtypes.AccessKeyMetadata{active("CUR", 14*day), active("MANUAL", day)}, "skipped", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, tt.stored, tt.keys...)
			result, err := f.Rotate(context.Background(), tt.event)
			if err != nil {
				t.Fatalf("Rotate: %v", err)
			}
			if result.Status != tt.status {
				t.Errorf("status = %q, want %q (%s)", result.Status, tt.status, result.Message)
			}
			if !slices.Equal(f.ops, tt.ops) {
				t.Errorf("operations = %q, want %q", f.ops, tt.ops)
			}
			if strings.Contains(result.Message, testSecret) {
				t.Error("result leaks the secret")
			}
			if tt.status == "rotated" && (result.CredentialID != "NEW" || f.store.data[testPath][fieldSecretAccessKey] != testSecret) {
				t.Errorf("new key not stored: result %+v", result)
			}
		})
	}
}

func TestRotateFailures(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name   string
		stored string
		keys   []iamtypes.AccessKeyMetadata
		setup  func(*fixture)
		ops    []string
	}{
		{"unreachable store changes nothing", "", []iamtypes.AccessKeyMetadata{active("LEAK", day)},
			func(f *fixture) { f.store.readErr = boom }, nil},
		{"list failure changes nothing", "", []iamtypes.AccessKeyMetadata{active("LEAK", day)},
			func(f *fixture) { f.iam.listErr = boom }, nil},
		{"create failure keeps the old key", "", []iamtypes.AccessKeyMetadata{active("LEAK", day)},
			func(f *fixture) { f.iam.createErr = boom }, nil},
		{"store failure rolls the new key back", "", []iamtypes.AccessKeyMetadata{active("LEAK", day)},
			func(f *fixture) { f.store.writeErr = boom }, []string{"create NEW", "delete NEW"}},
		{"two unmanaged active keys need a human", "", []iamtypes.AccessKeyMetadata{active("LEAK", day), active("OTHER", 9*day)},
			func(*fixture) {}, nil},
		{"deactivation failure is reported", "", []iamtypes.AccessKeyMetadata{active("LEAK", day)},
			func(f *fixture) { f.iam.updateErr = boom }, []string{"create NEW", "store NEW"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, tt.stored, tt.keys...)
			tt.setup(f)
			_, err := f.Rotate(context.Background(), leak("LEAK"))
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Error("error leaks the secret")
			}
			if !slices.Equal(f.ops, tt.ops) {
				t.Errorf("operations = %q, want %q", f.ops, tt.ops)
			}
		})
	}
}

func TestRotateRetryAfterDeactivationFailure(t *testing.T) {
	f := newFixture(t, "", active("LEAK", day))
	f.iam.updateErr = errors.New("throttled")
	if _, err := f.Rotate(context.Background(), leak("LEAK")); err == nil {
		t.Fatal("expected an error")
	}
	f.iam.updateErr = nil
	result, err := f.Rotate(context.Background(), leak("LEAK"))
	if err != nil || result.Status != "revoked" {
		t.Fatalf("retry = %+v, %v; want the leaked key revoked without another new key", result, err)
	}
}

func TestStoreWriteWithLostResponseKeepsTheKey(t *testing.T) {
	f := newFixture(t, "", active("LEAK", day))
	f.store.writeErr, f.store.lostResponse = errors.New("timeout"), true
	if _, err := f.Rotate(context.Background(), leak("LEAK")); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if want := []string{"create NEW", "store NEW", "deactivate LEAK"}; !slices.Equal(f.ops, want) {
		t.Errorf("operations = %q, want %q", f.ops, want)
	}
}

func TestRollbackRunsAfterContextExpires(t *testing.T) {
	f := newFixture(t, "", active("LEAK", day))
	f.store.writeErr = context.Canceled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Rotate(ctx, leak("LEAK")); err == nil {
		t.Fatal("expected an error")
	}
	if want := []string{"create NEW", "delete NEW"}; !slices.Equal(f.ops, want) {
		t.Errorf("operations = %q, want %q", f.ops, want)
	}
}

func TestCustomRulePrefixes(t *testing.T) {
	f := newFixture(t, "", active("LEAK", day))
	f.cfg.RulePrefixes = []string{"custom-"}
	event := leak("LEAK")
	event.Rule = "custom-thing"
	if result, err := f.Rotate(context.Background(), event); err != nil || result.Status != "rotated" {
		t.Fatalf("Rotate = %+v, %v", result, err)
	}
}

func TestNewProviderValidatesConfig(t *testing.T) {
	store := &fakeStore{}
	if _, err := NewProviderWithClient(nil, Config{IAMUser: "u", Store: store}); err == nil {
		t.Error("expected an error without a client")
	}
	for name, cfg := range map[string]Config{
		"no user":           {Store: store},
		"no store":          {IAMUser: "u"},
		"negative duration": {IAMUser: "u", Store: store, GracePeriod: -time.Hour},
	} {
		if _, err := NewProviderWithClient(&fakeIAM{}, cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
