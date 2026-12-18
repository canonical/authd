package broker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// ownerFixture describes the state of a cache directory in the tests below.
type ownerFixture struct {
	owner      string
	ownerIsDir bool
	emptyOwner bool
	tokenID    string
	writeToken bool
}

func writeOwnerFixture(t *testing.T, dir string, f ownerFixture) {
	t.Helper()

	require.NoError(t, os.MkdirAll(dir, 0700))
	switch {
	case f.ownerIsDir:
		require.NoError(t, os.Mkdir(filepath.Join(dir, providerIDOwnerFile), 0700))
	case f.emptyOwner:
		require.NoError(t, os.WriteFile(filepath.Join(dir, providerIDOwnerFile), nil, 0600))
	case f.owner != "":
		require.NoError(t, os.WriteFile(filepath.Join(dir, providerIDOwnerFile), []byte(f.owner), 0600))
	}
	if f.writeToken {
		cached := &token.AuthCachedInfo{
			Token:    &oauth2.Token{AccessToken: "access"},
			UserInfo: info.User{Name: "user", ProviderID: f.tokenID},
		}
		require.NoError(t, token.CacheAuthInfo(filepath.Join(dir, "token.json"), cached))
	}
}

func TestCachedProviderIDOwner(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		fixture ownerFixture

		want    string
		wantErr error
		wantAny bool
	}{
		"No_owner_file":     {},
		"Owner_is_returned": {fixture: ownerFixture{owner: "tenant/subject"}, want: "tenant/subject"},

		"Error_on_empty_owner_file":      {fixture: ownerFixture{emptyOwner: true}, wantErr: errProviderIDMismatch},
		"Error_on_unreadable_owner_file": {fixture: ownerFixture{ownerIsDir: true}, wantAny: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "cache")
			writeOwnerFixture(t, dir, tc.fixture)

			got, err := cachedProviderIDOwner(dir)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			if tc.wantAny {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRecordCacheOwner(t *testing.T) {
	t.Parallel()

	const providerID = "tenant/subject"
	encoded := providerIDCachePrefix + "abc"

	tests := map[string]struct {
		fixture     ownerFixture
		targetName  string
		missingDir  bool
		dirIsFile   bool
		readOnlyDir bool

		wantOwner string
		wantErr   error
		wantAny   bool
	}{
		"Records_owner_for_encoded_target": {targetName: encoded, wantOwner: providerID},
		"Keeps_matching_owner":             {fixture: ownerFixture{owner: providerID}, targetName: encoded, wantOwner: providerID},
		"Skips_path_safe_target":           {targetName: "plain-id"},
		"Skips_missing_directory":          {targetName: encoded, missingDir: true},

		"Error_on_other_owner":           {fixture: ownerFixture{owner: "other"}, targetName: encoded, wantOwner: "other", wantErr: errProviderIDMismatch},
		"Error_on_unreadable_owner":      {fixture: ownerFixture{ownerIsDir: true}, targetName: encoded, wantAny: true},
		"Error_when_directory_not_valid": {targetName: encoded, dirIsFile: true, wantAny: true},
		"Error_when_directory_read_only": {targetName: encoded, readOnlyDir: true, wantAny: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.readOnlyDir && os.Geteuid() == 0 {
				t.Skip("Read-only directories do not restrict root")
			}

			root := t.TempDir()
			dir := filepath.Join(root, "cache")
			switch {
			case tc.missingDir:
			case tc.dirIsFile:
				require.NoError(t, os.WriteFile(filepath.Join(root, "file"), nil, 0600))
				dir = filepath.Join(root, "file", "cache")
			default:
				writeOwnerFixture(t, dir, tc.fixture)
			}
			if tc.readOnlyDir {
				require.NoError(t, os.Chmod(dir, 0500))       //nolint:gosec // A read-only directory still needs execute permission.
				t.Cleanup(func() { _ = os.Chmod(dir, 0700) }) //nolint:gosec // A directory needs execute permission for cleanup.
			}

			err := recordCacheOwner(dir, providerID, filepath.Join(root, tc.targetName))
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
			case tc.wantAny:
				require.Error(t, err)
			default:
				require.NoError(t, err)
			}

			got, readErr := os.ReadFile(filepath.Join(dir, providerIDOwnerFile))
			if tc.wantOwner == "" {
				require.Error(t, readErr, "no owner file should have been written")
				return
			}
			require.NoError(t, readErr)
			require.Equal(t, tc.wantOwner, string(got))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			for _, e := range entries {
				require.NotContains(t, e.Name(), ".provider-id-", "temporary owner files must be cleaned up")
			}
		})
	}
}

func TestSessionLoadAuthInfoOwner(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		fixture ownerFixture

		wantID  string
		wantErr error
		wantAny bool
	}{
		"Owner_fills_empty_token_ID":    {fixture: ownerFixture{owner: "owner", writeToken: true}, wantID: "owner"},
		"Matching_owner_and_token_ID":   {fixture: ownerFixture{owner: "owner", tokenID: "owner", writeToken: true}, wantID: "owner"},
		"Token_ID_used_without_owner":   {fixture: ownerFixture{tokenID: "token-id", writeToken: true}, wantID: "token-id"},
		"Error_on_owner_token_conflict": {fixture: ownerFixture{owner: "owner", tokenID: "other", writeToken: true}, wantErr: errProviderIDMismatch},
		"Error_on_unreadable_owner":     {fixture: ownerFixture{ownerIsDir: true, tokenID: "token-id", writeToken: true}, wantAny: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "cache")
			writeOwnerFixture(t, dir, tc.fixture)

			var s session
			got, err := s.loadAuthInfo(filepath.Join(dir, "token.json"))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			if tc.wantAny {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantID, got.UserInfo.ProviderID)
		})
	}
}

func TestVerifyCachedProviderIDWithoutToken(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		fixture    ownerFixture
		expectedID string

		wantErr error
		wantAny bool
	}{
		"Matching_owner":      {fixture: ownerFixture{owner: "owner"}, expectedID: "owner"},
		"No_owner_is_allowed": {},

		"Error_on_other_owner":      {fixture: ownerFixture{owner: "owner"}, expectedID: "other", wantErr: errProviderIDMismatch},
		"Error_on_unreadable_owner": {fixture: ownerFixture{ownerIsDir: true}, wantAny: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "cache")
			writeOwnerFixture(t, dir, tc.fixture)
			s := &session{expectedProviderID: tc.expectedID}

			err := (&Broker{}).verifyCachedProviderID(s, dir)
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
			case tc.wantAny:
				require.Error(t, err)
			default:
				require.NoError(t, err)
			}
		})
	}
}

func TestProviderIDCacheOwnedBy(t *testing.T) {
	t.Parallel()

	const providerID = "tenant/subject"

	tests := map[string]struct {
		fixture   ownerFixture
		missing   bool
		dirIsFile bool

		want    bool
		wantAny bool
	}{
		"Owned_by_token_ID":      {fixture: ownerFixture{tokenID: providerID, writeToken: true}, want: true},
		"Owned_by_owner_file":    {fixture: ownerFixture{owner: providerID}, want: true},
		"Not_owned_by_token_ID":  {fixture: ownerFixture{tokenID: "other", writeToken: true}},
		"Not_owned_by_owner":     {fixture: ownerFixture{owner: "other"}},
		"Missing_path_not_owned": {missing: true},

		"Error_on_empty_token_ID_without_owner": {fixture: ownerFixture{writeToken: true}, wantAny: true},
		"Error_on_unreadable_owner":             {fixture: ownerFixture{ownerIsDir: true}, wantAny: true},
		"Error_on_unreachable_path":             {dirIsFile: true, wantAny: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			dir := filepath.Join(root, "cache")
			switch {
			case tc.missing:
			case tc.dirIsFile:
				require.NoError(t, os.WriteFile(filepath.Join(root, "file"), nil, 0600))
				dir = filepath.Join(root, "file", "cache")
			default:
				writeOwnerFixture(t, dir, tc.fixture)
			}

			got, err := providerIDCacheOwnedBy(dir, providerID)
			if tc.wantAny {
				require.Error(t, err)
				require.False(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
