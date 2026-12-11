package broker

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

type cacheMetadataMarshaler func() ([]byte, error)

func (m cacheMetadataMarshaler) MarshalJSON() ([]byte, error) {
	return m()
}

func TestDeleteUserDuringTokenReplacement(t *testing.T) {
	t.Parallel()

	const (
		username   = "user@example.com"
		providerID = "tenant/subject"
	)
	b := &Broker{
		cfg:     Config{DataDir: t.TempDir()},
		cacheMu: &sync.Mutex{},
	}
	b.cfg.issuerURL = "https://issuer.example"
	dir, err := b.providerIDDataDir(providerID)
	require.NoError(t, err)
	tokenPath := filepath.Join(dir, "token.json")
	cached := &token.AuthCachedInfo{
		Token:    &oauth2.Token{AccessToken: "cached-token"},
		UserInfo: info.User{Name: username, ProviderID: providerID},
	}
	require.NoError(t, token.CacheAuthInfo(tokenPath, cached))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "password"), []byte("cached-password"), 0600))

	started, resume := make(chan struct{}), make(chan struct{})
	cached.ProviderMetadata = map[string]interface{}{
		"blocking": cacheMetadataMarshaler(func() ([]byte, error) {
			// Pause the writer with an incomplete token on disk, as after truncation.
			err := os.WriteFile(tokenPath, []byte("{"), 0600)
			close(started)
			<-resume
			return []byte("null"), err
		}),
	}
	writeDone := make(chan error, 1)
	go func() { writeDone <- b.cacheAuthInfo(tokenPath, cached) }()
	<-started

	writerLocked := !b.cacheMu.TryLock()
	if !writerLocked {
		b.cacheMu.Unlock()
	}
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- b.DeleteUser(username, providerID) }()
	close(resume)

	writeErr, deleteErr := <-writeDone, <-deleteDone
	require.True(t, writerLocked, "token replacement must hold the cache lock until the write completes")
	require.NoError(t, writeErr)
	require.NoError(t, deleteErr)
	require.NoDirExists(t, dir, "deletion must remove the completed token and password")
}

func TestStoreHashedPassword(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		providerID string
		dirExists  bool

		wantErr bool
	}{
		"Writes_password_to_existing_provider_ID_cache": {providerID: "tenant/subject", dirExists: true},
		"Creates_missing_directory_without_provider_ID": {},

		"Error_and_no_directory_when_provider_ID_cache_is_gone": {providerID: "tenant/subject", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := &Broker{cfg: Config{DataDir: t.TempDir()}, cacheMu: &sync.Mutex{}}
			dir := filepath.Join(t.TempDir(), "cache")
			if tc.dirExists {
				require.NoError(t, os.MkdirAll(dir, 0700))
			}
			s := &session{providerID: tc.providerID}
			setCachePaths(s, dir)

			err := b.storeHashedPassword(s, "hash")
			if tc.wantErr {
				require.ErrorIs(t, err, os.ErrNotExist)
				require.NoDirExists(t, dir, "a deleted provider ID cache must not be recreated")
				return
			}
			require.NoError(t, err)
			got, err := os.ReadFile(filepath.Join(dir, "password"))
			require.NoError(t, err)
			require.Equal(t, "hash", string(got))
		})
	}
}

func TestStoreHashedPasswordWaitsForDeleteUser(t *testing.T) {
	t.Parallel()

	const (
		username   = "user@example.com"
		providerID = "tenant/subject"
	)
	b := &Broker{cfg: Config{DataDir: t.TempDir()}, cacheMu: &sync.Mutex{}}
	b.cfg.issuerURL = "https://issuer.example"
	dir, err := b.providerIDDataDir(providerID)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0700))
	s := &session{providerID: providerID}
	setCachePaths(s, dir)

	// Hold the lock the way DeleteUser does, so the password write has to wait.
	b.cacheMu.Lock()
	storeDone := make(chan error, 1)
	go func() { storeDone <- b.storeHashedPassword(s, "hash") }()

	require.NoError(t, os.RemoveAll(dir))
	b.cacheMu.Unlock()

	require.ErrorIs(t, <-storeDone, os.ErrNotExist)
	require.NoDirExists(t, dir, "the password write must not recreate a deleted cache")
	require.NoError(t, b.DeleteUser(username, providerID))
}

func newCacheTestBroker(t *testing.T) *Broker {
	t.Helper()

	b := &Broker{cfg: Config{DataDir: t.TempDir()}, cacheMu: &sync.Mutex{}}
	b.cfg.issuerURL = "https://issuer.example"
	return b
}

func TestDisambiguateProviderIDCacheDirKeepsUnverifiableCache(t *testing.T) {
	t.Parallel()

	const providerID = "tenant/subject"

	tests := map[string]struct {
		fixture ownerFixture
		token   string

		wantErr bool
	}{
		"Malformed_token_is_left_alone": {token: "{"},

		"Error_on_unreadable_owner_without_token": {fixture: ownerFixture{ownerIsDir: true}, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newCacheTestBroker(t)
			dir, err := b.providerIDDataDir(providerID)
			require.NoError(t, err)
			writeOwnerFixture(t, dir, tc.fixture)
			if tc.token != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "token.json"), []byte(tc.token), 0600))
			}

			err = b.disambiguateProviderIDCacheDir(providerID, dir)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.DirExists(t, dir, "an unverifiable cache must be preserved")
		})
	}
}

func TestInitSessionCacheRejectsUnverifiableUsernameCache(t *testing.T) {
	t.Parallel()

	const username = "user@example.com"

	tests := map[string]struct {
		fixture ownerFixture
		token   string

		wantErr error
	}{
		"Error_on_malformed_token":         {token: "{"},
		"Error_on_owner_without_token":     {fixture: ownerFixture{owner: "other"}, wantErr: errProviderIDMismatch},
		"Error_on_unreadable_owner_in_dir": {fixture: ownerFixture{ownerIsDir: true}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newCacheTestBroker(t)
			dir, err := b.userDataDir(username)
			require.NoError(t, err)
			writeOwnerFixture(t, dir, tc.fixture)
			if tc.token != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "token.json"), []byte(tc.token), 0600))
			}

			s := &session{username: username, expectedProviderID: "mine"}
			err = b.initSessionCache(s)
			require.Error(t, err)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}
			require.Empty(t, s.providerID, "the session must not adopt an unverifiable cache")
		})
	}
}

func TestCreateProviderIDDirWithSymlinkCleansUpOnFailure(t *testing.T) {
	t.Parallel()

	const providerID = "tenant/subject"
	b := newCacheTestBroker(t)
	providerIDDir, err := b.providerIDDataDir(providerID)
	require.NoError(t, err)

	// A username path below a regular file makes the compatibility symlink fail.
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	s := &session{username: "user"}
	setCachePaths(s, filepath.Join(file, "user"))

	b.createProviderIDDirWithSymlink(s, providerID, providerIDDir)

	require.NoDirExists(t, providerIDDir, "the unused provider ID cache must be removed")
	require.Empty(t, s.providerID, "the session must stay on its username paths")
}

func TestDeleteUserReportsRemovalFailure(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("Read-only directories do not restrict root")
	}

	tests := map[string]struct {
		providerID string
		legacy     bool

		wantErr string
	}{
		"Error_removing_provider_ID_cache": {providerID: "tenant/subject", wantErr: "could not remove provider ID-keyed user data directory"},
		"Error_removing_legacy_cache":      {providerID: providerIDCachePrefix + "legacy", legacy: true, wantErr: "permission denied"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newCacheTestBroker(t)
			dir, err := b.providerIDDataDir(tc.providerID)
			require.NoError(t, err)
			if tc.legacy {
				dir, err = b.userDataDir(tc.providerID)
				require.NoError(t, err)
			}
			writeOwnerFixture(t, dir, ownerFixture{owner: tc.providerID})

			parent := filepath.Dir(dir)
			require.NoError(t, os.Chmod(parent, 0500))       //nolint:gosec // A read-only directory still needs execute permission.
			t.Cleanup(func() { _ = os.Chmod(parent, 0700) }) //nolint:gosec // A directory needs execute permission for cleanup.

			err = b.DeleteUser("", tc.providerID)
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
			require.DirExists(t, dir)
		})
	}
}
