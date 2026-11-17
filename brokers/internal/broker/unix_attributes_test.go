package broker

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/testutils"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestUserInfoForResponseDoesNotMutateCachedUnixIDs(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	gid := uint32(2001)
	cached := info.User{
		Name:   "alice",
		UID:    &uid,
		Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}},
	}

	response := userInfoForResponse(cached)

	require.Nil(t, response.UID)
	require.Len(t, response.Groups, 1)
	require.Nil(t, response.Groups[0].GID)
	require.NotSame(t, &cached.Groups[0], &response.Groups[0])
	require.Equal(t, uint32(1001), *cached.UID)
	require.Equal(t, uint32(2001), *cached.Groups[0].GID)
}

func TestRefreshGroupsAndHandleOfflineUsesCachedUnixIDs(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	gid := uint32(2001)
	names := &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"}
	tests := []struct {
		name   string
		config Config
		user   info.User
	}{
		{
			name: "optional IDs may be missing",
			config: Config{userConfig: userConfig{
				unixUIDAttribute: "extension_uidNumber",
				unixGIDAttribute: "extension_gidNumber",
			}},
			user: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
		},
		{
			name: "required UID may be missing",
			config: Config{userConfig: userConfig{
				unixUIDAttribute: "extension_uidNumber",
				unixUIDRequired:  true,
			}},
			user: info.User{},
		},
		{
			name: "required remote GID may be missing",
			config: Config{userConfig: userConfig{
				unixGIDAttribute: "extension_gidNumber",
				unixGIDRequired:  true,
			}},
			user: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
		},
		{
			name: "complete snapshot is kept",
			config: Config{userConfig: userConfig{
				unixUIDAttribute: "extension_uidNumber",
				unixGIDAttribute: "extension_gidNumber",
				unixUIDRequired:  true,
				unixGIDRequired:  true,
			}},
			user: info.User{
				UID:    &uid,
				Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			broker := &Broker{cfg: tc.config}
			authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: "fresh-profile"}}
			oldAuthInfo := &token.AuthCachedInfo{
				UserInfo:           tc.user,
				UnixAttributeNames: names,
			}
			access, data := broker.refreshGroupsAndHandle(
				context.Background(),
				&session{isOffline: true},
				authInfo,
				oldAuthInfo,
				nil,
				true,
			)
			require.Empty(t, access)
			require.Nil(t, data)
			require.Equal(t, "fresh-profile", authInfo.UserInfo.Name)
			require.Equal(t, tc.user.UID, authInfo.UserInfo.UID)
			require.Equal(t, tc.user.Groups, authInfo.UserInfo.Groups)
			require.Equal(t, names, authInfo.UnixAttributeNames)
		})
	}
}

func TestRefreshGroupsAndHandleFallbackKeepsFreshProfileAndClonesGroups(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	names := &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"}
	oldGroups := []info.Group{{Name: "engineering", UGID: "group-id"}}
	oldAuthInfo := &token.AuthCachedInfo{
		UserInfo:           info.User{Name: "old-name", UID: &uid, Groups: oldGroups},
		UnixAttributeNames: names,
	}
	authInfo := &token.AuthCachedInfo{
		UserInfo: info.User{
			Name:       "fresh-name",
			Gecos:      "fresh-gecos",
			Home:       "/home/fresh",
			Shell:      "/bin/zsh",
			ProviderID: "fresh-provider-id",
		},
	}
	broker := &Broker{
		cfg: Config{userConfig: userConfig{
			unixUIDAttribute: "extension_uidNumber",
			unixGIDAttribute: "extension_gidNumber",
		}},
		provider: &testutils.MockProvider{GetGroupsFails: true},
	}
	access, data := broker.refreshGroupsAndHandle(
		context.Background(),
		&session{},
		authInfo,
		oldAuthInfo,
		nil,
		true,
	)
	require.Empty(t, access)
	require.Nil(t, data)
	require.Equal(t, "fresh-name", authInfo.UserInfo.Name)
	require.Equal(t, "fresh-gecos", authInfo.UserInfo.Gecos)
	require.Equal(t, "/home/fresh", authInfo.UserInfo.Home)
	require.Equal(t, "/bin/zsh", authInfo.UserInfo.Shell)
	require.Equal(t, "fresh-provider-id", authInfo.UserInfo.ProviderID)
	require.Equal(t, &uid, authInfo.UserInfo.UID)
	require.Equal(t, oldGroups, authInfo.UserInfo.Groups)
	require.NotSame(t, &oldGroups[0], &authInfo.UserInfo.Groups[0])
	require.Equal(t, names, authInfo.UnixAttributeNames)
}

func TestDropStaleUnixIDs(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	gid := uint32(2001)
	current := &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"}
	tests := []struct {
		name         string
		uidAttribute string
		gidAttribute string
		names        *token.UnixAttributeNames
		uid          *uint32
		gid          *uint32
		wantUID      *uint32
		wantGID      *uint32
		wantNames    *token.UnixAttributeNames
		wantChanged  bool
	}{
		{
			name:         "matching names keep IDs and names",
			uidAttribute: "extension_uidNumber",
			gidAttribute: "extension_gidNumber",
			names:        &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
			uid:          &uid,
			gid:          &gid,
			wantUID:      &uid,
			wantGID:      &gid,
			wantNames:    current,
		},
		{
			name:         "renamed UID attribute clears only the UID name",
			uidAttribute: "extension_newUidNumber",
			gidAttribute: "extension_gidNumber",
			names:        &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
			uid:          &uid,
			gid:          &gid,
			wantGID:      &gid,
			wantNames:    &token.UnixAttributeNames{GID: "extension_gidNumber"},
			wantChanged:  true,
		},
		{
			name:         "renamed GID attribute clears only the GID name",
			uidAttribute: "extension_uidNumber",
			gidAttribute: "extension_newGidNumber",
			names:        &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
			uid:          &uid,
			gid:          &gid,
			wantUID:      &uid,
			wantNames:    &token.UnixAttributeNames{UID: "extension_uidNumber"},
			wantChanged:  true,
		},
		{
			name:         "missing names drop all IDs and stay nil",
			uidAttribute: "extension_uidNumber",
			gidAttribute: "extension_gidNumber",
			uid:          &uid,
			gid:          &gid,
			wantChanged:  true,
		},
		{
			name:        "removed attributes drop all IDs and names",
			names:       &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
			uid:         &uid,
			gid:         &gid,
			wantChanged: true,
		},
		{
			name:         "snapshot without IDs is not changed but names are cleared in memory",
			uidAttribute: "extension_newUidNumber",
			gidAttribute: "extension_newGidNumber",
			names:        &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			broker := &Broker{cfg: Config{userConfig: userConfig{
				unixUIDAttribute: tc.uidAttribute,
				unixGIDAttribute: tc.gidAttribute,
			}}}
			authInfo := &token.AuthCachedInfo{
				UnixAttributeNames: tc.names,
				UserInfo: info.User{
					Name:   "alice",
					UID:    tc.uid,
					Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: tc.gid}, {Name: "sudo"}},
				},
			}

			changed := broker.dropStaleUnixIDs(authInfo)

			require.Equal(t, tc.wantChanged, changed)
			require.Equal(t, tc.wantUID, authInfo.UserInfo.UID)
			require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id", GID: tc.wantGID}, {Name: "sudo"}}, authInfo.UserInfo.Groups)
			require.Equal(t, tc.wantNames, authInfo.UnixAttributeNames)
		})
	}
}

func TestLoadCachedAuthInfoDropsStaleUnixIDsInMemory(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	gid := uint32(2001)
	broker := &Broker{cfg: Config{userConfig: userConfig{
		unixUIDAttribute: "extension_newUidNumber",
		unixGIDAttribute: "extension_gidNumber",
	}}}
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	require.NoError(t, token.CacheAuthInfo(tokenPath, &token.AuthCachedInfo{
		Token:              &oauth2.Token{AccessToken: "access-token"},
		UnixAttributeNames: &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"},
		UserInfo: info.User{
			Name:   "alice",
			UID:    &uid,
			Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}},
		},
	}))

	authInfo, err := broker.loadCachedAuthInfo(&session{tokenPath: tokenPath}, tokenPath)
	require.NoError(t, err)
	require.Nil(t, authInfo.UserInfo.UID)
	require.Equal(t, uint32(2001), *authInfo.UserInfo.Groups[0].GID)
	require.Equal(t, &token.UnixAttributeNames{GID: "extension_gidNumber"}, authInfo.UnixAttributeNames)

	stored, err := token.LoadAuthInfo(tokenPath)
	require.NoError(t, err)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID, "the cache file should not be rewritten")
	require.Equal(t, uint32(2001), *stored.UserInfo.Groups[0].GID)
	require.Equal(t, &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"}, stored.UnixAttributeNames)
}

func TestCacheCredentialsWithPreviousUserInfo(t *testing.T) {
	t.Parallel()

	oldUID := uint32(1001)
	newUID := uint32(2002)
	oldGID := uint32(3001)
	names := &token.UnixAttributeNames{UID: "extension_uidNumber", GID: "extension_gidNumber"}
	freshGroups := []info.Group{{Name: "fresh-group", UGID: "fresh-id"}}
	oldGroups := []info.Group{{Name: "old-group", UGID: "old-id", GID: &oldGID}}

	t.Run("keeps fresh profile with cached IDs and names", func(t *testing.T) {
		t.Parallel()

		broker := &Broker{cfg: Config{userConfig: userConfig{unixUIDAttribute: "extension_uidNumber"}}}
		tokenPath := filepath.Join(t.TempDir(), "token.json")
		authInfo := &token.AuthCachedInfo{
			Token: &oauth2.Token{AccessToken: "access-token"},
			UserInfo: info.User{
				Name:       "fresh-name",
				Gecos:      "fresh-gecos",
				ProviderID: "fresh-provider-id",
				UID:        &newUID,
				Groups:     freshGroups,
			},
		}
		oldAuthInfo := &token.AuthCachedInfo{
			UnixAttributeNames: names,
			UserInfo: info.User{
				Name:       "old-name",
				Gecos:      "old-gecos",
				ProviderID: "old-provider-id",
				UID:        &oldUID,
				Groups:     oldGroups,
			},
		}
		require.NoError(t, broker.cacheCredentialsWithPreviousUserInfo(&session{tokenPath: tokenPath}, authInfo, oldAuthInfo))

		stored, err := token.LoadAuthInfo(tokenPath)
		require.NoError(t, err)
		require.Equal(t, "fresh-name", stored.UserInfo.Name)
		require.Equal(t, "fresh-gecos", stored.UserInfo.Gecos)
		require.Equal(t, "fresh-provider-id", stored.UserInfo.ProviderID)
		require.Equal(t, &oldUID, stored.UserInfo.UID)
		require.Equal(t, oldGroups, stored.UserInfo.Groups)
		require.Equal(t, names, stored.UnixAttributeNames)
	})

	t.Run("no old cache writes fresh record", func(t *testing.T) {
		t.Parallel()

		broker := &Broker{cfg: Config{userConfig: userConfig{unixUIDAttribute: "extension_uidNumber"}}}
		tokenPath := filepath.Join(t.TempDir(), "token.json")
		authInfo := &token.AuthCachedInfo{
			Token:    &oauth2.Token{AccessToken: "access-token"},
			UserInfo: info.User{Name: "fresh-name", UID: &newUID, Groups: freshGroups},
		}
		require.NoError(t, broker.cacheCredentialsWithPreviousUserInfo(&session{tokenPath: tokenPath}, authInfo, nil))

		stored, err := token.LoadAuthInfo(tokenPath)
		require.NoError(t, err)
		require.Equal(t, "fresh-name", stored.UserInfo.Name)
		require.Equal(t, &newUID, stored.UserInfo.UID)
		require.Equal(t, freshGroups, stored.UserInfo.Groups)
		require.Nil(t, stored.UnixAttributeNames)
	})

	t.Run("enrichment disabled writes fresh record", func(t *testing.T) {
		t.Parallel()

		broker := &Broker{}
		tokenPath := filepath.Join(t.TempDir(), "token.json")
		authInfo := &token.AuthCachedInfo{
			Token:    &oauth2.Token{AccessToken: "access-token"},
			UserInfo: info.User{Name: "fresh-name", UID: &newUID, Groups: freshGroups},
		}
		oldAuthInfo := &token.AuthCachedInfo{
			UnixAttributeNames: names,
			UserInfo:           info.User{Name: "old-name", UID: &oldUID, Groups: slices.Clone(oldGroups)},
		}
		require.NoError(t, broker.cacheCredentialsWithPreviousUserInfo(&session{tokenPath: tokenPath}, authInfo, oldAuthInfo))

		stored, err := token.LoadAuthInfo(tokenPath)
		require.NoError(t, err)
		require.Equal(t, "fresh-name", stored.UserInfo.Name)
		require.Equal(t, &newUID, stored.UserInfo.UID)
		require.Equal(t, freshGroups, stored.UserInfo.Groups)
		require.Nil(t, stored.UnixAttributeNames)
	})
}

func TestRequiredUnixIDsStored(t *testing.T) {
	t.Parallel()

	uid := uint32(1001)
	otherUID := uint32(1002)
	gid := uint32(2001)
	otherGID := uint32(2002)
	defaultAuthInfo := &token.AuthCachedInfo{UserInfo: info.User{
		UID:    &uid,
		Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}},
	}}

	tests := map[string]struct {
		cfg      userConfig
		stored   *token.AuthCachedInfo
		authInfo *token.AuthCachedInfo
		wantOK   bool
	}{
		"matching UID": {
			cfg:    userConfig{unixUIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{UID: &uid}},
			wantOK: true,
		},
		"missing UID": {
			cfg:    userConfig{unixUIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{}},
		},
		"different UID": {
			cfg:    userConfig{unixUIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{UID: &otherUID}},
		},
		"matching GID": {
			cfg:    userConfig{unixGIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}}},
			wantOK: true,
		},
		"missing group GID": {
			cfg:    userConfig{unixGIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}}},
		},
		"different group GID": {
			cfg:    userConfig{unixGIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &otherGID}}}},
		},
		"remote group missing fresh GID": {
			cfg:      userConfig{unixGIDRequired: true},
			stored:   &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}}},
			authInfo: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}}},
		},
		"remote group missing fresh and stored GID": {
			cfg:      userConfig{unixGIDRequired: true},
			stored:   &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}}},
			authInfo: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}}},
		},
		"local group without GID": {
			cfg:    userConfig{unixGIDRequired: true},
			stored: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}}},
			authInfo: &token.AuthCachedInfo{UserInfo: info.User{Groups: []info.Group{
				{Name: "engineering", UGID: "group-id", GID: &gid},
				{Name: "linux-local", UGID: ""},
			}}},
			wantOK: true,
		},
		"no required IDs": {
			stored: &token.AuthCachedInfo{UserInfo: info.User{Name: "other"}},
			wantOK: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			authInfo := tc.authInfo
			if authInfo == nil {
				authInfo = defaultAuthInfo
			}
			require.Equal(t, tc.wantOK, requiredUnixIDsStored(tc.cfg, tc.stored, authInfo))
		})
	}
}

func TestPersistDeniedSnapshotSkipsCancelledContext(t *testing.T) {
	t.Parallel()

	broker := &Broker{}
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	original := &token.AuthCachedInfo{
		Token:    &oauth2.Token{AccessToken: "old-token"},
		UserInfo: info.User{Name: "old"},
	}
	require.NoError(t, token.CacheAuthInfo(tokenPath, original))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	broker.persistDeniedSnapshot(ctx, &session{tokenPath: tokenPath}, &token.AuthCachedInfo{
		Token:    &oauth2.Token{AccessToken: "new-token"},
		UserInfo: info.User{Name: "new"},
	})

	stored, err := token.LoadAuthInfo(tokenPath)
	require.NoError(t, err)
	require.Equal(t, "old-token", stored.Token.AccessToken)
	require.Equal(t, "old", stored.UserInfo.Name)
}

func TestCacheCredentialsWithoutPreviousCacheKeepsUserInfo(t *testing.T) {
	t.Parallel()

	broker := &Broker{cfg: Config{userConfig: userConfig{
		unixUIDAttribute: "extension_uidNumber",
	}}}
	tokenPath := filepath.Join(t.TempDir(), "token.json")
	err := broker.cacheCredentialsWithPreviousUserInfo(
		&session{tokenPath: tokenPath},
		&token.AuthCachedInfo{
			Token:    &oauth2.Token{AccessToken: "access-token"},
			UserInfo: info.User{Name: "alice"},
		},
		nil,
	)
	require.NoError(t, err)

	cached, err := token.LoadAuthInfo(tokenPath)
	require.NoError(t, err)
	require.Equal(t, "alice", cached.UserInfo.Name)
	require.Nil(t, cached.UnixAttributeNames)
}

func TestErrorMessageForDisplayReportsRequiredUID(t *testing.T) {
	t.Parallel()

	err := fmt.Errorf("%w: missing", info.ErrUnixUIDMissing)
	got := errorMessageForDisplay(err, "fallback")
	require.Equal(t, unixUIDMissingMessage, got.Message)
	require.Equal(t, denialCodePermissionDenied, got.ErrorCode)
}

func TestErrorMessageForDisplayReportsRequiredGID(t *testing.T) {
	t.Parallel()

	err := fmt.Errorf("%w: missing", info.ErrUnixGIDMissing)
	got := errorMessageForDisplay(err, "fallback")
	require.Equal(t, unixGIDMissingMessage, got.Message)
	require.Equal(t, denialCodePermissionDenied, got.ErrorCode)
}

func TestErrorMessageForDisplayDoesNotLeakAttributeNames(t *testing.T) {
	t.Parallel()

	const attribute = "extension_0123456789abcdef_unixGid"
	tests := map[string]error{
		"unreadable UID": fmt.Errorf("%w: could not read Unix UID attribute %q: %w",
			info.ErrUnixUIDRequired, attribute, errors.New("Graph failure")),
		"unreadable GID": fmt.Errorf("%w: could not read Unix GID attribute %q: %w",
			info.ErrUnixGIDRequired, attribute, errors.New("Graph failure")),
		"missing GID": fmt.Errorf("%w: Unix attribute %q is missing from group",
			info.ErrUnixGIDMissing, attribute),
	}
	for name, err := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := errorMessageForDisplay(err, unixUnavailableMessage)
			require.NotContains(t, got.Message, attribute)
		})
	}
}

func TestErrorMessageForDisplayOrder(t *testing.T) {
	t.Parallel()

	permissionErr := &providerErrors.ForDisplayError{
		Message:      "Error: the Microsoft Entra ID app is missing the User.Read permission",
		PolicyDenial: true,
	}
	tests := map[string]struct {
		err         error
		fallback    string
		wantMessage string
		wantCode    string
	}{
		"required UID wrapping a policy ForDisplayError uses the permission message": {
			err:         fmt.Errorf("%w: %w", info.ErrUnixUIDRequired, permissionErr),
			fallback:    unixUnavailableMessage,
			wantMessage: permissionErr.Message,
			wantCode:    denialCodePermissionDenied,
		},
		"required UID wrapping a plain error uses the fallback": {
			err:         fmt.Errorf("%w: %w", info.ErrUnixUIDRequired, errors.New("Graph failure")),
			fallback:    unixUnavailableMessage,
			wantMessage: unixUnavailableMessage,
		},
		"policy ForDisplayError wins over a missing value": {
			err:         errors.Join(fmt.Errorf("%w: missing", info.ErrUnixUIDMissing), permissionErr),
			fallback:    unixUnavailableMessage,
			wantMessage: permissionErr.Message,
			wantCode:    denialCodePermissionDenied,
		},
		"missing GID uses the GID message": {
			err:         fmt.Errorf("%w: missing", info.ErrUnixGIDMissing),
			fallback:    unixUnavailableMessage,
			wantMessage: unixGIDMissingMessage,
			wantCode:    denialCodePermissionDenied,
		},
		"unreadable UID with a missing GID uses the GID message": {
			err: errors.Join(
				fmt.Errorf("%w: %w", info.ErrUnixUIDRequired, errors.New("Graph failure")),
				fmt.Errorf("%w: missing", info.ErrUnixGIDMissing),
			),
			fallback:    unixUnavailableMessage,
			wantMessage: unixGIDMissingMessage,
			wantCode:    denialCodePermissionDenied,
		},
		"missing UID with an unreadable GID uses the UID message": {
			err: errors.Join(
				fmt.Errorf("%w: missing", info.ErrUnixUIDMissing),
				fmt.Errorf("%w: %w", info.ErrUnixGIDRequired, errors.New("Graph failure")),
			),
			fallback:    unixUnavailableMessage,
			wantMessage: unixUIDMissingMessage,
			wantCode:    denialCodePermissionDenied,
		},
		"missing UID and missing GID use the UID message": {
			err: errors.Join(
				fmt.Errorf("%w: missing", info.ErrUnixUIDMissing),
				fmt.Errorf("%w: missing", info.ErrUnixGIDMissing),
			),
			fallback:    unixUnavailableMessage,
			wantMessage: unixUIDMissingMessage,
			wantCode:    denialCodePermissionDenied,
		},
		"provider ID mismatch keeps the existing message": {
			err:         errProviderIDMismatch,
			fallback:    unixUnavailableMessage,
			wantMessage: accountIdentityChangedMessage,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := errorMessageForDisplay(tc.err, tc.fallback)
			require.Equal(t, tc.wantMessage, got.Message)
			require.Equal(t, tc.wantCode, got.ErrorCode)
		})
	}
}
