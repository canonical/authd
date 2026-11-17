package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/canonical/authd/brokers/internal/broker"
	"github.com/canonical/authd/brokers/internal/broker/authmodes"
	"github.com/canonical/authd/brokers/internal/broker/sessionmode"
	"github.com/canonical/authd/brokers/internal/consts"
	"github.com/canonical/authd/brokers/internal/password"
	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/providers/msentraid/himmelblau"
	"github.com/canonical/authd/brokers/internal/testutils"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	testUnixUIDAttr = "extension_uidNumber"
	testUnixGIDAttr = "extension_gidNumber"
)

func unixTestGroups() []info.Group {
	return []info.Group{{Name: "engineering", UGID: "group-id"}}
}

func newUnixTestProvider(groups []info.Group, enricher *fakeUnixAttributeEnricher) *mockEntraAuthProvider {
	if enricher == nil {
		enricher = &fakeUnixAttributeEnricher{
			uid: fakeUnixIDValue(1001),
			gid: fakeUnixIDValue(2001),
		}
	}
	provider := &mockEntraAuthProvider{
		MockProvider: &testutils.MockProvider{
			GetGroupsFunc: func() ([]info.Group, error) {
				return groups, nil
			},
		},
		unixEnricher: enricher,
	}
	return provider
}

func newUnixGroupErrorProvider(groupErr error, enricher *fakeUnixAttributeEnricher) *mockEntraAuthProvider {
	if enricher == nil {
		enricher = &fakeUnixAttributeEnricher{
			uid: fakeUnixIDValue(1001),
			gid: fakeUnixIDValue(2001),
		}
	}
	return &mockEntraAuthProvider{
		MockProvider: &testutils.MockProvider{
			GetGroupsFunc: func() ([]info.Group, error) {
				return nil, groupErr
			},
		},
		unixEnricher: enricher,
	}
}

func newEntraMFAUnixProvider(t *testing.T, groups []info.Group, enricher *fakeUnixAttributeEnricher) *mockEntraAuthProvider {
	t.Helper()
	provider := newEntraMFAProviderForTests(t, nil)
	provider.GetGroupsFunc = func() ([]info.Group, error) {
		return groups, nil
	}
	provider.unixEnricher = enricher
	return provider
}

func passwordLoginData(t *testing.T, key string) string {
	t.Helper()
	return fmt.Sprintf(`{"%s":"%s"}`, broker.AuthDataSecret, encryptSecret(t, "password", key))
}

func runPasswordLogin(t *testing.T, b *broker.Broker, sessionID, key string) (string, string, error) {
	t.Helper()
	updateAuthModes(t, b, sessionID, authmodes.Password)
	return b.IsAuthenticated(sessionID, passwordLoginData(t, key))
}

func runDeviceLogin(t *testing.T, b *broker.Broker, sessionID, key string) (string, string, error) {
	t.Helper()
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	if err != nil || access != broker.AuthNext {
		return access, data, err
	}
	updateAuthModes(t, b, sessionID, authmodes.NewPassword)
	return b.IsAuthenticated(sessionID, passwordLoginData(t, key))
}

func runEntraLogin(t *testing.T, b *broker.Broker, sessionID, key string) (string, string, error) {
	t.Helper()
	updateAuthModes(t, b, sessionID, authmodes.EntraAuth)
	access, data, err := b.IsAuthenticated(sessionID, passwordLoginData(t, key))
	if err != nil || access != broker.AuthNext {
		return access, data, err
	}
	nextModes := b.GetNextAuthModes(sessionID)
	if slices.Contains(nextModes, authmodes.EntraMFACode) {
		updateAuthModes(t, b, sessionID, authmodes.EntraMFACode)
		otpAuthData := fmt.Sprintf(`{"%s":"%s"}`, broker.AuthDataSecret, encryptSecret(t, "123456", key))
		return b.IsAuthenticated(sessionID, otpAuthData)
	}
	require.Contains(t, nextModes, authmodes.EntraMFAWait)
	updateAuthModes(t, b, sessionID, authmodes.EntraMFAWait)
	return b.IsAuthenticated(sessionID, "{}")
}

func requirePermissionDeniedMessage(t *testing.T, data, wantMessage string) {
	t.Helper()
	var payload struct {
		Message   string `json:"message"`
		ErrorCode string `json:"errorCode"`
	}
	require.NoError(t, json.Unmarshal([]byte(data), &payload))
	require.Equal(t, wantMessage, payload.Message)
	require.Equal(t, "permission-denied", payload.ErrorCode)
}

func requireCachedUnixState(t *testing.T, b *broker.Broker, sessionID string, wantUID *uint32, wantGroups []info.Group, wantNames *token.UnixAttributeNames) *token.AuthCachedInfo {
	t.Helper()
	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, wantUID, stored.UserInfo.UID)
	require.Equal(t, wantGroups, stored.UserInfo.Groups)
	require.Equal(t, wantNames, stored.UnixAttributeNames)
	return stored
}

func seedUnixCache(t *testing.T, b *broker.Broker, sessionID string, names *token.UnixAttributeNames) *token.AuthCachedInfo {
	t.Helper()
	cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL})
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = names
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))
	return cached
}

func TestDeviceAuthEnrichesAndCachesUnixAttributes(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	access, _, err := func() (string, string, error) {
		updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
		return b.IsAuthenticated(sessionID, "{}")
	}()
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access)
	updateAuthModes(t, b, sessionID, authmodes.NewPassword)
	access, data, err := b.IsAuthenticated(sessionID, passwordLoginData(t, key))
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access)
	requireUnixAttributesHiddenFromResponse(t, data)
	require.Equal(t, 1, enricher.calls)
	require.Equal(t, info.UnixAttributeConfig{UIDAttribute: testUnixUIDAttr, GIDAttribute: testUnixGIDAttr}, enricher.config)
	require.Equal(t, unixTestGroups(), enricher.fetchedGroups.Groups)
	requireCachedUnixState(t, b, sessionID, new(uint32(1001)),
		[]info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}},
		&token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
}

func requireUnixAttributesHiddenFromResponse(t *testing.T, data string) {
	t.Helper()

	var payload struct {
		UserInfo info.User `json:"userinfo"`
	}
	require.NoError(t, json.Unmarshal([]byte(data), &payload))
	require.Nil(t, payload.UserInfo.UID)
	for _, group := range payload.UserInfo.Groups {
		require.Nil(t, group.GID)
	}
}

func TestPasswordAuthEnrichesAndCachesUnixAttributes(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	generateAndStoreCachedInfo(t, tokenOptions{}, b.TokenPathForSession(sessionID))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access)
	requireUnixAttributesHiddenFromResponse(t, data)
	require.Equal(t, 1, enricher.calls)
	requireCachedUnixState(t, b, sessionID, new(uint32(1001)),
		[]info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}},
		&token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
}

func TestReturningPasswordEntraLoginEnrichesWithRefreshedToken(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	provider.refreshResult = &oauth2.Token{AccessToken: "refreshed-access-token", RefreshToken: "rotated-refresh-token"}
	provider.accessTokenUserInfo = &info.User{Name: "test-user@email.com", ProviderID: "saved-user-id"}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	generateAndStoreCachedInfo(t, tokenOptions{obtainedViaEntraAuth: true, providerID: "saved-user-id"}, b.TokenPathForSession(sessionID))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))
	cachedBefore, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.NotEqual(t, provider.refreshResult.AccessToken, cachedBefore.Token.AccessToken)

	access, _, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access)

	require.Len(t, enricher.tokens, 1)
	require.Equal(t, provider.refreshResult.AccessToken, enricher.tokens[0].AccessToken,
		"the enricher must receive the refreshed access token, not the cached one")

	cachedAfter, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, cachedBefore.Token.AccessToken, cachedAfter.Token.AccessToken,
		"the refreshed access token must not be written to disk")
	require.Equal(t, provider.refreshResult.RefreshToken, cachedAfter.Token.RefreshToken)
}

func TestReturningPasswordEntraLoginWithoutDeviceRegistrationEnforcesRequiredUID(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(3001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	provider.refreshResult = &oauth2.Token{AccessToken: "refreshed-access-token", RefreshToken: "rotated-refresh-token"}
	provider.accessTokenUserInfo = &info.User{Name: "test-user@email.com", ProviderID: "saved-user-id"}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		issuerURL:                    defaultIssuerURL,
		forceAccessCheckWithProvider: true,
		unixUIDAttribute:             testUnixUIDAttr,
		unixUIDRequired:              true,
	})

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{obtainedViaEntraAuth: true, providerID: "saved-user-id"})
	cachedUID := uint32(1001)
	cached.UserInfo.UID = &cachedUID
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id"}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, _, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access)
	require.Len(t, enricher.tokens, 1)
	require.Equal(t, provider.refreshResult.AccessToken, enricher.tokens[0].AccessToken)

	stored := requireCachedUnixState(t, b, sessionID, new(uint32(3001)),
		[]info.Group{{Name: "engineering", UGID: "group-id"}},
		&token.UnixAttributeNames{UID: testUnixUIDAttr})
	require.Nil(t, stored.DeviceRegistrationData)
	require.Equal(t, provider.refreshResult.RefreshToken, stored.Token.RefreshToken)
}

func TestEntraAuthEnrichesAndCachesUnixAttributes(t *testing.T) {
	t.Parallel()

	const username = "test-user@email.com"
	mfaAuthInfo := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := &mockEntraAuthProvider{
		MockProvider: &testutils.MockProvider{
			GetGroupsFunc: func() ([]info.Group, error) {
				return unixTestGroups(), nil
			},
		},
		flowState: &himmelblau.MFAFlowState{},
		challengeInfo: &himmelblau.MFAChallengeInfo{
			Message:           "Approve the sign-in request in Microsoft Authenticator",
			Method:            "PhoneAppNotification",
			PollingIntervalMs: 1,
			MaxPollAttempts:   1,
		},
		mfaTokenResult: newMFATokenResult(mfaAuthInfo.Token),
		unixEnricher:   enricher,
	}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})

	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	access, data, err := runEntraLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access)
	requireUnixAttributesHiddenFromResponse(t, data)
	require.Equal(t, 1, enricher.calls)
	requireCachedUnixState(t, b, sessionID, new(uint32(1001)),
		[]info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}},
		&token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
}

func TestDeviceAuthGroupFetchFailureDeniesRegardlessOfUnixSettings(t *testing.T) {
	t.Parallel()

	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			t.Parallel()

			provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), nil)
			b := newBrokerForTests(t, &brokerForTestConfig{
				Config:           broker.Config{DataDir: t.TempDir()},
				allUsersAllowed:  true,
				provider:         provider,
				issuerURL:        defaultIssuerURL,
				unixUIDAttribute: testUnixUIDAttr,
				unixGIDAttribute: testUnixGIDAttr,
				unixUIDRequired:  required,
				unixGIDRequired:  required,
			})
			sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
			cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL})
			uid, gid := uint32(1001), uint32(2001)
			cached.UserInfo.UID = &uid
			cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
			cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
			require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
			require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

			access, data, err := runDeviceLogin(t, b, sessionID, key)
			require.NoError(t, err)
			require.Equal(t, broker.AuthDenied, access, data)
		})
	}
}

func TestPasswordAndEntraGroupFetchFailureFallBackToCachedGroups(t *testing.T) {
	t.Parallel()

	for _, flow := range []string{"password", "entra"} {
		for _, forceCheck := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/forced=%t", flow, forceCheck), func(t *testing.T) {
				t.Parallel()

				const username = "test-user@email.com"
				var provider *mockEntraAuthProvider
				if flow == "entra" {
					provider = newEntraMFAUnixProvider(t, nil, nil)
					provider.GetGroupsFunc = func() ([]info.Group, error) {
						return nil, errors.New("Graph request failed")
					}
				} else {
					provider = newUnixGroupErrorProvider(errors.New("Graph request failed"), nil)
				}
				b := newBrokerForTests(t, &brokerForTestConfig{
					Config:                       broker.Config{DataDir: t.TempDir()},
					allUsersAllowed:              true,
					provider:                     provider,
					issuerURL:                    defaultIssuerURL,
					unixUIDAttribute:             testUnixUIDAttr,
					unixGIDAttribute:             testUnixGIDAttr,
					unixUIDRequired:              true,
					unixGIDRequired:              true,
					forceAccessCheckWithProvider: forceCheck,
				})
				sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
				seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

				var access, data string
				var err error
				if flow == "entra" {
					access, data, err = runEntraLogin(t, b, sessionID, key)
				} else {
					access, data, err = runPasswordLogin(t, b, sessionID, key)
				}
				require.NoError(t, err)
				if forceCheck {
					require.Equal(t, broker.AuthDenied, access, data)
					requirePermissionDeniedMessage(t, data, broker.UnixUnavailableMessage)
					return
				}
				require.Equal(t, broker.AuthGranted, access, data)
				requireCachedUnixState(t, b, sessionID, new(uint32(1001)),
					[]info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}},
					&token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
			})
		}
	}
}

func TestDeviceAuthUnixStepFailureKeepsFreshGroupsAndCachedUID(t *testing.T) {
	t.Parallel()

	for _, required := range []bool{false, true} {
		for _, forceCheck := range []bool{false, true} {
			t.Run(fmt.Sprintf("required=%t/forced=%t", required, forceCheck), func(t *testing.T) {
				t.Parallel()

				enricher := &fakeUnixAttributeEnricher{
					uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
					gid: fakeUnixIDValue(2001),
				}
				freshGroups := []info.Group{{Name: "fresh-group", UGID: "fresh-group-id"}}
				provider := newUnixTestProvider(freshGroups, enricher)
				b := newBrokerForTests(t, &brokerForTestConfig{
					Config:                       broker.Config{DataDir: t.TempDir()},
					allUsersAllowed:              true,
					provider:                     provider,
					issuerURL:                    defaultIssuerURL,
					unixUIDAttribute:             testUnixUIDAttr,
					unixGIDAttribute:             testUnixGIDAttr,
					unixUIDRequired:              required,
					forceAccessCheckWithProvider: forceCheck,
				})
				sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
				seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

				access, data, err := runDeviceLogin(t, b, sessionID, key)
				require.NoError(t, err)
				if required && forceCheck {
					require.Equal(t, broker.AuthDenied, access, data)
					requirePermissionDeniedMessage(t, data, broker.UnixUnavailableMessage)
					return
				}
				require.Equal(t, broker.AuthGranted, access, data)
				requireCachedUnixState(t, b, sessionID, new(uint32(1001)),
					[]info.Group{{Name: "fresh-group", UGID: "fresh-group-id", GID: new(uint32(2001))}},
					&token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
			})
		}
	}
}

func TestUnixAttributeFirstLoginWithoutCacheDeniesGroupFetchFailure(t *testing.T) {
	t.Parallel()

	provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), nil)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr, unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	access, data, err := runDeviceLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthDenied, access, data)
}

func TestUnixAttributeCredentialOnlyCacheLoginsWithoutForcedCheck(t *testing.T) {
	t.Parallel()

	const username = "test-user@email.com"
	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
		gid: fakeUnixIDMissing(),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr, unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: username})
	cached.UserInfo.Groups = nil
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, 1, enricher.calls, "the online login should try enrichment once")

	offlineID, offlineKey := newSessionForTests(t, b, username, sessionmode.Login)
	require.NoError(t, b.SetOffline(offlineID))
	updateAuthModes(t, b, offlineID, authmodes.Password)
	access, data, err = b.IsAuthenticated(offlineID, passwordLoginData(t, offlineKey))
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, 1, enricher.calls, "an offline login must not try enrichment")
}

func TestUnixAttributeFailuresDenyOnlyWithForcedMandatoryID(t *testing.T) {
	t.Parallel()

	for _, force := range []bool{false, true} {
		for _, mandatory := range []bool{false, true} {
			t.Run(fmt.Sprintf("forced=%t/mandatory=%t", force, mandatory), func(t *testing.T) {
				t.Parallel()

				const username = "test-user@email.com"
				enricher := &fakeUnixAttributeEnricher{
					uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
					gid: fakeUnixIDValue(2001),
				}
				provider := newUnixTestProvider(unixTestGroups(), enricher)
				b := newBrokerForTests(t, &brokerForTestConfig{
					Config:                       broker.Config{DataDir: t.TempDir()},
					allUsersAllowed:              true,
					provider:                     provider,
					issuerURL:                    defaultIssuerURL,
					unixUIDAttribute:             testUnixUIDAttr,
					unixGIDAttribute:             testUnixGIDAttr,
					unixUIDRequired:              mandatory,
					forceAccessCheckWithProvider: force,
				})
				sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
				seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

				access, data, err := runPasswordLogin(t, b, sessionID, key)
				require.NoError(t, err)
				if force && mandatory {
					require.Equal(t, broker.AuthDenied, access, data)
					requirePermissionDeniedMessage(t, data, broker.UnixUnavailableMessage)
					return
				}
				require.Equal(t, broker.AuthGranted, access, data)

				stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
				require.NoError(t, err)
				require.NotNil(t, stored.UserInfo.UID)
				require.Equal(t, uint32(1001), *stored.UserInfo.UID)
			})
		}
	}
}

func TestUnixAttributeMissingRequiredValueDeniesAndStoresClearedValue(t *testing.T) {
	t.Parallel()

	for _, flow := range []string{"device", "password", "entra"} {
		for _, attribute := range []string{"UID", "GID"} {
			for _, force := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/forced=%t", attribute, flow, force), func(t *testing.T) {
					t.Parallel()

					const username = "test-user@email.com"
					mfaInfo := generateCachedInfo(t, tokenOptions{username: username})
					enricher := &fakeUnixAttributeEnricher{
						uid: fakeUnixIDValue(1001),
						gid: fakeUnixIDValue(2001),
					}
					if attribute == "UID" {
						enricher.uid = fakeUnixIDMissing()
					} else {
						enricher.gid = fakeUnixIDMissing()
					}
					provider := &mockEntraAuthProvider{
						MockProvider: &testutils.MockProvider{
							GetGroupsFunc: func() ([]info.Group, error) {
								return unixTestGroups(), nil
							},
						},
						flowState: &himmelblau.MFAFlowState{},
						challengeInfo: &himmelblau.MFAChallengeInfo{
							Message: "Approve sign-in", Method: "PhoneAppNotification",
							PollingIntervalMs: 1, MaxPollAttempts: 1,
						},
						mfaTokenResult: newMFATokenResult(mfaInfo.Token),
						unixEnricher:   enricher,
					}
					b := newBrokerForTests(t, &brokerForTestConfig{
						Config:                       broker.Config{DataDir: t.TempDir()},
						allUsersAllowed:              true,
						provider:                     provider,
						issuerURL:                    defaultIssuerURL,
						unixUIDAttribute:             testUnixUIDAttr,
						unixGIDAttribute:             testUnixGIDAttr,
						unixUIDRequired:              attribute == "UID",
						unixGIDRequired:              attribute == "GID",
						forceAccessCheckWithProvider: force,
					})
					sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
					seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

					var access, data string
					var err error
					switch flow {
					case "device":
						access, data, err = runDeviceLogin(t, b, sessionID, key)
					case "entra":
						access, data, err = runEntraLogin(t, b, sessionID, key)
					default:
						access, data, err = runPasswordLogin(t, b, sessionID, key)
					}
					require.NoError(t, err)
					require.Equal(t, broker.AuthDenied, access, data)
					if attribute == "UID" {
						requirePermissionDeniedMessage(t, data, broker.UnixUIDMissingMessage)
					} else {
						requirePermissionDeniedMessage(t, data, broker.UnixGIDMissingMessage)
					}

					stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
					require.NoError(t, err)
					if attribute == "UID" {
						require.Nil(t, stored.UserInfo.UID, "the provider reported the required UID as missing")
						require.NotNil(t, stored.UserInfo.Groups[0].GID)
					} else {
						require.NotNil(t, stored.UserInfo.UID)
						require.Nil(t, stored.UserInfo.Groups[0].GID, "the provider reported the required GID as missing")
					}
					require.Equal(t, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}, stored.UnixAttributeNames)
				})
			}
		}
	}
}

func TestUnixAttributeForcedFirstLoginWritesNoToken(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDMissing(), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		issuerURL:                    defaultIssuerURL,
		unixUIDAttribute:             testUnixUIDAttr,
		unixGIDAttribute:             testUnixGIDAttr,
		unixUIDRequired:              true,
		forceAccessCheckWithProvider: true,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthDenied, access, data)
	requirePermissionDeniedMessage(t, data, broker.UnixUIDMissingMessage)
	_, err = os.Stat(b.TokenPathForSession(sessionID))
	require.ErrorIs(t, err, os.ErrNotExist)
	_ = key
}

func TestMissingRequiredUIDOnFirstLoginDenialPersistsRegistrationWithoutUnixSnapshot(t *testing.T) {
	t.Parallel()

	const username = "test-user@email.com"
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDMissing(), gid: fakeUnixIDValue(2001)}
	provider := newEntraMFAUnixProvider(t, unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		issuerURL:                    defaultIssuerURL,
		registerDevice:               true,
		unixUIDAttribute:             testUnixUIDAttr,
		unixGIDAttribute:             testUnixGIDAttr,
		unixUIDRequired:              true,
		forceAccessCheckWithProvider: true,
	})
	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	advanceToEntraMFACode(t, b, sessionID, key)

	access, data := submitEntraMFACode(t, b, sessionID, key)
	require.Equal(t, broker.AuthDenied, access, data)
	requirePermissionDeniedMessage(t, data, broker.UnixUIDMissingMessage)

	cached, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.NotEmpty(t, cached.DeviceRegistrationData)
	require.NotZero(t, cached.DeviceRegistrationDataObtainedAt)
	require.NotNil(t, cached.Token)
	require.Nil(t, cached.UserInfo.UID)
	require.Empty(t, cached.UserInfo.Groups)
	require.Nil(t, cached.UnixAttributeNames)
}

func TestUnixAttributeChangeDoesNotUseStaleIDs(t *testing.T) {
	t.Parallel()

	for _, flow := range []string{"offline", "fallback", "forced"} {
		for _, requireIDs := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/required=%t", flow, requireIDs), func(t *testing.T) {
				t.Parallel()
				const username = "test-user@email.com"
				enricher := &fakeUnixAttributeEnricher{
					uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
					gid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
				}
				provider := newUnixTestProvider(unixTestGroups(), enricher)
				b := newBrokerForTests(t, &brokerForTestConfig{
					Config:                       broker.Config{DataDir: t.TempDir()},
					allUsersAllowed:              true,
					provider:                     provider,
					issuerURL:                    defaultIssuerURL,
					unixUIDAttribute:             testUnixUIDAttr,
					unixGIDAttribute:             testUnixGIDAttr,
					unixUIDRequired:              requireIDs,
					unixGIDRequired:              requireIDs,
					forceAccessCheckWithProvider: flow == "forced",
				})
				sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
				cached := generateCachedInfo(t, tokenOptions{username: username})
				uid, gid := uint32(1001), uint32(2001)
				cached.UserInfo.UID = &uid
				cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}, {Name: "sudo"}}
				cached.UnixAttributeNames = &token.UnixAttributeNames{UID: "extension_oldUidNumber", GID: "extension_oldGidNumber"}
				cached.Token.RefreshToken = "old-refresh-token"
				require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
				require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

				loginID, loginKey := sessionID, key
				if flow == "offline" {
					loginID, loginKey = newSessionForTests(t, b, username, sessionmode.Login)
					require.NoError(t, b.SetOffline(loginID))
				}
				access, data, err := runPasswordLogin(t, b, loginID, loginKey)
				require.NoError(t, err)
				if flow == "forced" && requireIDs {
					require.Equal(t, broker.AuthDenied, access, data)
					requirePermissionDeniedMessage(t, data, broker.UnixUnavailableMessage)
				} else {
					require.Equal(t, broker.AuthGranted, access, data)
				}

				stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
				require.NoError(t, err)
				if flow == "offline" || (flow == "forced" && requireIDs) {
					// The login does not write the cache, and loading it never rewrites
					// the file, so the old data stays on disk.
					require.Equal(t, &uid, stored.UserInfo.UID)
					require.Equal(t, cached.UserInfo.Groups, stored.UserInfo.Groups)
					require.Equal(t, cached.UnixAttributeNames, stored.UnixAttributeNames)
				} else {
					require.Nil(t, stored.UserInfo.UID)
					require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id"}}, stored.UserInfo.Groups)
					require.Equal(t, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}, stored.UnixAttributeNames)
				}
			})
		}
	}
}

func TestUnixAttributeOptionalFailureFallsBackWithForcedCheck(t *testing.T) {
	t.Parallel()

	for _, flow := range []string{"password", "entra"} {
		t.Run(flow, func(t *testing.T) {
			t.Parallel()

			const username = "test-user@email.com"
			enricher := &fakeUnixAttributeEnricher{
				uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
				gid: fakeUnixIDValue(2001),
			}
			var provider *mockEntraAuthProvider
			if flow == "entra" {
				provider = newEntraMFAUnixProvider(t, unixTestGroups(), enricher)
			} else {
				provider = newUnixTestProvider(unixTestGroups(), enricher)
			}
			b := newBrokerForTests(t, &brokerForTestConfig{
				Config:                       broker.Config{DataDir: t.TempDir()},
				allUsersAllowed:              true,
				provider:                     provider,
				issuerURL:                    defaultIssuerURL,
				unixUIDAttribute:             testUnixUIDAttr,
				unixGIDAttribute:             testUnixGIDAttr,
				forceAccessCheckWithProvider: true,
			})
			sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
			seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

			var access, data string
			var err error
			if flow == "entra" {
				access, data, err = runEntraLogin(t, b, sessionID, key)
			} else {
				access, data, err = runPasswordLogin(t, b, sessionID, key)
			}
			require.NoError(t, err)
			require.Equal(t, broker.AuthGranted, access, data)

			stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
			require.NoError(t, err)
			require.NotNil(t, stored.UserInfo.UID)
			require.Equal(t, uint32(1001), *stored.UserInfo.UID)
		})
	}
}

func TestRequiredMissingUnixIDAlwaysDenies(t *testing.T) {
	t.Parallel()

	for _, attribute := range []string{"UID", "GID"} {
		for _, forceCheck := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/forced=%t", attribute, forceCheck), func(t *testing.T) {
				t.Parallel()
				enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
				if attribute == "UID" {
					enricher.uid = fakeUnixIDMissing()
				} else {
					enricher.gid = fakeUnixIDMissing()
				}
				provider := newUnixTestProvider(unixTestGroups(), enricher)
				b := newBrokerForTests(t, &brokerForTestConfig{
					Config:                       broker.Config{DataDir: t.TempDir()},
					allUsersAllowed:              true,
					provider:                     provider,
					issuerURL:                    defaultIssuerURL,
					unixUIDAttribute:             testUnixUIDAttr,
					unixGIDAttribute:             testUnixGIDAttr,
					unixUIDRequired:              attribute == "UID",
					unixGIDRequired:              attribute == "GID",
					forceAccessCheckWithProvider: forceCheck,
				})
				sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
				seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
				access, data, err := runPasswordLogin(t, b, sessionID, key)
				require.NoError(t, err)
				require.Equal(t, broker.AuthDenied, access, data)
			})
		}
	}
}

func TestRequiredMissingUnixIDDenialWithWriteErrorStillDenies(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDMissing(), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		unixUIDRequired:  true,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	tokenPath := b.TokenPathForSession(sessionID)
	seed := seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
	require.Equal(t, uint32(1001), *seed.UserInfo.UID)
	var setupErr error
	enricher.beforeEnrich = func() {
		if err := os.Remove(tokenPath); err != nil {
			setupErr = err
			return
		}
		setupErr = os.Mkdir(tokenPath, 0700)
	}

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, setupErr)
	require.NoError(t, err)
	require.Equal(t, broker.AuthDenied, access, data)
	requirePermissionDeniedMessage(t, data, broker.UnixUIDMissingMessage)
}

func TestOptionalGroupFetchFailureWithWriteErrorStillGrants(t *testing.T) {
	// The cache write hook is global, so this test must not run in parallel.
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
	restore := broker.SetCacheAuthInfoHookForTests(func(string, *token.AuthCachedInfo) error {
		return errors.New("cache write failed")
	})
	t.Cleanup(restore)

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	var payload struct {
		UserInfo info.User `json:"userinfo"`
	}
	require.NoError(t, json.Unmarshal([]byte(data), &payload))
	require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id"}}, payload.UserInfo.Groups)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
	require.NotNil(t, stored.UserInfo.Groups[0].GID)
	require.Equal(t, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}, stored.UnixAttributeNames)
}

func TestForceCheckPasswordTransientWriteErrorStillRunsLookup(t *testing.T) {
	// The cache write hook is global, so this test must not run in parallel.
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		issuerURL:                    defaultIssuerURL,
		unixUIDAttribute:             testUnixUIDAttr,
		unixGIDAttribute:             testUnixGIDAttr,
		unixUIDRequired:              true,
		forceAccessCheckWithProvider: true,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

	lookupRan := false
	enricher.beforeEnrich = func() { lookupRan = true }
	restore := broker.SetCacheAuthInfoHookForTests(func(path string, authInfo *token.AuthCachedInfo) error {
		if !lookupRan {
			return errors.New("transient write failure before lookup")
		}
		return token.CacheAuthInfo(path, authInfo)
	})
	t.Cleanup(restore)

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, 1, enricher.calls, "the live lookup must run even with a transient cache write error")
	require.True(t, lookupRan)
}

func TestFinishAuthPersistenceRuleOnWriteFailure(t *testing.T) {
	// The cache write hook is global, so this test must not run in parallel.
	tests := map[string]struct {
		forceCheck  bool
		uidRequired bool
		gidRequired bool

		oldUID        *uint32
		oldGID        *uint32
		oldNames      *token.UnixAttributeNames
		freshUID      uint32
		freshGID      uint32
		gidUnreadable bool
		firstLogin    bool
		wantDenied    bool
	}{
		"first_login_required_UID_write_fails": {
			uidRequired: true,
			freshUID:    1001,
			firstLogin:  true,
			wantDenied:  true,
		},
		"returning_same_UID_write_fails_allowed": {
			uidRequired: true,
			oldUID:      new(uint32(1001)),
			oldNames:    &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr},
			freshUID:    1001,
		},
		"returning_different_UID_write_fails_denied": {
			uidRequired: true,
			oldUID:      new(uint32(1001)),
			oldNames:    &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr},
			freshUID:    2002,
			wantDenied:  true,
		},
		"required_GID_new_group_GID_write_fails_denied": {
			gidRequired: true,
			oldUID:      new(uint32(1001)),
			oldGID:      new(uint32(2001)),
			oldNames:    &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr},
			freshUID:    1001,
			freshGID:    2002,
			wantDenied:  true,
		},
		"stale_names_cache_write_fails_denied": {
			uidRequired: true,
			oldUID:      new(uint32(1001)),
			oldNames:    &token.UnixAttributeNames{UID: "extension_oldUidNumber", GID: testUnixGIDAttr},
			freshUID:    1001,
			wantDenied:  true,
		},
		"force_on_write_fails_denied_even_with_matching_cache": {
			forceCheck:  true,
			uidRequired: true,
			oldUID:      new(uint32(1001)),
			oldNames:    &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr},
			freshUID:    1001,
			wantDenied:  true,
		},
		"required_GID_unavailable_missing_GID_write_fails_denied": {
			gidRequired:   true,
			oldUID:        new(uint32(1001)),
			oldNames:      &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr},
			freshUID:      1001,
			gidUnreadable: true,
			wantDenied:    true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			enricher := &fakeUnixAttributeEnricher{
				uid: fakeUnixIDValue(tc.freshUID),
				gid: fakeUnixIDValue(tc.freshGID),
			}
			if tc.gidUnreadable {
				enricher.gid = fakeUnixIDUnreadable(errors.New("Graph request failed"))
			}
			provider := newUnixTestProvider(unixTestGroups(), enricher)
			b := newBrokerForTests(t, &brokerForTestConfig{
				Config:                       broker.Config{DataDir: t.TempDir()},
				allUsersAllowed:              true,
				provider:                     provider,
				issuerURL:                    defaultIssuerURL,
				unixUIDAttribute:             testUnixUIDAttr,
				unixGIDAttribute:             testUnixGIDAttr,
				unixUIDRequired:              tc.uidRequired,
				unixGIDRequired:              tc.gidRequired,
				forceAccessCheckWithProvider: tc.forceCheck,
			})
			sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
			if tc.firstLogin {
				// Device login without existing cache writes only in finishAuth.
				restore := broker.SetCacheAuthInfoHookForTests(func(string, *token.AuthCachedInfo) error {
					return errors.New("cache write failed")
				})
				t.Cleanup(restore)
				updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
				access, _, err := b.IsAuthenticated(sessionID, "{}")
				require.NoError(t, err)
				require.Equal(t, broker.AuthNext, access)
				updateAuthModes(t, b, sessionID, authmodes.NewPassword)
				access, data, err := b.IsAuthenticated(sessionID, passwordLoginData(t, key))
				require.NoError(t, err)
				if tc.wantDenied {
					require.Equal(t, broker.AuthDenied, access, data)
				}
				return
			}

			cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com"})
			cached.UserInfo.UID = tc.oldUID
			if tc.oldGID != nil {
				cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: tc.oldGID}}
			} else {
				cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id"}}
			}
			cached.UnixAttributeNames = tc.oldNames
			require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
			require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

			restore := broker.SetCacheAuthInfoHookForTests(func(string, *token.AuthCachedInfo) error {
				return errors.New("cache write failed")
			})
			t.Cleanup(restore)

			access, data, err := runPasswordLogin(t, b, sessionID, key)
			require.NoError(t, err)
			if tc.wantDenied {
				require.Equal(t, broker.AuthDenied, access, data)
			} else {
				require.Equal(t, broker.AuthGranted, access, data)
			}
		})
	}
}

func TestCancelledLoginBeforeDeniedWriteDoesNotWrite(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDMissing(),
		gid: fakeUnixIDValue(2001),
		beforeEnrich: func() {
			cancel()
		},
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		unixUIDRequired:  true,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})
	tokenPath := b.TokenPathForSession(sessionID)
	before, err := os.ReadFile(tokenPath)
	require.NoError(t, err)

	require.NoError(t, b.SetAvailableMode(sessionID, authmodes.Password))
	_, err = b.SelectAuthenticationMode(sessionID, authmodes.Password)
	require.NoError(t, err)
	access, _ := b.HandleIsAuthenticated(ctx, sessionID, map[string]string{
		broker.AuthDataSecret: encryptSecret(t, "password", key),
	})
	require.Equal(t, broker.AuthCancelled, access)

	after, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestFreshRegistrationWithRequiredUIDExchangeError(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(&providerErrors.RetryWithDeviceAuthError{Err: errors.New("device registration is not replicated yet")}),
		gid: fakeUnixIDValue(2001),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		registerDevice:               true,
		unixUIDAttribute:             testUnixUIDAttr,
		unixGIDAttribute:             testUnixGIDAttr,
		unixUIDRequired:              true,
		forceAccessCheckWithProvider: true,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthDenied, access, data)
	requirePermissionDeniedMessage(t, data, broker.UnixUnavailableMessage)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, mockDeviceRegistrationData, stored.DeviceRegistrationData)
	require.NotZero(t, stored.DeviceRegistrationDataObtainedAt)
	_ = key
}

func TestStaleRegistrationWithRequiredUIDExchangeErrorClearsRegistration(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(&providerErrors.RetryWithDeviceAuthError{Err: errors.New("device authentication failed")}),
		gid: fakeUnixIDValue(2001),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:                       broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:              true,
		provider:                     provider,
		registerDevice:               true,
		unixUIDAttribute:             testUnixUIDAttr,
		unixGIDAttribute:             testUnixGIDAttr,
		unixUIDRequired:              true,
		forceAccessCheckWithProvider: true,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL, isForDeviceRegistration: true})
	cached.DeviceRegistrationData = mockDeviceRegistrationData
	cached.DeviceRegistrationDataObtainedAt = time.Now().Add(-10 * time.Minute).Unix()
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))

	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)
	require.Contains(t, data, "token issue")
	require.ElementsMatch(t, []string{authmodes.EntraAuth, authmodes.Device, authmodes.DeviceQr}, b.GetNextAuthModes(sessionID))

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Empty(t, stored.DeviceRegistrationData)
	require.Zero(t, stored.DeviceRegistrationDataObtainedAt)
	require.NotNil(t, stored.UserInfo.UID,
		"clearing stale registration must preserve the cached UID")
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
	require.Equal(t, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}, stored.UnixAttributeNames)
	_ = key
}

func TestOptionalUIDExchangeErrorDoesNotReEnrollOrClearRegistration(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(&providerErrors.RetryWithDeviceAuthError{Err: errors.New("device authentication failed")}),
		gid: fakeUnixIDValue(2001),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		registerDevice:   true,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL, isForDeviceRegistration: true})
	cached.DeviceRegistrationData = mockDeviceRegistrationData
	cached.DeviceRegistrationDataObtainedAt = time.Now().Add(-10 * time.Minute).Unix()
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))

	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)
	require.Equal(t, 0, provider.registrationEnrollments)
	require.Equal(t, mockDeviceRegistrationData, provider.registrationExistingData)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, mockDeviceRegistrationData, stored.DeviceRegistrationData)
	_ = key
}

func TestRequiredUIDExchangeErrorWithoutForceIsAcceptedWithWarning(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(&providerErrors.RetryWithDeviceAuthError{Err: errors.New("device authentication failed")}),
		gid: fakeUnixIDValue(2001),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		registerDevice:   true,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		unixUIDRequired:  true,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)
	require.Equal(t, 1, enricher.calls)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, mockDeviceRegistrationData, stored.DeviceRegistrationData)
	require.NotZero(t, stored.DeviceRegistrationDataObtainedAt)
	_ = key
}

func TestFreshRegistrationTimestampClearedOnSuccessfulEnrichedLookup(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		registerDevice:   true,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.NotEmpty(t, stored.DeviceRegistrationData)
	require.Zero(t, stored.DeviceRegistrationDataObtainedAt, "a full successful lookup must clear the fresh registration timestamp")
	_ = key
}

func TestGraphFailureKeepsFreshProfileAndCachedUID(t *testing.T) {
	t.Parallel()

	freshName := "fresh-user@email.com"
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newEntraMFAUnixProvider(t, nil, enricher)
	provider.GetGroupsFunc = func() ([]info.Group, error) {
		return nil, errors.New("Graph request failed")
	}
	provider.accessTokenUserInfo = &info.User{
		Name:       freshName,
		ProviderID: "test-user-id",
		Home:       "/home/fresh",
		Shell:      "/bin/zsh",
		Gecos:      "Fresh User",
	}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, freshName, sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: freshName, issuer: defaultIssuerURL})
	cached.UserInfo.Name = "old-user@email.com"
	cached.UserInfo.Gecos = "Old User"
	cached.UserInfo.ProviderID = "test-user-id"
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runEntraLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	var payload struct {
		UserInfo info.User `json:"userinfo"`
	}
	require.NoError(t, json.Unmarshal([]byte(data), &payload))
	require.Equal(t, freshName, payload.UserInfo.Name)
	require.Equal(t, "Fresh User", payload.UserInfo.Gecos)
	require.Equal(t, "/home/fresh", payload.UserInfo.Home)
	require.Equal(t, "/bin/zsh", payload.UserInfo.Shell)
	require.Equal(t, "test-user-id", payload.UserInfo.ProviderID)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Equal(t, freshName, stored.UserInfo.Name)
	require.Equal(t, "Fresh User", stored.UserInfo.Gecos)
	require.Equal(t, "/home/fresh", stored.UserInfo.Home)
	require.Equal(t, "/bin/zsh", stored.UserInfo.Shell)
	require.Equal(t, "test-user-id", stored.UserInfo.ProviderID)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
	require.Equal(t, cached.UserInfo.Groups, stored.UserInfo.Groups)
}

func TestGraphFailureAllowsLoginForNewNameInAllowedUsers(t *testing.T) {
	t.Parallel()

	freshName := "new-name@email.com"
	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newEntraMFAUnixProvider(t, nil, enricher)
	provider.GetGroupsFunc = func() ([]info.Group, error) {
		return nil, errors.New("Graph request failed")
	}
	provider.accessTokenUserInfo = &info.User{
		Name:       freshName,
		ProviderID: "test-user-id",
	}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allowedUsers:     map[string]struct{}{freshName: {}},
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, freshName, sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: freshName, issuer: defaultIssuerURL})
	cached.UserInfo.Name = "old-name@email.com"
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runEntraLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
}

func TestLegacyCacheWithoutProviderIDMigratesOnGraphFailure(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	oldTokenPath := b.TokenPathForSession(sessionID)
	cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL})
	cached.UserInfo.ProviderID = ""
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(oldTokenPath, cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	oldUsernameDir := filepath.Dir(oldTokenPath)
	providerDir := filepath.Join(filepath.Dir(oldUsernameDir), "test-user-id")
	require.Equal(t, filepath.Join(providerDir, "token.json"), b.TokenPathForSession(sessionID))
	stored, err := token.LoadAuthInfo(filepath.Join(providerDir, "token.json"))
	require.NoError(t, err)
	require.Equal(t, "test-user-id", stored.UserInfo.ProviderID)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
	linkInfo, err := os.Lstat(oldUsernameDir)
	require.NoError(t, err)
	require.NotZero(t, linkInfo.Mode()&os.ModeSymlink)
}

func TestDeviceAuthRenamedUserKeepsCachedUnixDataAndRegistration(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
		gid: fakeUnixIDValue(2001),
	}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		registerDevice:   true,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
		tokenHandlerOptions: &testutils.TokenHandlerOptions{
			IDTokenClaims: []map[string]interface{}{
				{"aud": consts.MicrosoftBrokerAppID},
				{"aud": consts.MicrosoftBrokerAppID},
			},
		},
	})
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	oldTokenPath := filepath.Join(providerIDDir, "token.json")
	cached := generateCachedInfo(t, tokenOptions{username: "old-user@email.com", issuer: defaultIssuerURL})
	cached.DeviceRegistrationData = mockDeviceRegistrationData
	cached.DeviceRegistrationDataObtainedAt = time.Now().Add(-time.Hour).Unix()
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(oldTokenPath, cached))

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)
	updateAuthModes(t, b, sessionID, authmodes.NewPassword)
	access, data, err = b.IsAuthenticated(sessionID, passwordLoginData(t, key))
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	require.Equal(t, filepath.Join(providerIDDir, "token.json"), b.TokenPathForSession(sessionID))
	require.Zero(t, provider.registrationEnrollments)
	require.Equal(t, mockDeviceRegistrationData, provider.registrationExistingData)
	stored, err := token.LoadAuthInfo(filepath.Join(providerIDDir, "token.json"))
	require.NoError(t, err)
	require.Equal(t, mockDeviceRegistrationData, stored.DeviceRegistrationData)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
	require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}}, stored.UserInfo.Groups)
}

func TestEntraAuthRenamedUserKeepsCachedUnixDataRawIDTokenAndRegistration(t *testing.T) {
	t.Parallel()

	const username = "test-user@email.com"
	mfaAuthInfo := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	enricher := &fakeUnixAttributeEnricher{
		uid: fakeUnixIDUnreadable(errors.New("Graph request failed")),
		gid: fakeUnixIDValue(2001),
	}
	provider := &mockEntraAuthProvider{
		MockProvider: &testutils.MockProvider{
			GetGroupsFunc: func() ([]info.Group, error) {
				return unixTestGroups(), nil
			},
		},
		flowState: &himmelblau.MFAFlowState{},
		challengeInfo: &himmelblau.MFAChallengeInfo{
			Message: "Approve sign-in", Method: "PhoneAppNotification",
			PollingIntervalMs: 1, MaxPollAttempts: 1,
		},
		mfaTokenResult: newMFATokenResult(mfaAuthInfo.Token),
		unixEnricher:   enricher,
	}
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		registerDevice:   true,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	oldTokenPath := filepath.Join(providerIDDir, "token.json")
	cached := generateCachedInfo(t, tokenOptions{username: "old-user@email.com", issuer: defaultIssuerURL})
	cached.RawIDToken = "old-raw-id-token"
	cached.DeviceRegistrationData = mockDeviceRegistrationData
	cached.DeviceRegistrationDataObtainedAt = time.Now().Add(-time.Hour).Unix()
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(oldTokenPath, cached))

	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	access, data, err := runEntraLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	require.Equal(t, oldTokenPath, b.TokenPathForSession(sessionID))
	require.Zero(t, provider.registrationEnrollments)
	stored, err := token.LoadAuthInfo(oldTokenPath)
	require.NoError(t, err)
	require.Equal(t, "old-raw-id-token", stored.RawIDToken)
	require.Equal(t, mockDeviceRegistrationData, stored.DeviceRegistrationData)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(1001), *stored.UserInfo.UID)
}

func TestRenamedUserWithBoundProviderIDKeepsProviderIDDirectory(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDUnreadable(errors.New("Graph request failed")), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	oldTokenPath := filepath.Join(providerIDDir, "token.json")
	cached := generateCachedInfo(t, tokenOptions{username: "old-user@email.com", issuer: defaultIssuerURL})
	cached.DeviceRegistrationData = mockDeviceRegistrationData
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(oldTokenPath, cached))

	sessionID, key, err := b.NewSession("test-user@email.com", "some lang", sessionmode.Login, "test-user-id")
	require.NoError(t, err)
	require.Equal(t, oldTokenPath, b.TokenPathForSession(sessionID))
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthNext, access, data)
	updateAuthModes(t, b, sessionID, authmodes.NewPassword)
	access, data, err = b.IsAuthenticated(sessionID, passwordLoginData(t, key))
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, oldTokenPath, b.TokenPathForSession(sessionID))
	require.Zero(t, provider.registrationEnrollments)
}

func TestRenamedUserWithConflictingProviderIDDirectoryDeniesBeforeWrite(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixTestProvider(unixTestGroups(), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	oldTokenPath := filepath.Join(providerIDDir, "token.json")
	cached := generateCachedInfo(t, tokenOptions{username: "old-user@email.com", issuer: defaultIssuerURL, providerID: "other-provider-id"})
	require.NoError(t, token.CacheAuthInfo(oldTokenPath, cached))
	before, err := os.ReadFile(oldTokenPath)
	require.NoError(t, err)

	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	updateAuthModes(t, b, sessionID, authmodes.DeviceQr)
	access, data, err := b.IsAuthenticated(sessionID, "{}")
	require.NoError(t, err)
	require.Equal(t, broker.AuthDenied, access, data)
	require.Contains(t, data, "account identity changed")
	after, err := os.ReadFile(oldTokenPath)
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, err = os.Stat(b.TokenPathForSession(sessionID))
	require.ErrorIs(t, err, os.ErrNotExist)
	_ = key
}

func TestUnixAttributeFallbackPreservesCredentialsAndSnapshot(t *testing.T) {
	t.Parallel()

	for _, flow := range []string{"device", "password", "entra"} {
		t.Run(flow, func(t *testing.T) {
			t.Parallel()

			const username = "test-user@email.com"
			enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
			var provider *mockEntraAuthProvider
			if flow == "entra" {
				provider = newEntraMFAUnixProvider(t, nil, enricher)
				provider.GetGroupsFunc = func() ([]info.Group, error) {
					return nil, errors.New("Graph request failed")
				}
			} else {
				provider = newUnixGroupErrorProvider(errors.New("Graph request failed"), enricher)
			}
			b := newBrokerForTests(t, &brokerForTestConfig{
				Config:           broker.Config{DataDir: t.TempDir()},
				allUsersAllowed:  true,
				provider:         provider,
				issuerURL:        defaultIssuerURL,
				unixUIDAttribute: testUnixUIDAttr,
				unixGIDAttribute: testUnixGIDAttr,
			})
			sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
			seedUnixCache(t, b, sessionID, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr})

			var access, data string
			var err error
			switch flow {
			case "device":
				access, data, err = runDeviceLogin(t, b, sessionID, key)
			case "entra":
				access, data, err = runEntraLogin(t, b, sessionID, key)
			default:
				access, data, err = runPasswordLogin(t, b, sessionID, key)
			}
			require.NoError(t, err)
			if flow == "device" {
				require.Equal(t, broker.AuthDenied, access, data)
				return
			}
			require.Equal(t, broker.AuthGranted, access, data)
			stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
			require.NoError(t, err)
			require.NotNil(t, stored.UserInfo.UID)
			require.Equal(t, uint32(1001), *stored.UserInfo.UID)
			require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}}, stored.UserInfo.Groups)
			require.Equal(t, &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}, stored.UnixAttributeNames)
		})
	}
}

func TestBothCacheDirsConsolidationWinnerIsLoaded(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	username := "test-user@email.com"
	usernameDir, err := b.UserDataDir(username)
	require.NoError(t, err)
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(usernameDir, 0700))
	require.NoError(t, os.MkdirAll(providerIDDir, 0700))

	older := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	older.UserInfo.ProviderID = "test-user-id"
	oldUID, oldGID := uint32(1001), uint32(2001)
	older.UserInfo.UID = &oldUID
	older.UserInfo.Groups = []info.Group{{Name: "old-group", UGID: "old-group-id", GID: &oldGID}}
	older.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	providerTokenPath := filepath.Join(providerIDDir, "token.json")
	require.NoError(t, token.CacheAuthInfo(providerTokenPath, older))

	newer := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	newer.UserInfo.ProviderID = ""
	newUID, newGID := uint32(2002), uint32(3003)
	newer.UserInfo.UID = &newUID
	newer.UserInfo.Groups = []info.Group{{Name: "newer-group", UGID: "newer-group-id", GID: &newGID}}
	newer.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	usernameTokenPath := filepath.Join(usernameDir, "token.json")
	require.NoError(t, token.CacheAuthInfo(usernameTokenPath, newer))
	require.NoError(t, os.Chtimes(providerTokenPath, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)))
	require.NoError(t, os.Chtimes(usernameTokenPath, time.Now().Add(time.Hour), time.Now().Add(time.Hour)))
	require.NoError(t, password.HashAndStorePassword("password", filepath.Join(usernameDir, "password")))

	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, filepath.Join(providerIDDir, "token.json"), b.TokenPathForSession(sessionID))

	stored, err := token.LoadAuthInfo(filepath.Join(providerIDDir, "token.json"))
	require.NoError(t, err)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(2002), *stored.UserInfo.UID)
	require.Equal(t, []info.Group{{Name: "newer-group", UGID: "newer-group-id", GID: &newGID}}, stored.UserInfo.Groups)
}

// TestPasswordLoginKeepsNewerProviderIDCacheWhenGraphLookupFails covers a
// legacy username cache without a provider ID that is older than an existing
// provider ID cache. The cache is consolidated during the login, after the
// legacy token was loaded. The fallback must use the provider ID cache values,
// not the discarded legacy ones.
func TestPasswordLoginKeepsNewerProviderIDCacheWhenGraphLookupFails(t *testing.T) {
	t.Parallel()

	enricher := &fakeUnixAttributeEnricher{uid: fakeUnixIDValue(1001), gid: fakeUnixIDValue(2001)}
	provider := newUnixGroupErrorProvider(errors.New("Graph request failed"), enricher)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:           broker.Config{DataDir: t.TempDir()},
		allUsersAllowed:  true,
		provider:         provider,
		issuerURL:        defaultIssuerURL,
		unixUIDAttribute: testUnixUIDAttr,
		unixGIDAttribute: testUnixGIDAttr,
	})
	username := "test-user@email.com"
	usernameDir, err := b.UserDataDir(username)
	require.NoError(t, err)
	providerIDDir, err := b.UserDataDir("test-user-id")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(usernameDir, 0700))
	require.NoError(t, os.MkdirAll(providerIDDir, 0700))

	names := &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}

	legacy := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	legacy.UserInfo.ProviderID = ""
	legacyUID, legacyGID := uint32(1001), uint32(2001)
	legacy.UserInfo.UID = &legacyUID
	legacy.UserInfo.Groups = []info.Group{{Name: "legacy-group", UGID: "legacy-group-id", GID: &legacyGID}}
	legacy.UnixAttributeNames = names
	legacyTokenPath := filepath.Join(usernameDir, "token.json")
	require.NoError(t, token.CacheAuthInfo(legacyTokenPath, legacy))

	current := generateCachedInfo(t, tokenOptions{username: username, issuer: defaultIssuerURL})
	current.UserInfo.ProviderID = "test-user-id"
	currentUID, currentGID := uint32(2002), uint32(3003)
	current.UserInfo.UID = &currentUID
	current.UserInfo.Groups = []info.Group{{Name: "current-group", UGID: "current-group-id", GID: &currentGID}}
	current.UnixAttributeNames = names
	providerTokenPath := filepath.Join(providerIDDir, "token.json")
	require.NoError(t, token.CacheAuthInfo(providerTokenPath, current))

	require.NoError(t, os.Chtimes(legacyTokenPath, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)))
	require.NoError(t, os.Chtimes(providerTokenPath, time.Now().Add(time.Hour), time.Now().Add(time.Hour)))
	require.NoError(t, password.HashAndStorePassword("password", filepath.Join(usernameDir, "password")))

	sessionID, key := newSessionForTests(t, b, username, sessionmode.Login)
	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)
	require.Equal(t, providerTokenPath, b.TokenPathForSession(sessionID))

	stored, err := token.LoadAuthInfo(providerTokenPath)
	require.NoError(t, err)
	require.NotNil(t, stored.UserInfo.UID)
	require.Equal(t, uint32(2002), *stored.UserInfo.UID)
	require.Equal(t, []info.Group{{Name: "current-group", UGID: "current-group-id", GID: &currentGID}}, stored.UserInfo.Groups)
}

func TestFeatureDisabledRemovesUnixAttributeNamesOnSuccess(t *testing.T) {
	t.Parallel()

	provider := newUnixTestProvider(unixTestGroups(), nil)
	b := newBrokerForTests(t, &brokerForTestConfig{
		Config:          broker.Config{DataDir: t.TempDir()},
		allUsersAllowed: true,
		provider:        provider,
		issuerURL:       defaultIssuerURL,
	})
	sessionID, key := newSessionForTests(t, b, "test-user@email.com", sessionmode.Login)
	cached := generateCachedInfo(t, tokenOptions{username: "test-user@email.com", issuer: defaultIssuerURL})
	uid, gid := uint32(1001), uint32(2001)
	cached.UserInfo.UID = &uid
	cached.UserInfo.Groups = []info.Group{{Name: "engineering", UGID: "group-id", GID: &gid}}
	cached.UnixAttributeNames = &token.UnixAttributeNames{UID: testUnixUIDAttr, GID: testUnixGIDAttr}
	require.NoError(t, token.CacheAuthInfo(b.TokenPathForSession(sessionID), cached))
	require.NoError(t, password.HashAndStorePassword("password", b.PasswordFilepathForSession(sessionID)))

	access, data, err := runPasswordLogin(t, b, sessionID, key)
	require.NoError(t, err)
	require.Equal(t, broker.AuthGranted, access, data)

	stored, err := token.LoadAuthInfo(b.TokenPathForSession(sessionID))
	require.NoError(t, err)
	require.Nil(t, stored.UnixAttributeNames)
	require.Nil(t, stored.UserInfo.UID)
	require.Nil(t, stored.UserInfo.Groups[0].GID)
}
