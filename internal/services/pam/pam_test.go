package pam_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canonical/authd/internal/brokers"
	"github.com/canonical/authd/internal/brokers/auth"
	"github.com/canonical/authd/internal/brokers/layouts"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/internal/services/errmessages"
	"github.com/canonical/authd/internal/services/pam"
	"github.com/canonical/authd/internal/services/permissions"
	"github.com/canonical/authd/internal/sshservice"
	"github.com/canonical/authd/internal/systemd"
	"github.com/canonical/authd/internal/testutils"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/internal/users"
	"github.com/canonical/authd/internal/users/db"
	localgroupstestutils "github.com/canonical/authd/internal/users/localentries/testutils"
	userslocking "github.com/canonical/authd/internal/users/locking"
	"github.com/canonical/authd/internal/users/tempentries"
	userstestutils "github.com/canonical/authd/internal/users/testutils"
	"github.com/canonical/authd/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

var (
	globalBrokerManager   *brokers.Manager
	mockBrokerGeneratedID string
)

// Used for TestGetAuthenticationModes and TestSelectAuthenticationMode.
var (
	requiredEntries = layouts.RequiredItems("entry_type", "other_entry_type")
	optionalEntries = layouts.OptionalItems("entry_type", "other_entry_type")
	optional        = layouts.Optional

	rendersQrCode = true

	requiredEntry = &authd.UILayout{
		Type:          "required-entry",
		Label:         &optional,
		Button:        &optional,
		Wait:          &optional,
		Entry:         &requiredEntries,
		Content:       &optional,
		Code:          &optional,
		RendersQrcode: &rendersQrCode,
	}
	optionalEntry = &authd.UILayout{
		Type:  "optional-entry",
		Entry: &optionalEntries,
	}
	emptyType = &authd.UILayout{
		Type:  "",
		Entry: &requiredEntries,
	}
)

func TestNewService(t *testing.T) {
	t.Parallel()

	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err, "Setup: could not create user manager")
	t.Cleanup(func() { _ = m.Stop() })

	service := pam.NewService(context.Background(), m, globalBrokerManager, rootPermissionManager(), pam.DefaultConfig)

	brokers, err := service.AvailableBrokers(context.Background(), &authd.Empty{})
	require.NoError(t, err, "can’t create the service directly")
	require.NotEmpty(t, brokers.BrokersInfos, "Service is created and can query the broker manager")
}

func TestAvailableBrokers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		wantErr bool
	}{
		"Success_getting_available_brokers": {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newPamClient(t, nil, globalBrokerManager)

			abResp, err := client.AvailableBrokers(context.Background(), &authd.Empty{})

			if tc.wantErr {
				require.Error(t, err, "AvailableBrokers should return an error, but did not")
				return
			}
			require.NoError(t, err, "AvailableBrokers should not return an error, but did")

			got := abResp.GetBrokersInfos()
			for _, broker := range got {
				broker.Id = broker.Name + "_ID"
			}
			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestGetBroker(t *testing.T) {
	t.Parallel()

	// Get local user and get it set to local broker
	u, err := user.Current()
	require.NoError(t, err, "Setup: could not fetch current user")
	currentUsername := u.Username

	tests := map[string]struct {
		user string

		onlyLocalBroker bool

		wantBroker string
		wantErr    bool
	}{
		"Success_getting_broker":                                   {user: "userwithbroker@example.com", wantBroker: mockBrokerGeneratedID},
		"For_local_user,_get_local_broker":                         {user: currentUsername, wantBroker: brokers.LocalBrokerName},
		"For_unmanaged_user_and_only_one_broker,_get_local_broker": {user: "nonexistent@example.com", onlyLocalBroker: true, wantBroker: brokers.LocalBrokerName},
		"Username_is_case_insensitive":                             {user: "UserWithBroker@example.com", wantBroker: mockBrokerGeneratedID},

		"Returns_empty_when_user_does_not_exist":         {user: "nonexistent@example.com", wantBroker: ""},
		"Returns_empty_when_user_does_not_have_a_broker": {user: "userwithoutbroker@example.com", wantBroker: ""},
		"Returns_empty_when_broker_is_not_available":     {user: "userwithinactivebroker@example.com", wantBroker: ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()

			// Replace the mock broker ID placeholder with its generated ID.
			f, err := os.Open(filepath.Join(testutils.TestFamilyPath(t), "get-broker.db"))
			require.NoError(t, err, "Setup: could not open fixture database file")
			defer f.Close()
			d, err := io.ReadAll(f)
			require.NoError(t, err, "Setup: could not read fixture database file")
			d = bytes.ReplaceAll(d, []byte("MOCKBROKERID"), []byte(mockBrokerGeneratedID))
			err = db.Z_ForTests_CreateDBFromYAMLReader(bytes.NewBuffer(d), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m, err := users.NewManager(users.DefaultConfig, dbDir,
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })

			brokerManager := globalBrokerManager
			if tc.onlyLocalBroker {
				brokerManager, err = brokers.NewManager(context.Background(), "", nil)
				require.NoError(t, err, "Setup: could not create broker manager with only local broker")
			}
			client := newPamClient(t, m, brokerManager)

			// Get existing entry
			gotResp, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: tc.user})

			if tc.wantErr {
				require.Error(t, err, "GetBroker should return an error, but did not")
				return
			}
			require.NoError(t, err, "GetBroker should not return an error, but did")

			require.Equal(t, tc.wantBroker, gotResp.GetBroker(), "GetBroker should return expected broker")
		})
	}
}

func TestSelectBroker(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		brokerID    string
		username    string
		sessionMode string
		existingDB  string

		wantErr bool
	}{
		"Successfully_select_a_broker_and_creates_auth_session":   {username: "success@example.com", sessionMode: auth.SessionModeLogin},
		"Successfully_select_a_broker_and_creates_passwd_session": {username: "success@example.com", sessionMode: auth.SessionModeChangePassword},

		"Error_when_username_is_empty":                               {wantErr: true},
		"Error_when_mode_is_empty":                                   {sessionMode: "-", wantErr: true},
		"Error_when_mode_does_not_exist":                             {sessionMode: "does not exist", wantErr: true},
		"Error_when_brokerID_is_empty":                               {username: "empty broker@example.com", brokerID: "-", wantErr: true},
		"Error_when_broker_does_not_exist":                           {username: "no broker@example.com", brokerID: "does not exist", wantErr: true},
		"Error_when_broker_does_not_provide_a_session_ID":            {username: "ns_no_id@example.com", wantErr: true},
		"Error_when_starting_the_session":                            {username: "ns_error@example.com", wantErr: true},
		"Error_when_user_is_bound_to_a_different_broker":             {username: "bound@example.com", existingDB: "bound-to-other-broker.db", wantErr: true},
		"Error_when_user_is_bound_to_non-local_broker_selects_local": {username: "bound@example.com", brokerID: brokers.LocalBrokerName, existingDB: "bound-to-other-broker.db", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cacheDir := t.TempDir()
			if tc.existingDB != "" {
				err := db.Z_ForTests_CreateDBFromYAML(filepath.Join(testutils.TestFamilyPath(t), tc.existingDB), cacheDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}

			m, err := users.NewManager(users.DefaultConfig, cacheDir,
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })

			client := newPamClient(t, m, globalBrokerManager)

			switch tc.brokerID {
			case "":
				tc.brokerID = mockBrokerGeneratedID
			case "-":
				tc.brokerID = ""
			}

			if tc.username != "" {
				tc.username = t.Name() + testutils.IDSeparator + tc.username
			}

			var sessionMode authd.SessionMode
			switch tc.sessionMode {
			case auth.SessionModeLogin, "":
				sessionMode = authd.SessionMode_LOGIN
			case auth.SessionModeChangePassword:
				sessionMode = authd.SessionMode_CHANGE_PASSWORD
			case "-":
				sessionMode = authd.SessionMode_UNDEFINED
			}

			sbRequest := &authd.SBRequest{
				BrokerId: tc.brokerID,
				Username: tc.username,
				Mode:     sessionMode,
			}
			sbResp, err := client.SelectBroker(context.Background(), sbRequest)
			if tc.wantErr {
				require.Error(t, err, "SelectBroker should return an error, but did not")
				return
			}
			require.NoError(t, err, "SelectBroker should not return an error, but did")

			got := fmt.Sprintf("ID: %s\nEncryption Key: %s\n",
				strings.ReplaceAll(sbResp.GetSessionId(), tc.brokerID, "BROKER_ID"),
				sbResp.GetEncryptionKey())
			golden.CheckOrUpdate(t, got)
		})
	}
}

func TestAuthenticateWithShortUsernames(t *testing.T) {
	t.Parallel()

	cfg := users.DefaultConfig
	cfg.UseShortUsernames = true
	m, err := users.NewManager(cfg, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Stop() })
	client := newPamClient(t, m, globalBrokerManager)
	ctx := context.Background()

	const shortName = "pam-short-name"
	const fullName = shortName + "@example.com"
	_, err = client.SelectBroker(ctx, &authd.SBRequest{
		BrokerId: mockBrokerGeneratedID,
		Username: shortName,
		Mode:     authd.SessionMode_LOGIN,
	})
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Contains(t, status.Convert(err).Message(), "log in with the full username, including the domain")

	for _, loginName := range []string{fullName, shortName, fullName} {
		sessionID := selectBrokerForTest(t, client, loginName)
		response, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
		require.NoError(t, err)
		require.Equal(t, auth.Granted, response.GetAccess())
		require.Equal(t, shortName, response.GetPamUser(), "login as %q", loginName)
		_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
		require.NoError(t, err)
	}
	row, err := userstestutils.DBManager(m).UserByName(shortName)
	require.NoError(t, err)
	require.Equal(t, fullName, row.ProviderUsername)
}

func TestShortNameSSHEnrollmentRequiresNewConnection(t *testing.T) {
	originalSSHService := sshservice.ServiceName
	t.Cleanup(func() { sshservice.ServiceName = originalSSHService })

	cfg := users.DefaultConfig
	cfg.UseShortUsernames = true
	m, err := users.NewManager(cfg, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Stop() })
	client := newPamClient(t, m, globalBrokerManager)
	ctx := context.Background()

	const shortName = "pam-ssh-short-name"
	const fullName = shortName + "@example.com"
	uid, err := m.RegisterUserPreAuth(fullName)
	require.NoError(t, err)

	selectWithService := func(name, serviceName string) string {
		t.Helper()
		resp, err := client.SelectBroker(ctx, &authd.SBRequest{
			BrokerId:    mockBrokerGeneratedID,
			Username:    name,
			Mode:        authd.SessionMode_LOGIN,
			ServiceName: serviceName,
		})
		require.NoError(t, err)
		return resp.GetSessionId()
	}

	// Install service files before the checks so named services do not all
	// fall back to the default service.
	pamDir := t.TempDir()
	for _, svc := range []string{"sshd", "remote-login", "login", "sddm", "custom-ssh"} {
		require.NoError(t, os.WriteFile(filepath.Join(pamDir, svc), nil, 0600))
	}
	t.Cleanup(pam.SetPAMDDirsForTests([]string{pamDir}))

	// sshd and omitted or unconfigured services require reconnecting.
	for _, serviceName := range []string{"sshd", "", "no-such-service"} {
		sessionID := selectWithService(fullName, serviceName)
		resp, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
		require.NoError(t, err, "service %q", serviceName)
		require.Equal(t, auth.DeniedMaxTries, resp.GetAccess(), "service %q", serviceName)
		require.Contains(t, resp.GetMsg(), "Connect again with the Unix username")
		_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
		require.NoError(t, err)
	}

	// Named non-SSH services, including one whose name contains "ssh", work
	// while the reservation is held.
	for _, nonSSH := range []string{"login", "sddm", "custom-ssh", "remote-login"} {
		localSessionID := selectWithService(fullName, nonSSH)
		localResponse, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: localSessionID})
		require.NoError(t, err, "service %q", nonSSH)
		require.Equal(t, auth.Granted, localResponse.GetAccess())
		require.Equal(t, shortName, localResponse.GetPamUser())
		_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: localSessionID})
		require.NoError(t, err)
	}

	// A build-time configured SSH service name replaces the default rule.
	sshservice.ServiceName = "remote-login"
	for _, serviceName := range []string{"remote-login", ""} {
		sessionID := selectWithService(fullName, serviceName)
		resp, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
		require.NoError(t, err, "service %q", serviceName)
		require.Equal(t, auth.DeniedMaxTries, resp.GetAccess(), "service %q", serviceName)
		require.Contains(t, resp.GetMsg(), "Connect again with the Unix username")
		_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
		require.NoError(t, err)
	}

	// The previous default name is not SSH once the service name is overridden.
	previousDefaultSession := selectWithService(fullName, "sshd")
	previousDefaultResponse, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: previousDefaultSession})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, previousDefaultResponse.GetAccess())
	_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: previousDefaultSession})
	require.NoError(t, err)

	// Enrollment committed the account, so GetBroker must already resolve the short name.
	gbResp, err := client.GetBroker(ctx, &authd.GBRequest{Username: shortName})
	require.NoError(t, err)
	require.Equal(t, mockBrokerGeneratedID, gbResp.GetBroker())

	entry, err := m.UserByName(shortName)
	require.NoError(t, err)
	require.Equal(t, uid, entry.UID)
	require.Equal(t, uid, entry.GID)
	require.Equal(t, "/home/"+shortName, entry.Dir)

	sessionID := selectBrokerForTest(t, client, shortName)
	response, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess())
	require.Equal(t, shortName, response.GetPamUser())
	_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

func TestAuthenticationRequiresManuallySetUnixName(t *testing.T) {
	const fullName = "pam-manual-name@example.com"
	const oldName = "pam-manual-name"
	const newName = "pam-manually-renamed"
	m := newPamManagerWithUser(t, oldName, fullName, "providerid-"+fullName)
	client := newPamClient(t, m, globalBrokerManager)
	ctx := context.Background()

	// An open broker session must not grant login under a name retired during the session.
	sessionID := selectBrokerForTest(t, client, fullName)
	require.NoError(t, userstestutils.DBManager(m).SetUserName(oldName, newName, true, true))
	_, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	sessionID = selectBrokerForTest(t, client, fullName)
	_, err = client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.ErrorContains(t, err, newName)
	_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	sessionID = selectBrokerForTest(t, client, newName)
	response, err := client.IsAuthenticated(ctx, &authd.IARequest{SessionId: sessionID})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess())
	require.Equal(t, newName, response.GetPamUser())
	_, err = client.EndSession(ctx, &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

// The mock uses the same session ID for both ID-bearing and legacy accounts.
func TestSelectBrokerPassesExistingUnixName(t *testing.T) {
	const providerUsername = "ns_check_unix_name@example.com"
	const unixUsername = "unix-" + providerUsername
	for _, providerID := range []string{"provider-id", ""} {
		t.Run("ProviderID="+providerID, func(t *testing.T) {
			m := newPamManagerWithUser(t, unixUsername, providerUsername, providerID)
			client := newPamClient(t, m, globalBrokerManager)
			for _, loginName := range []string{unixUsername, providerUsername} {
				sessionID := selectBrokerForTest(t, client, loginName)
				_, err := client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
				require.NoError(t, err)
			}
		})
	}
	client := newPamClient(t, nil, globalBrokerManager)
	sessionID := selectBrokerForTest(t, client, "ns_check_new_user@example.com")
	_, err := client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

func TestAuthenticationWithDistinctProviderUsername(t *testing.T) {
	t.Parallel()

	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Stop() })
	client := newPamClient(t, m, globalBrokerManager)

	const unixName = "ia_info_distinct_provider_username@example.com"
	sessionID := selectBrokerForTest(t, client, unixName)
	response, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess())
	require.Equal(t, unixName, response.GetPamUser())
	stored, err := userstestutils.DBManager(m).UserByName(unixName)
	require.NoError(t, err)
	require.Equal(t, "provider-"+unixName, stored.ProviderUsername)
	byAlias, err := m.UserByLoginName(stored.ProviderUsername)
	require.NoError(t, err)
	require.Equal(t, unixName, byAlias.Name)
	require.Equal(t, stored.UID, byAlias.UID)
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

func TestProviderUsernameChangeWithStableIDResolvesCanonicalAccount(t *testing.T) {
	t.Parallel()

	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	oldProviderUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) +
		testutils.IDSeparator + "ia_info_mismatching_user_name@example.com"
	providerID := "providerid-different_username@example.com"
	m := newPamManagerWithUser(t, unixUsername, oldProviderUsername, providerID)
	client := newPamClient(t, m, globalBrokerManager)

	for _, username := range []string{unixUsername, oldProviderUsername} {
		got, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: username})
		require.NoError(t, err)
		require.Equal(t, mockBrokerGeneratedID, got.GetBroker(),
			"both names should resolve to the broker bound to the Unix account")
	}

	firstSession := selectBrokerForTest(t, client, oldProviderUsername)
	require.Contains(t, firstSession, oldProviderUsername,
		"the broker session should use the stored provider username, not the Unix alias")

	response, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: firstSession})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess())
	require.Equal(t, unixUsername, response.GetPamUser(),
		"the PAM client needs the Unix username for NSS/OpenSSH consistency")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: firstSession})
	require.NoError(t, err)

	stored, err := userstestutils.DBManager(m).UserByName(unixUsername)
	require.NoError(t, err)
	require.Equal(t, unixUsername, stored.Name, "provider username changes must not rename the Unix account")
	require.Equal(t, "different_username@example.com", stored.ProviderUsername,
		"the authenticated provider name should replace the legacy alias")
	require.Equal(t, providerID, stored.ProviderID,
		"the stable provider ID should remain tied to the canonical account")

	_, err = m.UserByName(oldProviderUsername)
	require.Error(t, err, "the exact Unix-name API must not resolve a provider alias")
	newIdentity, err := m.LoginIdentityByName("different_username@example.com")
	require.NoError(t, err)
	require.Equal(t, unixUsername, newIdentity.Name)

	newBroker, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: "different_username@example.com"})
	require.NoError(t, err)
	require.Equal(t, mockBrokerGeneratedID, newBroker.GetBroker(),
		"the updated provider alias should reuse the canonical account's broker selection")
	oldBroker, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: oldProviderUsername})
	require.NoError(t, err)
	require.Empty(t, oldBroker.GetBroker(), "the old alias must not retain a stale broker cache entry")

	// Locking through either alias affects the same account.
	require.NoError(t, m.LockUser("different_username@example.com"))
	lockedIdentity, err := m.LoginIdentityByName(unixUsername)
	require.NoError(t, err)
	require.True(t, lockedIdentity.Locked)

	secondSession := selectBrokerForTest(t, client, unixUsername)
	_, err = client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: secondSession})
	require.ErrorContains(t, err, "is locked",
		"authentication through the canonical name must honor a lock set through the provider alias")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: secondSession})
	require.NoError(t, err)
}

// The mock broker uses a fixed session ID for this fixture, so don't run this test in parallel.
func TestLockedAccountRejectsAuthenticationThroughRenamedProviderAlias(t *testing.T) {
	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	oldProviderUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) +
		testutils.IDSeparator + "ia_info_mismatching_user_name@example.com"
	providerID := "providerid-different_username@example.com"
	m := newPamManagerWithUser(t, unixUsername, oldProviderUsername, providerID)
	require.NoError(t, m.LockUser(oldProviderUsername), "Setup: could not lock the user")
	client := newPamClient(t, m, globalBrokerManager)

	sessionID := selectBrokerForTest(t, client, oldProviderUsername)
	_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.Error(t, err, "authentication must fail for a locked account")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.ErrorContains(t, err, "is locked")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

// The mock broker uses a fixed session ID for this fixture, so don't run this test in parallel.
func TestProviderAliasCollidingWithAnotherNSSAccountIsDenied(t *testing.T) {
	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	alias := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "@example.com"
	m := newPamManagerWithUser(t, unixUsername, alias, "providerid-"+alias)
	client := newPamClient(t, m, globalBrokerManager)

	for name, uid := range map[string]string{
		"Another_NSS_source_owns_the_alias": "5000",
		"NSS_resolves_alias_to_authd_user":  "1111",
	} {
		t.Run(name, func(t *testing.T) {
			// The callback runs on the gRPC server goroutine, so it must not
			// call require, and its writes need synchronisation.
			var mu sync.Mutex
			var lookedUp []string
			restore := pam.SetLookupUserByName(func(n string) (*user.User, error) {
				mu.Lock()
				lookedUp = append(lookedUp, n)
				mu.Unlock()
				return &user.User{Username: n, Uid: uid}, nil
			})
			t.Cleanup(restore)

			response, err := client.SelectBroker(context.Background(), &authd.SBRequest{
				BrokerId: mockBrokerGeneratedID,
				Username: alias,
				Mode:     authd.SessionMode_LOGIN,
			})
			mu.Lock()
			names := lookedUp
			mu.Unlock()
			if uid == "1111" {
				require.Equal(t, []string{alias, unixUsername}, names, "SelectBroker should check the alias and Unix name in NSS")
				require.NoError(t, err)
				_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: response.GetSessionId()})
				require.NoError(t, err)
				return
			}
			require.Equal(t, []string{alias}, names, "SelectBroker should stop after the shadowed alias check")
			require.ErrorContains(t, err, "resolves to another account")
		})
	}
}

func TestAuthenticationRechecksLoginNamesInNSS(t *testing.T) {
	const unixName = "unix-account"
	const providerName = "ia_info_mismatching_user_name@example.com"
	const providerID = "providerid-different_username@example.com"
	loginName := strings.ToUpper(providerName)
	for _, shadowedName := range []string{loginName, unixName} {
		t.Run(shadowedName, func(t *testing.T) {
			m := newPamManagerWithUser(t, unixName, providerName, providerID)
			client := newPamClient(t, m, globalBrokerManager)

			var shadowed atomic.Bool
			t.Cleanup(pam.SetLookupUserByName(func(name string) (*user.User, error) {
				uid := "1111"
				if name == shadowedName && shadowed.Load() {
					uid = "5000"
				}
				return &user.User{Username: name, Uid: uid}, nil
			}))

			sessionID := selectBrokerForTest(t, client, loginName)
			shadowed.Store(true)
			_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.ErrorContains(t, err, `"`+shadowedName+`" resolves to another account`)
			row, err := userstestutils.DBManager(m).UserByName(unixName)
			require.NoError(t, err)
			require.Equal(t, providerName, row.ProviderUsername, "a shadowed login cannot update the alias")
			_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
			require.NoError(t, err)
		})
	}
}

func TestMixedCaseNSSAccountAuthorizesNonRootRequests(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("requires a non-root test process to exercise peer user authorization")
	}
	const loginName = "Alice"
	uid := strconv.Itoa(os.Getuid())
	t.Cleanup(pam.SetLookupUserByName(func(name string) (*user.User, error) {
		if name == loginName {
			return &user.User{Username: loginName, Uid: uid}, nil
		}
		return nil, user.UnknownUserError(name)
	}))
	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err, "Setup: could not create user manager")
	t.Cleanup(func() { _ = m.Stop() })
	pm := permissions.New(permissions.Z_ForTests_WithRootUID(math.MaxUint32))
	client := newPamClientWithPermissions(t, m, globalBrokerManager, &pm, pam.DefaultConfig)

	got, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: loginName})
	require.NoError(t, err)
	require.Equal(t, brokers.LocalBrokerName, got.GetBroker())

	sessionID := selectBrokerForTest(t, client, loginName)
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)
}

func TestAuthenticationRejectsNewAccountWithNSSConflict(t *testing.T) {
	for name, tc := range map[string]struct {
		lookupErr error
		uid       string
	}{
		"foreign_account": {uid: "5000"},
		"NSS_error":       {lookupErr: errors.New("NSS unavailable")},
	} {
		t.Run(name, func(t *testing.T) {
			username := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "@example.com"
			m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })
			client := newPamClient(t, m, globalBrokerManager)

			sessionID := selectBrokerForTest(t, client, username)
			t.Cleanup(pam.SetLookupUserByName(func(n string) (*user.User, error) {
				if tc.lookupErr != nil {
					return nil, tc.lookupErr
				}
				return &user.User{Username: n, Uid: tc.uid}, nil
			}))
			_, err = client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			_, err = m.UserByLoginName(username)
			require.Error(t, err, "a rejected enrollment must not leave an authd account")
			_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
			require.NoError(t, err)
		})
	}
}

func TestAuthenticationChecksPreAuthEntriesInNSS(t *testing.T) {
	for name, tc := range map[string]struct {
		preAuthUser string
		uid         string
		wantErr     bool
	}{
		"matching_pre_auth_entry":      {preAuthUser: "self"},
		"another_users_pre_auth_entry": {preAuthUser: "other", wantErr: true},
		"foreign_nss_account":          {uid: "5000", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			username := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "@example.com"
			m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })
			client := newPamClient(t, m, globalBrokerManager)

			uid := tc.uid
			if tc.preAuthUser != "" {
				preAuthName := username
				if tc.preAuthUser == "other" {
					preAuthName = "other-" + username
				}
				preAuthUID, err := m.RegisterUserPreAuth(preAuthName)
				require.NoError(t, err, "Setup: could not register pre-auth user")
				entry, err := m.UserByID(preAuthUID)
				require.NoError(t, err, "Setup: could not get pre-auth entry")
				require.True(t, strings.HasPrefix(entry.Name, tempentries.UserPrefix+"-"),
					"pre-auth entry should use the temporary user prefix: %q", entry.Name)
				require.Equal(t, preAuthName, entry.Gecos,
					"pre-auth entry should carry the login name in GECOS")
				uid = strconv.FormatUint(uint64(preAuthUID), 10)
			}

			sessionID := selectBrokerForTest(t, client, username)
			t.Cleanup(pam.SetLookupUserByName(func(n string) (*user.User, error) {
				return &user.User{Username: n, Uid: uid}, nil
			}))
			response, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
			if tc.wantErr {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.ErrorContains(t, err, "resolves to another account")
			} else {
				require.NoError(t, err)
				require.Equal(t, auth.Granted, response.GetAccess())
			}
			_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
			require.NoError(t, err)
		})
	}
}

func TestGetBrokerChecksAliasOwnershipInNSS(t *testing.T) {
	tests := map[string]struct {
		uid        string
		lookupErr  error
		wantBroker string
	}{
		"Another_NSS_source_owns_the_alias": {
			uid: "5000", wantBroker: brokers.LocalBrokerName,
		},
		"NSS_resolves_alias_to_authd_user": {
			uid: "1111", wantBroker: mockBrokerGeneratedID,
		},
		"NSS_does_not_know_the_alias": {
			lookupErr: user.UnknownUserError("alias"), wantBroker: mockBrokerGeneratedID,
		},
		"NSS_lookup_fails": {
			lookupErr: errors.New("NSS unavailable"), wantBroker: brokers.LocalBrokerName,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
			alias := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "@example.com"
			m := newPamManagerWithUser(t, unixUsername, alias, "providerid-"+alias)
			client := newPamClient(t, m, globalBrokerManager)
			var asked []string
			t.Cleanup(pam.SetLookupUserByName(func(n string) (*user.User, error) {
				asked = append(asked, n)
				return &user.User{Username: n, Uid: tc.uid}, tc.lookupErr
			}))

			for range 2 {
				got, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: alias})
				require.NoError(t, err)
				require.Equal(t, tc.wantBroker, got.GetBroker())
			}
			require.Equal(t, []string{alias, alias}, asked, "check NSS on each login")
		})
	}
}

func TestGetBrokerClearsDeletedAccount(t *testing.T) {
	unixUsername := "deleted-user@example.com"
	m := newPamManagerWithUser(t, unixUsername, unixUsername, "providerid-deleted")
	client := newPamClient(t, m, globalBrokerManager)

	got, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: unixUsername})
	require.NoError(t, err)
	require.Equal(t, mockBrokerGeneratedID, got.GetBroker())

	_, err = m.DeleteUser(unixUsername, false)
	require.NoError(t, err)

	got, err = client.GetBroker(context.Background(), &authd.GBRequest{Username: unixUsername})
	require.NoError(t, err)
	require.Empty(t, got.GetBroker(), "deleted accounts must not retain a cached broker selection")
}

// The mock broker uses a fixed session ID for this fixture, so don't run this test in parallel.
func TestProviderUsernameCollisionKeepsExistingAliasForMatchingIdentity(t *testing.T) {
	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	oldProviderUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) +
		testutils.IDSeparator + "ia_info_mismatching_user_name@example.com"
	providerID := "providerid-different_username@example.com"
	m := newPamManagerWithUser(t, unixUsername, oldProviderUsername, providerID)

	conflictingUsername := "different_username@example.com"
	conflictingUser := db.UserRow{
		Name:             conflictingUsername,
		UID:              2222,
		GID:              2222,
		Dir:              "/home/" + conflictingUsername,
		Shell:            "/bin/bash",
		BrokerID:         mockBrokerGeneratedID,
		ProviderID:       "providerid-former-employee",
		ProviderUsername: conflictingUsername,
	}
	group := db.GroupRow{Name: conflictingUsername, GID: conflictingUser.GID, UGID: conflictingUsername}
	require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(conflictingUser, []db.GroupRow{group}, nil))

	client := newPamClient(t, m, globalBrokerManager)
	sessionID := selectBrokerForTest(t, client, oldProviderUsername)
	response, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess(),
		"a matching stable identity and session should allow login despite an alias collision")
	require.Equal(t, unixUsername, response.GetPamUser())
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	stored, err := userstestutils.DBManager(m).UserByName(unixUsername)
	require.NoError(t, err)
	require.Equal(t, oldProviderUsername, stored.ProviderUsername,
		"keep the existing alias when the new provider username belongs to another account")
	other, err := userstestutils.DBManager(m).UserByName(conflictingUsername)
	require.NoError(t, err)
	require.Equal(t, "providerid-former-employee", other.ProviderID,
		"the account that owns the conflicting name must remain unchanged")

	conflictingSession := selectBrokerForTest(t, client, conflictingUsername)
	_, err = client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: conflictingSession})
	require.ErrorContains(t, err, "conflicts with the selected account",
		"a login using the conflicting account name must still be denied")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: conflictingSession})
	require.NoError(t, err)
}

func TestProviderIDRenameKeepsUnusedPreAuthEntry(t *testing.T) {
	t.Parallel()

	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	preAuthUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "@example.com"
	oldProviderUsername := "old-" + preAuthUsername
	providerID := "providerid-" + preAuthUsername
	m := newPamManagerWithUser(t, unixUsername, oldProviderUsername, providerID)

	preAuthUID, err := m.RegisterUserPreAuth(preAuthUsername)
	require.NoError(t, err, "Setup: could not register the provider username as a pre-auth user")
	reserved, err := m.UserByID(preAuthUID)
	require.NoError(t, err)

	client := newPamClient(t, m, globalBrokerManager)
	sessionID := selectBrokerForTest(t, client, preAuthUsername)

	response, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.NoError(t, err)
	require.Equal(t, auth.Granted, response.GetAccess())
	require.Equal(t, unixUsername, response.GetPamUser(),
		"authentication must return the existing Unix account")

	stored, err := userstestutils.DBManager(m).UserByName(unixUsername)
	require.NoError(t, err)
	require.Equal(t, preAuthUsername, stored.ProviderUsername,
		"the new provider username must be saved so the next login uses the account UID")

	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	temporary, err := m.UserByID(preAuthUID)
	require.NoError(t, err, "the temporary UID is still held by its pre-auth session")
	require.Equal(t, reserved, temporary)
	allUsers, err := m.AllUsers()
	require.NoError(t, err)
	require.Len(t, allUsers, 1, "the temporary provider name must not duplicate NSS enumeration")
	require.Equal(t, unixUsername, allUsers[0].Name)
}

func TestAuthenticationSessionsUseUnixUsername(t *testing.T) {
	t.Parallel()

	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	providerUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) +
		testutils.IDSeparator + "ia_denied@example.com"
	m := newPamManagerWithUser(t, unixUsername, providerUsername, "")
	connectionIDs := make(chan string, 2)
	conn, _ := newPamServerWithPermissions(t, m, globalBrokerManager, rootPermissionManager(), pam.DefaultConfig, nil,
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if _, ok := req.(*authd.SBRequest); ok {
				id, _ := permissions.ConnectionID(ctx)
				connectionIDs <- id
			}
			return handler(ctx, req)
		})
	client := authd.NewPAMClient(conn)

	for _, username := range []string{providerUsername, unixUsername} {
		sessionID := selectBrokerForTest(t, client, username)
		_, gotUsername, _, _, err := globalBrokerManager.OwnedSession(sessionID, <-connectionIDs)
		require.NoError(t, err)
		require.Equal(t, unixUsername, gotUsername,
			"session aliases should be tracked under the Unix username")

		_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
		require.NoError(t, err)
	}
}

func TestAuthenticationRejectsProviderIDConflict(t *testing.T) {
	t.Parallel()

	unixUsername := "unix-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	providerUsername := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) +
		testutils.IDSeparator + "ia_info_mismatching_user_name@example.com"
	m := newPamManagerWithUser(t, unixUsername, providerUsername, "stored-provider-id")
	client := newPamClient(t, m, globalBrokerManager)

	sessionID := selectBrokerForTest(t, client, providerUsername)
	_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.ErrorContains(t, err, "conflicts with the stored identity",
		"an authenticated provider ID must not be merged into an account with a different stable ID")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	stored, err := userstestutils.DBManager(m).UserByName(unixUsername)
	require.NoError(t, err)
	require.Equal(t, "stored-provider-id", stored.ProviderID)
	require.Equal(t, providerUsername, stored.ProviderUsername)
}

func TestAuthenticationRejectsNewAPIV4UserWithoutProviderID(t *testing.T) {
	t.Parallel()

	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err, "Setup: could not create user manager")
	t.Cleanup(func() { _ = m.Stop() })

	client := newPamClient(t, m, globalBrokerManager)
	username := "ia_info_no_provider_id@example.com"
	sessionID := selectBrokerForTest(t, client, username)

	_, err = client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sessionID})
	require.ErrorContains(t, err, "did not provide a provider ID",
		"an API v4 broker must provide a stable ID for new users")
	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err)

	_, err = m.UserByName(username)
	require.Error(t, err, "a new account without the required provider ID must not be created")
}

func TestGetAuthenticationModes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sessionID          string
		supportedUILayouts []*authd.UILayout

		username string

		wantErr bool
	}{
		"Successfully_get_authentication_modes":          {},
		"Successfully_get_multiple_authentication_modes": {username: "gam_multiple_modes@example.com"},

		"Error_when_sessionID_is_empty":           {sessionID: "-", wantErr: true},
		"Error_when_passing_invalid_layout":       {supportedUILayouts: []*authd.UILayout{emptyType}, wantErr: true},
		"Error_when_sessionID_is_invalid":         {sessionID: "invalid-session", wantErr: true},
		"Error_when_getting_authentication_modes": {username: "gam_error@example.com", wantErr: true},
		"Error_when_broker_returns_invalid_modes": {username: "gam_invalid@example.com", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newPamClient(t, nil, globalBrokerManager)

			switch tc.sessionID {
			case "invalid-session":
			case "-":
				tc.sessionID = ""
			default:
				id := startSession(t, client, tc.username)
				if tc.sessionID == "" {
					tc.sessionID = id
				}
			}

			if tc.supportedUILayouts == nil {
				tc.supportedUILayouts = []*authd.UILayout{requiredEntry}
			}

			gamReq := &authd.GAMRequest{
				SessionId:          tc.sessionID,
				SupportedUiLayouts: tc.supportedUILayouts,
			}
			gamResp, err := client.GetAuthenticationModes(context.Background(), gamReq)
			if tc.wantErr {
				require.Error(t, err, "GetAuthenticationModes should return an error, but did not")
				return
			}
			require.NoError(t, err, "GetAuthenticationModes should not return an error, but did")

			got := gamResp.GetAuthenticationModes()
			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestSelectAuthenticationMode(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sessionID string
		authMode  string

		username           string
		supportedUILayouts []*authd.UILayout
		noValidators       bool

		wantErr bool
	}{
		"Successfully_select_mode_with_required_value":         {username: "sam_success_required_entry@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}},
		"Successfully_select_mode_with_missing_optional_value": {username: "sam_missing_optional_entry@example.com", supportedUILayouts: []*authd.UILayout{optionalEntry}},

		// service errors
		"Error_when_sessionID_is_empty":      {sessionID: "-", wantErr: true},
		"Error_when_session_ID_is_invalid":   {sessionID: "invalid-session", wantErr: true},
		"Error_when_no_authmode_is_selected": {sessionID: "no auth mode", authMode: "-", wantErr: true},

		// broker errors
		"Error_when_selecting_invalid_auth_mode":                     {username: "sam_error@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}, wantErr: true},
		"Error_when_broker_does_not_have_validators_for_the_session": {username: "does not matter@example.com", noValidators: true, wantErr: true},

		/* Layout errors */
		"Error_when_returns_no_layout":                     {username: "sam_no_layout@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}, wantErr: true},
		"Error_when_returns_layout_with_no_type":           {username: "sam_no_layout_type@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}, wantErr: true},
		"Error_when_returns_layout_without_required_value": {username: "sam_missing_required_entry@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}, wantErr: true},
		"Error_when_returns_layout_with_unknown_field":     {username: "sam_unknown_field@example.com", supportedUILayouts: []*authd.UILayout{requiredEntry}, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newPamClient(t, nil, globalBrokerManager)

			switch tc.sessionID {
			case "invalid-session":
			case "-":
				tc.sessionID = ""
			default:
				id := startSession(t, client, tc.username)
				if tc.sessionID == "" {
					tc.sessionID = id
				}
			}

			switch tc.authMode {
			case "":
				tc.authMode = "some mode"
			case "-":
				tc.authMode = ""
			}

			// If the username does not have a sam_something, it means we don't care about the broker answer and we don't need the validators.
			if !tc.noValidators && strings.HasPrefix(tc.username, "sam_") {
				// We need to call GetAuthenticationModes to generate the layout validators on the broker.
				gamReq := &authd.GAMRequest{
					SessionId:          tc.sessionID,
					SupportedUiLayouts: tc.supportedUILayouts,
				}
				_, err := client.GetAuthenticationModes(context.Background(), gamReq)
				require.NoError(t, err, "Setup: failed to get authentication modes for tests")
			}

			samReq := &authd.SAMRequest{
				SessionId:            tc.sessionID,
				AuthenticationModeId: tc.authMode,
			}
			samResp, err := client.SelectAuthenticationMode(context.Background(), samReq)
			if tc.wantErr {
				require.Error(t, err, "SelectAuthenticationMode should return an error, but did not")
				return
			}
			require.NoError(t, err, "SelectAuthenticationMode should not return an error, but did")

			got := samResp.GetUiLayoutInfo()
			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestIsAuthenticated(t *testing.T) {
	tests := map[string]struct {
		sessionID  string
		existingDB string
		dbReadOnly bool

		username        string
		secondCall      bool
		cancelFirstCall bool
		localGroupsFile string

		// There is no wantErr as it's stored in the golden file.
	}{
		"Successfully_authenticate":                            {username: "success@example.com"},
		"Successfully_authenticate_with_granted_message":       {username: "ia_granted_with_data@example.com"},
		"Successfully_authenticate_with_non_string_message":    {username: "ia_granted_with_non_string_message@example.com"},
		"Successfully_authenticate_if_first_call_is_canceled":  {username: "ia_second_call@example.com", secondCall: true, cancelFirstCall: true},
		"Denies_authentication_when_broker_times_out":          {username: "ia_timeout@example.com"},
		"Update_existing_DB_on_success":                        {username: "success@example.com", existingDB: "cache-with-user.db"},
		"Update_local_groups":                                  {username: "success_with_local_groups@example.com", localGroupsFile: "valid.group"},
		"Successfully_authenticate_user_with_uppercase":        {username: "SUCCESS@example.com"},
		"Successfully_authenticate_with_groups_with_uppercase": {username: "success_with_uppercase_groups@example.com"},

		// Up-to-date users can authenticate without writing to the database.
		"Successfully_authenticate_with_read_only_DB": {username: "success@example.com", existingDB: "cache-with-uptodate-user.db", dbReadOnly: true},

		// service errors
		"Error_when_sessionID_is_empty": {sessionID: "-"},
		"Error_when_there_is_no_broker": {sessionID: "invalid-session"},
		"Error_when_user_is_locked":     {username: "locked@example.com", existingDB: "cache-with-locked-user.db"},

		// broker errors
		"Error_when_authenticating":                                              {username: "ia_error@example.com"},
		"Error_on_empty_data_even_if_granted":                                    {username: "ia_empty_data@example.com"},
		"Error_when_broker_returns_invalid_access":                               {username: "ia_invalid_access@example.com"},
		"Error_when_broker_returns_invalid_data":                                 {username: "ia_invalid_data@example.com"},
		"Error_when_broker_returns_invalid_userinfo":                             {username: "ia_invalid_userinfo@example.com"},
		"Successfully_authenticate_after_calling_second_time_without_cancelling": {username: "ia_second_call@example.com", secondCall: true},

		// local group error
		"Error_on_updating_local_groups_with_unexisting_file": {username: "success_with_local_groups@example.com", localGroupsFile: "does_not_exists.group"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.localGroupsFile == "" {
				t.Parallel()
			}

			var destGroupFile string
			if tc.localGroupsFile != "" {
				destGroupFile = localgroupstestutils.SetupGroupMock(t,
					filepath.Join(testutils.TestFamilyPath(t), tc.localGroupsFile))
			}

			dbDir := t.TempDir()
			if tc.existingDB != "" {
				data, err := os.ReadFile(filepath.Join(testutils.TestFamilyPath(t), tc.existingDB))
				require.NoError(t, err, "Setup: could not read database from testdata")
				data = bytes.ReplaceAll(data, []byte("MOCKBROKERID"), []byte(mockBrokerGeneratedID))
				err = db.Z_ForTests_CreateDBFromYAMLReader(bytes.NewReader(data), dbDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}

			managerOpts := []users.Option{
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)),
				users.WithIDGenerator(&users.IDGeneratorMock{
					UIDsToGenerate: []uint32{1111},
					GIDsToGenerate: []uint32{22222, 33333, 44444},
				}),
			}

			m, err := users.NewManager(users.DefaultConfig, dbDir, managerOpts...)
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })

			if tc.dbReadOnly {
				// Make the directory read-only after the manager has opened its
				// connection so that SQLite cannot create the rollback-journal
				// file.  Reads still succeed because they are served from the
				// already-open connection's page cache.
				require.NoError(t, os.Chmod(dbDir, 0o500), "Setup: could not make database directory read-only") //nolint:gosec // test-only permission change
				t.Cleanup(func() { _ = os.Chmod(dbDir, 0o700) })                                                 //nolint:gosec // test-only cleanup
			}

			client := newPamClient(t, m, globalBrokerManager)

			switch tc.sessionID {
			case "invalid-session":
			case "-":
				tc.sessionID = ""
			default:
				id := startSession(t, client, tc.username)
				if tc.sessionID == "" {
					tc.sessionID = id
				}
			}

			var firstCall, secondCall string
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			done := make(chan struct{})
			go func() {
				defer close(done)
				iaReq := &authd.IARequest{
					SessionId:          tc.sessionID,
					AuthenticationData: &authd.IARequest_AuthenticationData{},
				}
				iaResp, err := client.IsAuthenticated(ctx, iaReq)
				firstCall = fmt.Sprintf("FIRST CALL:\n\taccess: %s\n\tmsg: %s\n\terr: %v\n",
					iaResp.GetAccess(),
					iaResp.GetMsg(),
					err,
				)
			}()
			// Give some time for the first call to block
			time.Sleep(time.Second)
			if tc.cancelFirstCall {
				cancel()
				time.Sleep(500 * time.Millisecond)
				<-done
			}

			if tc.secondCall {
				iaReq := &authd.IARequest{
					SessionId:          tc.sessionID,
					AuthenticationData: &authd.IARequest_AuthenticationData{},
				}
				iaResp, err := client.IsAuthenticated(context.Background(), iaReq)
				secondCall = fmt.Sprintf("SECOND CALL:\n\taccess: %s\n\tmsg: %s\n\terr: %v\n",
					iaResp.GetAccess(),
					iaResp.GetMsg(),
					err,
				)
			}
			<-done

			got := firstCall + secondCall
			got = permissions.Z_ForTests_IdempotentPermissionError(got)
			golden.CheckOrUpdate(t, got, golden.WithPath("IsAuthenticated"))

			// Check that all usernames in the database are lowercase
			allUsers, err := m.AllUsers()
			require.NoError(t, err, "Setup: failed to get users from manager")
			for _, u := range allUsers {
				require.Equal(t, strings.ToLower(u.Name), u.Name, "all usernames in the database should be lowercase")
			}

			// Check that all groups in the database are lowercase
			groups, err := m.AllGroups()
			require.NoError(t, err, "Setup: failed to get groups from manager")
			for _, group := range groups {
				require.Equal(t, strings.ToLower(group.Name), group.Name, "all groups in the database should be lowercase")
			}

			// Check that database has been updated too.
			gotDB, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, gotDB, golden.WithPath("cache.db"))

			localgroupstestutils.RequireGroupFile(t, destGroupFile, golden.Path(t))
		})
	}
}

func TestConfigWarnOnUnknownServices(t *testing.T) {
	pamDDir := t.TempDir()
	pamDDirAlt := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(pamDDirAlt, "sshd"), []byte{}, 0600),
		"Setup: could not create PAM service file")
	require.NoError(t, os.Mkdir(filepath.Join(pamDDir, "a-directory"), 0700),
		"Setup: could not create a directory with a PAM service name")

	cfg := pam.Config{
		BruteForceMitigationConfig: pam.DefaultConfig.BruteForceMitigationConfig,
		Services: map[string]pam.BruteForceOverride{
			"sshd":        {},
			"no-such-app": {},
			"a-directory": {},
		},
	}

	var warnings []string
	log.SetLevelHandler(log.WarnLevel, func(_ context.Context, _ log.Level, format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	t.Cleanup(func() { log.SetLevelHandler(log.WarnLevel, nil) })

	cfg.WarnOnUnknownServices(context.Background(), []string{pamDDir, pamDDirAlt})

	require.Len(t, warnings, 2, "Expected a warning for the missing service and for the directory")
	warningsText := strings.Join(warnings, "\n")
	require.Contains(t, warningsText, `"no-such-app"`, "Warning should mention the missing service name")
	require.Contains(t, warningsText, `"a-directory"`, "Warning should mention the directory")
}

func TestIsAuthenticated_FailDelay_PerService(t *testing.T) {
	t.Parallel()

	overrideDelay := 200 * time.Millisecond
	cfg := pam.Config{
		BruteForceMitigationConfig: pam.BruteForceMitigationConfig{
			AuthFailDelayThreshold: 0,
			AuthFailDelay:          0,
			AuthFailResetWindow:    15 * time.Minute,
		},
		Services: map[string]pam.BruteForceOverride{
			"sshd": {
				AuthFailDelayThreshold: new(int),
				AuthFailDelay:          &overrideDelay,
			},
		},
	}
	client := newPamClientWithConfig(t, nil, globalBrokerManager, cfg)

	sessionID := startSessionWithService(t, client, "ia_denied@example.com", "sshd")
	iaReq := &authd.IARequest{
		SessionId:          sessionID,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	}

	start := time.Now()
	_, err := client.IsAuthenticated(context.Background(), iaReq)
	require.NoError(t, err, "IsAuthenticated should not return an error")
	require.GreaterOrEqual(t, time.Since(start), overrideDelay,
		"attempt should use the service-specific fail delay")
}

func TestIsAuthenticated_FailDelay_PerService_ResetWindow(t *testing.T) {
	t.Parallel()

	resetWindow := 100 * time.Millisecond
	delay := 200 * time.Millisecond
	cfg := pam.Config{
		BruteForceMitigationConfig: pam.BruteForceMitigationConfig{
			AuthFailDelayThreshold: 1,
			AuthFailDelay:          delay,
			AuthFailResetWindow:    time.Hour, // effectively never resets during the test
		},
		Services: map[string]pam.BruteForceOverride{
			"sshd": {
				AuthFailResetWindow: &resetWindow,
			},
		},
	}
	client := newPamClientWithConfig(t, nil, globalBrokerManager, cfg)

	makeAttempt := func() time.Duration {
		t.Helper()
		sessionID := startSessionWithService(t, client, "ia_denied@example.com", "sshd")
		start := time.Now()
		_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{
			SessionId:          sessionID,
			AuthenticationData: &authd.IARequest_AuthenticationData{},
		})
		require.NoError(t, err, "IsAuthenticated should not return an error")
		return time.Since(start)
	}

	// threshold=1: first failure (count=1) is not delayed; second (count=2) is.
	require.Less(t, makeAttempt(), delay,
		"first failure should not trigger the fail delay")
	require.GreaterOrEqual(t, makeAttempt(), delay,
		"second consecutive failure should be delayed")

	// Wait past the per-service reset window so the failure counter clears.
	time.Sleep(2 * resetWindow)

	// After reset, count drops back to 1 — not delayed again.
	// If the global reset window (1 hour) were honoured instead, the count
	// would remain at 3 and this attempt would still be delayed.
	require.Less(t, makeAttempt(), delay,
		"failure after per-service reset window should not be delayed")
}

func TestIsAuthenticated_FailDelay(t *testing.T) {
	t.Parallel()

	client := newPamClient(t, nil, globalBrokerManager)

	sessionID := startSession(t, client, "ia_denied@example.com")
	iaReq := &authd.IARequest{
		SessionId:          sessionID,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	}

	// The first authFailDelayThreshold failures should not be delayed.
	for i := range pam.AuthFailDelayThreshold {
		start := time.Now()
		_, err := client.IsAuthenticated(context.Background(), iaReq)
		require.NoError(t, err, "IsAuthenticated should not return an error")
		require.Less(t, time.Since(start), pam.AuthFailDelay,
			"attempt %d of %d should not trigger the fail delay", i+1, pam.AuthFailDelayThreshold)
	}

	// The next failure should be delayed.
	start := time.Now()
	_, err := client.IsAuthenticated(context.Background(), iaReq)
	require.NoError(t, err, "IsAuthenticated should not return an error")
	require.GreaterOrEqual(t, time.Since(start), pam.AuthFailDelay,
		"attempt after threshold should be delayed")
}

// TestIsAuthenticated_FailDelay_Retry verifies that auth.Retry responses also
// count toward the failure-delay threshold.  An attacker who uses a fresh
// session for every guess always receives auth.Retry (the per-session
// DeniedMaxTries counter never fires), so without this the delay would never
// trigger.
func TestIsAuthenticated_FailDelay_Retry(t *testing.T) {
	t.Parallel()

	client := newPamClient(t, nil, globalBrokerManager)

	// Each call uses a fresh session, mimicking an attacker who resets the
	// per-session retry counter by reconnecting.
	makeRetryAttempt := func() {
		t.Helper()
		sessionID := startSession(t, client, "ia_retry@example.com")
		_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{
			SessionId:          sessionID,
			AuthenticationData: &authd.IARequest_AuthenticationData{},
		})
		require.NoError(t, err, "IsAuthenticated should not return an error")
	}

	// The first authFailDelayThreshold failures should not be delayed.
	for i := range pam.AuthFailDelayThreshold {
		start := time.Now()
		makeRetryAttempt()
		require.Less(t, time.Since(start), pam.AuthFailDelay,
			"attempt %d of %d should not trigger the fail delay", i+1, pam.AuthFailDelayThreshold)
	}

	// The next failure should be delayed even though it is in a new session.
	start := time.Now()
	makeRetryAttempt()
	require.GreaterOrEqual(t, time.Since(start), pam.AuthFailDelay,
		"retry attempt after threshold should be delayed")
}

func TestIsAuthenticated_FailDelayTrackerFull(t *testing.T) {
	// Cannot be parallel: temporarily overrides the package-level authFailMaxTracked.
	//nolint:paralleltest // modifies package-level authFailMaxTracked, cannot run in parallel

	// Use a tracker that can only hold a single entry so we can fill it with
	// one bogus username and then verify the delay is still applied to a
	// second, previously unseen username (fail-secure behaviour).
	orig := *pam.AuthFailMaxTracked
	*pam.AuthFailMaxTracked = 1
	t.Cleanup(func() { *pam.AuthFailMaxTracked = orig })

	client := newPamClient(t, nil, globalBrokerManager)

	// Fill the tracker with a bogus username.
	bogusSession := startSession(t, client, "ia_denied@example.com")
	_, _ = client.IsAuthenticated(context.Background(), &authd.IARequest{
		SessionId:          bogusSession,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	})

	// A different user's first failure should still be delayed even though the
	// tracker is full (fill-attack protection).
	targetSession := startSession(t, client, "ia_denied_second@example.com")
	iaReq := &authd.IARequest{
		SessionId:          targetSession,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	}

	start := time.Now()
	_, _ = client.IsAuthenticated(context.Background(), iaReq)
	require.GreaterOrEqual(t, time.Since(start), pam.AuthFailDelay,
		"first failure for new user should be delayed when tracker is full")
}

func newPamManagerWithUser(t *testing.T, unixUsername, providerUsername, providerID string) *users.Manager {
	t.Helper()

	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err, "Setup: could not create user manager")
	t.Cleanup(func() { _ = m.Stop() })

	row := db.UserRow{
		Name:             unixUsername,
		UID:              1111,
		GID:              1111,
		Dir:              "/home/" + unixUsername,
		Shell:            "/bin/bash",
		BrokerID:         mockBrokerGeneratedID,
		ProviderID:       providerID,
		ProviderUsername: providerUsername,
	}
	group := db.GroupRow{Name: unixUsername, GID: row.GID, UGID: unixUsername}
	require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(row, []db.GroupRow{group}, nil),
		"Setup: could not create an authd user")

	return m
}

func selectBrokerForTest(t *testing.T, client authd.PAMClient, username string) string {
	t.Helper()

	response, err := client.SelectBroker(context.Background(), &authd.SBRequest{
		BrokerId: mockBrokerGeneratedID,
		Username: username,
		Mode:     authd.SessionMode_LOGIN,
	})
	require.NoError(t, err, "Setup: could not start a broker session")
	return response.GetSessionId()
}

func TestIDGeneration(t *testing.T) {
	t.Parallel()
	usernamePrefix := t.Name()

	tests := map[string]struct {
		username string
	}{
		"Generate_ID": {username: "success@example.com"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			managerOpts := []users.Option{
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)),
				users.WithIDGenerator(&users.IDGeneratorMock{
					UIDsToGenerate: []uint32{1111},
					GIDsToGenerate: []uint32{22222},
				}),
			}

			m, err := users.NewManager(users.DefaultConfig, t.TempDir(), managerOpts...)
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })
			client := newPamClient(t, m, globalBrokerManager)

			sbResp, err := client.SelectBroker(context.Background(), &authd.SBRequest{
				BrokerId: mockBrokerGeneratedID,
				Username: usernamePrefix + testutils.IDSeparator + tc.username,
				Mode:     authd.SessionMode_LOGIN,
			})
			require.NoError(t, err, "Setup: failed to create session for tests")

			resp, err := client.IsAuthenticated(context.Background(), &authd.IARequest{SessionId: sbResp.GetSessionId()})
			require.NoError(t, err, "Setup: could not authenticate user")
			require.Equal(t, "granted", resp.GetAccess(), "Setup: authentication should be granted")

			gotDB, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, gotDB, golden.WithPath("cache.db"))
		})
	}
}

func TestEndSession(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sessionID string

		username string

		wantErr bool
	}{
		"Successfully_end_session": {username: "success@example.com"},

		"Error_when_sessionID_is_empty":   {sessionID: "-", wantErr: true},
		"Error_when_sessionID_is_invalid": {sessionID: "invalid-session", wantErr: true},
		"Error_when_ending_session":       {username: "es_error@example.com", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newPamClient(t, nil, globalBrokerManager)

			switch tc.sessionID {
			case "invalid-session":
			case "-":
				tc.sessionID = ""
			default:
				id := startSession(t, client, tc.username)
				if tc.sessionID == "" {
					tc.sessionID = id
				}
			}

			esReq := &authd.ESRequest{
				SessionId: tc.sessionID,
			}
			_, err := client.EndSession(context.Background(), esReq)
			if tc.wantErr {
				require.Error(t, err, "EndSession should return an error, but did not")
				return
			}
			require.NoError(t, err, "EndSession should not return an error, but did")
		})
	}
}

// initBrokers starts dbus mock brokers on the system bus. It returns its config path.
func initBrokers() (brokerConfigPath string, cleanup func(), err error) {
	tmpDir, err := os.MkdirTemp("", "authd-internal-pam-tests-")
	if err != nil {
		return "", nil, err
	}

	brokersConfPath := filepath.Join(tmpDir, "etc", "authd", "broker.d")
	if err = os.MkdirAll(brokersConfPath, 0750); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, err
	}
	_, brokerCleanup, err := testutils.StartBusBrokerMock(brokersConfPath, "BrokerMock")
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, err
	}

	return brokersConfPath, func() {
		brokerCleanup()
		_ = os.RemoveAll(tmpDir)
	}, nil
}

// newPAMClient returns a new GRPC PAM client for tests connected to brokerManager with the given database.
// If the one passed is nil, this function will create the database and close it upon test teardown.
func newPamClient(t *testing.T, m *users.Manager, brokerManager *brokers.Manager) authd.PAMClient {
	t.Helper()
	return newPamClientWithConfig(t, m, brokerManager, pam.DefaultConfig)
}

func newPamClientWithConfig(t *testing.T, m *users.Manager, brokerManager *brokers.Manager, cfg pam.Config) authd.PAMClient {
	t.Helper()
	conn, _ := newPamServerForTests(t, m, brokerManager, cfg)
	return authd.NewPAMClient(conn)
}

// newPamServerForTests starts a new PAM service and returns a connection to it
// and the socket path it listens on.
func newPamServerForTests(t *testing.T, m *users.Manager, brokerManager *brokers.Manager, cfg pam.Config) (conn *grpc.ClientConn, socketPath string) {
	t.Helper()
	return newPamServerWithConnectionHandler(t, m, brokerManager, cfg, nil)
}

// newPamServerWithConnectionHandler is like newPamServerForTests, but also calls
// connectionClosed once the service handled the closure of a client connection.
func newPamServerWithConnectionHandler(t *testing.T, m *users.Manager, brokerManager *brokers.Manager, cfg pam.Config, connectionClosed func()) (conn *grpc.ClientConn, socketPath string) {
	t.Helper()
	return newPamServerWithPermissions(t, m, brokerManager, rootPermissionManager(), cfg, connectionClosed)
}

// rootPermissionManager returns a permission manager that considers the current user as root,
// so that the tests can make requests about any user.
func rootPermissionManager() *permissions.Manager {
	pm := permissions.New(permissions.Z_ForTests_WithCurrentUserAsRoot())
	return &pm
}

func newPamClientWithPermissions(t *testing.T, m *users.Manager, brokerManager *brokers.Manager, pm *permissions.Manager, cfg pam.Config) authd.PAMClient {
	t.Helper()
	conn, _ := newPamServerWithPermissions(t, m, brokerManager, pm, cfg, nil)
	return authd.NewPAMClient(conn)
}

// newPamServerWithPermissions is like [newPamServerWithConnectionHandler], but uses the given permission manager.
func newPamServerWithPermissions(t *testing.T, m *users.Manager, brokerManager *brokers.Manager, pm *permissions.Manager, cfg pam.Config, connectionClosed func(), interceptors ...grpc.UnaryServerInterceptor) (conn *grpc.ClientConn, socketPath string) {
	t.Helper()

	// socket path is limited in length.
	tmpDir, err := os.MkdirTemp("", "authd-socket-dir")
	require.NoError(t, err, "Setup: could not setup temporary socket dir path")
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	socketPath = filepath.Join(tmpDir, "authd.sock")

	lis, err := net.Listen("unix", socketPath)
	require.NoError(t, err, "Setup: could not create unix socket")

	if m == nil {
		m, err = users.NewManager(users.DefaultConfig, t.TempDir(),
			users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
		require.NoError(t, err, "Setup: could not create user manager")
		t.Cleanup(func() { _ = m.Stop() })
	}

	pamService := pam.NewService(context.Background(), m, brokerManager, pm, cfg)

	grpcServer := grpc.NewServer(
		permissions.WithUnixPeerCreds(),
		grpc.StatsHandler(permissions.NewConnectionTracker(func(connectionID string) {
			pamService.EndSessionsForConnection(connectionID)
			if connectionClosed != nil {
				connectionClosed()
			}
		})),
		grpc.ChainUnaryInterceptor(append(interceptors, errmessages.RedactErrorInterceptor)...))
	authd.RegisterPAMServer(grpcServer, pamService)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		<-done
	})

	conn = dialPamServer(t, socketPath)

	return conn, socketPath
}

// dialPamServer connects to the PAM service listening at the given socket path.
func dialPamServer(t *testing.T, socketPath string) *grpc.ClientConn {
	t.Helper()

	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithUnaryInterceptor(errmessages.FormatErrorMessage))
	require.NoError(t, err, "Setup: Could not connect to gRPC server")

	t.Cleanup(func() { _ = conn.Close() }) // We don't care about the error on cleanup

	return conn
}

// getMockBrokerGeneratedID returns the generated ID for the mock broker.
func getMockBrokerGeneratedID(brokerManager *brokers.Manager) (string, error) {
	for _, b := range brokerManager.AvailableBrokers() {
		if b.Name != "BrokerMock" {
			continue
		}
		return b.ID, nil
	}
	return "", errors.New("Setup: could not find generated broker mock ID in the broker manager list")
}

// startSession is a helper that starts a session on the mock broker.
func startSession(t *testing.T, client authd.PAMClient, username string) string {
	t.Helper()
	return startSessionWithService(t, client, username, "")
}

func startSessionWithService(t *testing.T, client authd.PAMClient, username, serviceName string) string {
	t.Helper()

	if username == "" {
		username = "user@example.com"
	}

	// Prefixes the username to avoid concurrency issues.
	username = t.Name() + testutils.IDSeparator + username

	sbResp, err := client.SelectBroker(context.Background(), &authd.SBRequest{
		BrokerId:    mockBrokerGeneratedID,
		Username:    username,
		Mode:        authd.SessionMode_LOGIN,
		ServiceName: serviceName,
	})
	require.NoError(t, err, "Setup: failed to create session for tests")
	return sbResp.GetSessionId()
}

// setupGlobalBrokerMock creates and points to a test-wide system bus, registering the mock broker on it.
func setupGlobalBrokerMock() (cleanup func(), err error) {
	cleanup = func() {}

	// Start system bus mock.
	busCleanup, err := testutils.StartSystemBusMock()
	if err != nil {
		return cleanup, err
	}
	cleanup = busCleanup

	// Start brokers mock over dbus.
	brokersConfPath, brokerCleanup, err := initBrokers()
	if err != nil {
		return cleanup, err
	}

	cleanup = func() {
		brokerCleanup()
		busCleanup()
	}

	// Get manager shared across grpc services.
	globalBrokerManager, err = brokers.NewManager(context.Background(), brokersConfPath, nil)
	if err != nil {
		return cleanup, err
	}
	mockBrokerGeneratedID, err = getMockBrokerGeneratedID(globalBrokerManager)
	if err != nil {
		return cleanup, err
	}

	return cleanup, nil
}

func TestUserRequestsAreOnlyAllowedToRootOrTheUser(t *testing.T) {
	currentUser, err := user.Current()
	require.NoError(t, err, "Setup: could not get the current user")
	if _, err := user.LookupId(currentUser.Uid); err != nil {
		t.Skipf("Setup: current user %s can't be resolved: %v", currentUser.Uid, err)
	}
	currentUID, err := strconv.ParseUint(currentUser.Uid, 10, 32)
	require.NoError(t, err, "Setup: could not parse the current user UID")

	const (
		authdUser       = "authd-user@example.com"
		otherAuthdUser  = "other-authd-user@example.com"
		authdAlias      = "authd-alias@example.com"
		otherAuthdAlias = "other-authd-alias@example.com"
	)

	// The same error is returned for any other user, so that it does not
	// reveal whether the user exists.
	const deniedError = "permission denied: only root can perform this operation for other users"

	tests := map[string]struct {
		username string
		// shadowCurrentUser adds an authd user with the name of the current
		// user, but with another UID.
		shadowCurrentUser bool

		wantBroker string
		wantDenied bool
	}{
		"Allowed_for_the_user_itself":                 {username: currentUser.Username, wantBroker: brokers.LocalBrokerName},
		"Allowed_for_the_user_itself_in_another_case": {username: strings.ToUpper(currentUser.Username), wantBroker: brokers.LocalBrokerName},
		"Allowed_for_an_authd_user_itself":            {username: authdUser, wantBroker: mockBrokerGeneratedID},
		"Allowed_for_the_provider_alias":              {username: authdAlias, wantBroker: mockBrokerGeneratedID},

		"Denied_for_an_existing_user":                        {username: "root", wantDenied: true},
		"Denied_for_a_non_existing_user":                     {username: "no-such-user@example.com", wantDenied: true},
		"Denied_for_another_authd_user":                      {username: otherAuthdUser, wantDenied: true},
		"Denied_for_another_authd_users_provider_alias":      {username: otherAuthdAlias, wantDenied: true},
		"Denied_for_an_authd_user_with_the_name_of_the_user": {username: currentUser.Username, shadowCurrentUser: true, wantDenied: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.wantDenied && !tc.shadowCurrentUser && tc.username != "root" &&
				strings.EqualFold(tc.username, currentUser.Username) {
				t.Skip("The current user is the user that should be denied")
			}
			if !tc.wantDenied && currentUID == 0 {
				t.Skip("Requests about root are always denied")
			}

			dbUsers := []struct {
				name, alias string
				uid         uint64
			}{
				{authdUser, authdAlias, currentUID},
				{otherAuthdUser, otherAuthdAlias, currentUID + 1},
			}
			if tc.shadowCurrentUser {
				dbUsers = append(dbUsers, struct {
					name, alias string
					uid         uint64
				}{currentUser.Username, "", currentUID + 2})
			}
			var dbYAML strings.Builder
			dbYAML.WriteString("users:\n")
			for i, u := range dbUsers {
				fmt.Fprintf(&dbYAML, "    - name: %s\n      uid: %d\n      gid: %d\n      broker_id: %s\n",
					u.name, u.uid, 55550+i, mockBrokerGeneratedID)
				if u.alias != "" {
					fmt.Fprintf(&dbYAML, "      provider_username: %s\n", u.alias)
				}
			}
			dbYAML.WriteString("groups:\n")
			for i := range dbUsers {
				fmt.Fprintf(&dbYAML, "    - name: group%d\n      gid: %d\n      ugid: group%d\n", i, 55550+i, i)
			}

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAMLReader(strings.NewReader(dbYAML.String()), dbDir)
			require.NoError(t, err, "Setup: could not create database")
			m, err := users.NewManager(users.DefaultConfig, dbDir,
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			require.NoError(t, err, "Setup: could not create user manager")
			t.Cleanup(func() { _ = m.Stop() })

			brokerManager := globalBrokerManager
			pm := permissions.New(permissions.Z_ForTests_WithRootUID(math.MaxUint32 - 1))

			client := newPamClientWithPermissions(t, m, brokerManager, &pm, pam.DefaultConfig)

			gbResp, err := client.GetBroker(context.Background(), &authd.GBRequest{Username: tc.username})
			if tc.wantDenied {
				require.EqualError(t, err, deniedError, "GetBroker should be denied")
			} else {
				require.NoError(t, err, "GetBroker should be allowed")
				require.Equal(t, tc.wantBroker, gbResp.GetBroker(), "GetBroker should return the broker of the user")
			}

			sbResp, err := client.SelectBroker(context.Background(), &authd.SBRequest{
				BrokerId: mockBrokerGeneratedID,
				Username: tc.username,
				Mode:     authd.SessionMode_LOGIN,
			})
			if tc.wantDenied {
				require.EqualError(t, err, deniedError, "SelectBroker should be denied")
				return
			}
			require.NoError(t, err, "SelectBroker should be allowed")
			require.NotEmpty(t, sbResp.GetSessionId(), "SelectBroker should start a session")

			_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sbResp.GetSessionId()})
			require.NoError(t, err, "EndSession should be allowed")
		})
	}
}

func TestPAMServiceName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		service string

		want string
	}{
		"Known_service":                  {service: "sshd", want: "sshd"},
		"Known_service_in_another_case":  {service: "SSHD", want: "sshd"},
		"Known_service_from_a_path":      {service: "/usr/sbin/sshd", want: "sshd"},
		"Known_service_from_another_dir": {service: "login", want: "login"},

		"Unknown_service_uses_the_default_one":     {service: "no-such-service", want: "other"},
		"Empty_service_uses_the_default_one":       {service: "", want: "other"},
		"Directory_uses_the_default_one":           {service: "a-directory", want: "other"},
		"Parent_directory_uses_the_default_one":    {service: "..", want: "other"},
		"Path_to_a_directory_uses_the_default_one": {service: "sshd/", want: "other"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, pam.PAMServiceName(tc.service))
		})
	}
}

func TestIsAuthenticated_FailDelay_UnknownServiceUsesDefaultService(t *testing.T) {
	t.Parallel()

	overrideDelay := 200 * time.Millisecond
	cfg := pam.Config{
		BruteForceMitigationConfig: pam.BruteForceMitigationConfig{
			AuthFailDelayThreshold: 0,
			AuthFailDelay:          0,
			AuthFailResetWindow:    15 * time.Minute,
		},
		Services: map[string]pam.BruteForceOverride{
			"other": {
				AuthFailDelayThreshold: new(int),
				AuthFailDelay:          &overrideDelay,
			},
		},
	}
	client := newPamClientWithConfig(t, nil, globalBrokerManager, cfg)

	sessionID := startSessionWithService(t, client, "ia_denied@example.com", "no-such-service")
	start := time.Now()
	_, err := client.IsAuthenticated(context.Background(), &authd.IARequest{
		SessionId:          sessionID,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	})
	require.NoError(t, err, "IsAuthenticated should not return an error")
	require.GreaterOrEqual(t, time.Since(start), overrideDelay,
		"a service without PAM configuration should use the settings of the default service")
}

func TestSessionIsOnlyUsableByItsCreator(t *testing.T) {
	conn, socketPath := newPamServerForTests(t, nil, globalBrokerManager, pam.DefaultConfig)
	client := authd.NewPAMClient(conn)

	sessionID := startSession(t, client, "user@example.com")

	// Do not use the error formatting interceptor, so that the gRPC status is preserved.
	otherConn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err, "Setup: could not connect another client")
	t.Cleanup(func() { _ = otherConn.Close() })
	otherClient := authd.NewPAMClient(otherConn)

	gamReq := func() *authd.GAMRequest {
		return &authd.GAMRequest{SessionId: sessionID, SupportedUiLayouts: []*authd.UILayout{requiredEntry}}
	}

	_, err = client.GetAuthenticationModes(context.Background(), gamReq())
	require.NoError(t, err, "The session creator should be allowed to use the session")

	tests := map[string]func() error{
		"GetAuthenticationModes": func() error {
			_, err := otherClient.GetAuthenticationModes(context.Background(), gamReq())
			return err
		},
		"SelectAuthenticationMode": func() error {
			_, err := otherClient.SelectAuthenticationMode(context.Background(), &authd.SAMRequest{
				SessionId:            sessionID,
				AuthenticationModeId: "mode-id",
			})
			return err
		},
		"IsAuthenticated": func() error {
			_, err := otherClient.IsAuthenticated(context.Background(), &authd.IARequest{
				SessionId:          sessionID,
				AuthenticationData: &authd.IARequest_AuthenticationData{},
			})
			return err
		},
		"EndSession": func() error {
			_, err := otherClient.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
			return err
		},
	}
	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			err := call()
			require.Error(t, err, "Another client should not be allowed to use the session")
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}

	_, err = client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err, "The session creator should still be able to end its session")
}

func TestSessionEndsWhenTheClientDisconnects(t *testing.T) {
	conn, _ := newPamServerForTests(t, nil, globalBrokerManager, pam.DefaultConfig)
	client := authd.NewPAMClient(conn)

	sessionID := startSession(t, client, "user@example.com")
	_, err := client.GetAuthenticationModes(context.Background(), &authd.GAMRequest{
		SessionId:          sessionID,
		SupportedUiLayouts: []*authd.UILayout{requiredEntry},
	})
	require.NoError(t, err, "The session should be active while the client is connected")

	require.NoError(t, conn.Close(), "Closing the client connection should not fail")

	require.Eventually(t, func() bool {
		_, err := globalBrokerManager.BrokerFromSessionID(sessionID)
		return err != nil
	}, 5*time.Second, 10*time.Millisecond, "The session should be ended when its client disconnects")
}

func TestSessionEndsWhenTheClientDisconnectsDuringItsCreation(t *testing.T) {
	connectionClosed := make(chan struct{})
	conn, _ := newPamServerWithConnectionHandler(t, nil, globalBrokerManager, pam.DefaultConfig,
		func() { close(connectionClosed) })
	client := authd.NewPAMClient(conn)

	username := t.Name() + testutils.IDSeparator + "user@example.com"
	// The broker receives the normalized username.
	brokerUsername := strings.ToLower(username)
	brokerSessionID := testutils.GenerateSessionID(brokerUsername)
	sessionID := mockBrokerGeneratedID + "-" + brokerSessionID

	newSession := testutils.BlockBrokerMockCall(brokerUsername)
	t.Cleanup(newSession.Release)
	sessionEnded := testutils.WatchBrokerMockEndSession(brokerSessionID)

	selectBrokerDone := make(chan error, 1)
	go func() {
		_, err := client.SelectBroker(context.Background(), &authd.SBRequest{
			BrokerId: mockBrokerGeneratedID,
			Username: username,
			Mode:     authd.SessionMode_LOGIN,
		})
		selectBrokerDone <- err
	}()

	select {
	case <-newSession.Started():
	case <-time.After(5 * time.Second):
		require.Fail(t, "The broker did not receive the NewSession call")
	}

	require.NoError(t, conn.Close(), "Closing the client connection should not fail")

	select {
	case <-connectionClosed:
	case <-time.After(5 * time.Second):
		require.Fail(t, "The closure of the client connection was not handled")
	}

	newSession.Release()
	require.Error(t, <-selectBrokerDone, "SelectBroker should fail once the client went away")

	select {
	case <-sessionEnded:
	case <-time.After(5 * time.Second):
		require.Fail(t, "The broker should be asked to end the late session")
	}

	_, err := globalBrokerManager.BrokerFromSessionID(sessionID)
	require.Error(t, err, "The late session should not be kept by the manager")
}

func TestSessionsEndWhenTheClientDisconnectsWhileEndingOne(t *testing.T) {
	conn, _ := newPamServerForTests(t, nil, globalBrokerManager, pam.DefaultConfig)
	client := authd.NewPAMClient(conn)

	stalledID := startSession(t, client, "stalled@example.com")
	otherID := startSession(t, client, "other@example.com")

	stalledBrokerID := strings.TrimPrefix(stalledID, mockBrokerGeneratedID+"-")
	otherBrokerID := strings.TrimPrefix(otherID, mockBrokerGeneratedID+"-")

	endSession := testutils.BlockBrokerMockCall(stalledBrokerID)
	t.Cleanup(endSession.Release)
	otherEnded := testutils.WatchBrokerMockEndSession(otherBrokerID)

	go func() {
		_, _ = client.EndSession(context.Background(), &authd.ESRequest{SessionId: stalledID})
	}()

	select {
	case <-endSession.Started():
	case <-time.After(5 * time.Second):
		require.Fail(t, "The broker did not receive the EndSession call")
	}

	require.NoError(t, conn.Close(), "Closing the client connection should not fail")

	select {
	case <-otherEnded:
	case <-time.After(5 * time.Second):
		require.Fail(t, "The other sessions of the connection should be ended while the broker is busy ending one")
	}

	_, err := globalBrokerManager.BrokerFromSessionID(otherID)
	require.Error(t, err, "The other sessions of the connection should be forgotten")
}

func TestIsAuthenticated_FailDelay_SessionEndedDuringAuthentication(t *testing.T) {
	t.Parallel()

	delay := 200 * time.Millisecond
	cfg := pam.Config{
		BruteForceMitigationConfig: pam.BruteForceMitigationConfig{
			AuthFailDelayThreshold: 1,
			AuthFailDelay:          delay,
			AuthFailResetWindow:    time.Hour,
		},
	}
	client := newPamClientWithConfig(t, nil, globalBrokerManager, cfg)

	sessionID := startSession(t, client, "ia_denied@example.com")
	isAuthenticated := testutils.BlockBrokerMockIsAuthenticated(
		strings.TrimPrefix(sessionID, mockBrokerGeneratedID+"-"))
	t.Cleanup(isAuthenticated.Release)

	done := make(chan error, 1)
	go func() {
		resp, err := client.IsAuthenticated(context.Background(), &authd.IARequest{
			SessionId:          sessionID,
			AuthenticationData: &authd.IARequest_AuthenticationData{},
		})
		if err == nil && resp.GetAccess() != auth.Denied {
			err = fmt.Errorf("unexpected access %q", resp.GetAccess())
		}
		done <- err
	}()

	select {
	case <-isAuthenticated.Started():
	case <-time.After(5 * time.Second):
		require.Fail(t, "The broker did not receive the IsAuthenticated call")
	}

	// The session is ended while the broker is still checking the authentication.
	_, err := client.EndSession(context.Background(), &authd.ESRequest{SessionId: sessionID})
	require.NoError(t, err, "EndSession should not return an error")

	isAuthenticated.Release()
	require.NoError(t, <-done, "The authentication should be denied")

	// The denial must still count against the user, so the next one is delayed.
	sessionID = startSession(t, client, "ia_denied@example.com")
	start := time.Now()
	_, err = client.IsAuthenticated(context.Background(), &authd.IARequest{
		SessionId:          sessionID,
		AuthenticationData: &authd.IARequest_AuthenticationData{},
	})
	require.NoError(t, err, "IsAuthenticated should not return an error")
	require.GreaterOrEqual(t, time.Since(start), delay,
		"A denial should count against the user even if its session was ended meanwhile")
}

func TestMain(m *testing.M) {
	log.SetLevel(log.DebugLevel)

	userslocking.Z_ForTests_OverrideLocking()
	defer userslocking.Z_ForTests_RestoreLocking()

	cleanup, err := setupGlobalBrokerMock()
	if err != nil {
		cleanup()
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	restorePAMDDirs := pam.SetPAMDDirsForTests([]string{
		filepath.Join("testdata", "pam.d"),
		filepath.Join("testdata", "lib-pam.d"),
	})
	defer restorePAMDDirs()

	m.Run()
}
