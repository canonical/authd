package users_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/canonical/authd/internal/testutils"
	"github.com/canonical/authd/internal/users"
	userstestutils "github.com/canonical/authd/internal/users/testutils"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
	"github.com/stretchr/testify/require"
)

func TestAuthenticatedUpdateWithoutUserManagementLock(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		locked  bool
		renamed bool
	}{
		{name: "Unchanged_user"},
		{name: "Locked_user", locked: true},
		{name: "Locked_user_selected_by_provider_ID", locked: true, renamed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := newManagerForTests(t, t.TempDir())
			t.Cleanup(func() { _ = m.Stop() })
			user := types.UserInfo{
				Name: "authenticated-user", ProviderUsername: "authenticated-user",
				BrokerID: "broker-id", ProviderID: "provider-id",
				Dir: "/home/authenticated-user", Shell: "/bin/bash",
			}
			stored, err := m.UpdateAuthenticatedUser(user)
			require.NoError(t, err)
			if tc.locked {
				require.NoError(t, m.LockUser(user.Name))
			}
			if tc.renamed {
				user.Name, user.ProviderUsername = "renamed-user", "renamed-user"
			}

			release := sync.OnceFunc(m.HoldUserManagementLock())
			defer release()

			done := make(chan struct{})
			var updated types.UserInfo
			var updateErr error
			go func() {
				defer close(done)
				updated, updateErr = m.UpdateAuthenticatedUser(user)
			}()

			// Mutex waits are not durably blocked in synctest.
			select {
			case <-done:
			case <-time.After(testutils.MultipliedSleepDuration(10 * time.Second)):
				release()
				<-done
				t.Fatal("authenticated update waited for the user-management lock")
			}
			if tc.locked {
				require.ErrorIs(t, updateErr, users.ErrUserLocked)
				row, err := userstestutils.DBManager(m).UserByName(stored.Name)
				require.NoError(t, err)
				require.Equal(t, stored.ProviderUsername, row.ProviderUsername)
			} else {
				require.NoError(t, updateErr)
				require.Equal(t, stored, updated)
			}
		})
	}
}

func TestAuthenticatedUpdateRechecksLockUnderUserManagementLock(t *testing.T) {
	for _, tc := range []struct {
		name, phase string
		changeGecos bool
	}{
		{name: "Between_selection_and_unchanged_profile", phase: "Loading profile for selected user %q"},
		{name: "Between_unlocked_check_and_write", phase: "User %q exists in database but needs update", changeGecos: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newManagerForTests(t, t.TempDir())
			t.Cleanup(func() { _ = m.Stop() })

			user := types.UserInfo{
				Name: "authenticated-user", ProviderUsername: "authenticated-user",
				BrokerID: "broker-id", ProviderID: "provider-id",
				Gecos: "Before", Dir: "/home/authenticated-user", Shell: "/bin/bash",
			}
			stored, err := m.UpdateAuthenticatedUser(user)
			require.NoError(t, err)
			if tc.changeGecos {
				user.Gecos = "Changed"
			}
			onUpdateDebugMessage(t, tc.phase, func() {
				require.NoError(t, m.LockUser(user.Name))
			})

			_, err = m.UpdateAuthenticatedUser(user)
			require.ErrorIs(t, err, users.ErrUserLocked)
			row, err := userstestutils.DBManager(m).UserByName(stored.Name)
			require.NoError(t, err)
			require.Equal(t, stored.Gecos, row.Gecos, "a locked account's profile must not change")
		})
	}
}

func TestAuthenticatedUpdateRejectsChangedBrokerBinding(t *testing.T) {
	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	request := types.UserInfo{
		Name: "authenticated-user", ProviderUsername: "authenticated-user",
		Dir: "/home/authenticated-user", Shell: "/bin/bash",
	}
	require.NoError(t, m.UpdateUser(request))
	bound := request
	bound.BrokerID = "new-broker"
	request.BrokerID = "other-broker"
	onUpdateDebugMessage(t, "Loading profile for selected user %q", func() {
		require.NoError(t, m.UpdateUser(bound))
	})

	_, err := m.UpdateAuthenticatedUser(request)
	require.ErrorContains(t, err, "already bound to broker")
	row, err := userstestutils.DBManager(m).UserByName(request.Name)
	require.NoError(t, err)
	require.Equal(t, bound.BrokerID, row.BrokerID)
}

func TestAuthenticatedUpdateUsesOriginalProviderIDOnWrite(t *testing.T) {
	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	user := types.UserInfo{
		Name: "authenticated-user", ProviderUsername: "authenticated-user",
		BrokerID: "broker-id", ProviderID: "old-provider",
		Dir: "/home/authenticated-user", Shell: "/bin/bash",
	}
	require.NoError(t, m.UpdateUser(user))

	dbm := userstestutils.DBManager(m)
	row, groups, localGroups, err := dbm.UserWithGroups(user.Name)
	require.NoError(t, err)
	user.ProviderID = ""
	user.Gecos = "Updated by a v2 broker"
	callbackFired := false
	onUpdateDebugMessage(t, "User %q exists in database but needs update", func() {
		callbackFired = true
		// The account was removed and recreated while authentication was in progress.
		require.NoError(t, dbm.DeleteUser(row.UID))
		row.ProviderID = "replacement-provider"
		require.NoError(t, dbm.UpdateUserEntry(row, groups, localGroups))
	})

	_, err = m.UpdateAuthenticatedUser(user)
	require.NoError(t, err)
	require.True(t, callbackFired, "the update hook must run to exercise the race")
	updated, err := dbm.UserByName(user.Name)
	require.NoError(t, err)
	require.Equal(t, "replacement-provider", updated.ProviderID, "keep the current binding when a v2 broker omits the provider ID")
	require.Equal(t, user.Gecos, updated.Gecos)
}

func onUpdateDebugMessage(t *testing.T, match string, f func()) {
	t.Helper()
	log.SetLevelHandler(log.DebugLevel, func(_ context.Context, _ log.Level, format string, _ ...any) {
		if format == match && f != nil {
			run := f
			f = nil
			run()
		}
	})
	t.Cleanup(func() { log.SetLevelHandler(log.DebugLevel, nil) })
}

func TestAuthenticatedUpdateStoresAliasOnlyChange(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })
	user := types.UserInfo{
		Name: "authenticated-user", ProviderUsername: "authenticated-user",
		BrokerID: "broker-id", ProviderID: "provider-id",
		Dir: "/home/authenticated-user", Shell: "/bin/bash",
	}
	_, err := m.UpdateAuthenticatedUser(user)
	require.NoError(t, err)
	user.ProviderUsername = "new-provider-username"

	_, err = m.UpdateAuthenticatedUser(user)
	require.NoError(t, err)

	row, err := userstestutils.DBManager(m).UserByName(user.Name)
	require.NoError(t, err)
	require.Equal(t, user.ProviderUsername, row.ProviderUsername)
}

func TestAuthenticatedUpdateStoresBindingOnlyChange(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	user := types.UserInfo{
		Name: "authenticated-user", ProviderUsername: "authenticated-user",
		Dir: "/home/authenticated-user", Shell: "/bin/bash",
	}
	require.NoError(t, m.UpdateUser(user))
	user.BrokerID = "broker-id"
	_, err := m.UpdateAuthenticatedUser(user)
	require.NoError(t, err)
	row, err := userstestutils.DBManager(m).UserByName(user.Name)
	require.NoError(t, err)
	require.Equal(t, user.BrokerID, row.BrokerID, "the first v2 login must set the broker binding")

	user.ProviderID = "provider-id"
	_, err = m.UpdateAuthenticatedUser(user)
	require.NoError(t, err)
	row, err = userstestutils.DBManager(m).UserByName(user.Name)
	require.NoError(t, err)
	require.Equal(t, user.ProviderID, row.ProviderID, "the first v3 login must set the provider ID")
}
