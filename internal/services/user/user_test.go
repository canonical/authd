package user_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canonical/authd/internal/brokers"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/internal/services/errmessages"
	"github.com/canonical/authd/internal/services/permissions"
	"github.com/canonical/authd/internal/services/user"
	"github.com/canonical/authd/internal/systemd"
	"github.com/canonical/authd/internal/testutils"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/internal/users"
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/localentries"
	userslocking "github.com/canonical/authd/internal/users/locking"
	userstestutils "github.com/canonical/authd/internal/users/testutils"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestNewService(t *testing.T) {
	t.Parallel()

	m, err := users.NewManager(users.DefaultConfig, t.TempDir(),
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err, "Setup: could not create user manager")
	t.Cleanup(func() { _ = m.Stop() })

	b, err := brokers.NewManager(context.Background(), t.TempDir(), nil)
	require.NoError(t, err, "Setup: could not create broker manager")

	pm := permissions.New()
	s := user.NewService(context.Background(), m, b, &pm)

	require.NotNil(t, s, "NewService should return a service")
}

func TestGetUserByName(t *testing.T) {
	tests := map[string]struct {
		username string

		dbFile         string
		shouldPreCheck bool
		closeDB        bool

		wantErr          bool
		wantErrNotExists bool
	}{
		"Return_existing_user":                {username: "user1@example.com"},
		"Return_existing_user_with_uppercase": {username: "user1@example.com"},

		"Precheck_user_if_not_in_db": {username: "user-pre-check@example.com", shouldPreCheck: true},
		"Prechecked_user_with_upper_cases_in_username_has_same_id_as_lower_case": {username: "User-Pre-Check@Example.com", shouldPreCheck: true},

		"Error_with_typed_GRPC_notfound_code_on_unexisting_user": {username: "does-not-exist@example.com", wantErr: true, wantErrNotExists: true},
		"Error_on_missing_name":                                  {wantErr: true},
		"Error_on_database_error":                                {username: "user1", closeDB: true, wantErr: true},

		"Error_if_user_not_in_db_and_precheck_is_disabled":             {username: "user-pre-check@example.com", wantErr: true, wantErrNotExists: true},
		"Error_if_user_not_in_db_and_precheck_fails":                   {username: "does-not-exist@example.com", dbFile: "empty.db.yaml", shouldPreCheck: true, wantErr: true, wantErrNotExists: true},
		"Error_if_user_not_in_db_and_precheck_fails_for_existing_user": {username: "local-pre-check@example.com", dbFile: "empty.db.yaml", shouldPreCheck: true, wantErr: true, wantErrNotExists: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.shouldPreCheck {
				userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
			}

			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			u, err := client.GetUserByName(context.Background(), &authd.GetUserByNameRequest{Name: tc.username, ShouldPreCheck: tc.shouldPreCheck})
			requireExpectedResult(t, "GetUserByName", u, err, tc.wantErr, tc.wantErrNotExists)

			// Check that the user name is lowercase
			if u != nil {
				require.Equal(t, u.Name, strings.ToLower(u.Name), "User name should be lowercase")
			}

			if !tc.shouldPreCheck || tc.wantErr {
				return
			}

			_, err = client.GetUserByName(context.Background(), &authd.GetUserByNameRequest{Name: tc.username, ShouldPreCheck: false})
			require.Error(t, err, "GetUserByName should return an error, but did not")
		})
	}
}

func TestPreCheckRequiresRoot(t *testing.T) {
	if testutils.RunningAsRoot() {
		t.Skip("requires a non-root caller")
	}
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
	client, m := newUserServiceClient(t, "", true)
	_, err := client.GetUserByName(context.Background(), &authd.GetUserByNameRequest{
		Name: "user-pre-check@example.com", ShouldPreCheck: true,
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = m.UserByID(1234)
	require.ErrorIs(t, err, users.NoDataFoundError{}, "denied callers must not reserve IDs")
	_, err = client.GetUserByName(context.Background(), &authd.GetUserByNameRequest{
		Name: "user1@example.com", ShouldPreCheck: true,
	})
	require.NoError(t, err, "existing user lookups remain available to non-root callers")
}

func TestPreCheckNormalizesBrokerUsername(t *testing.T) {
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
	client, m := newUserServiceClient(t, "")
	req := &authd.GetUserByNameRequest{Name: "mixed-case-pre-check@example.com", ShouldPreCheck: true}
	first, err := client.GetUserByName(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, req.Name, first.Name)
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: req.Name, Dir: "/nonexistent", Shell: "/bin/bash",
	}))
	saved, err := m.UserByName(req.Name)
	require.NoError(t, err)
	require.Equal(t, first.Uid, saved.UID, "PAM must complete the reservation made by NSS")
}

func TestGetUserByProviderUsernameReturnsCanonicalIdentity(t *testing.T) {
	t.Parallel()

	client, manager := newUserServiceClient(t, "")
	user := db.UserRow{
		Name:             "unix-user",
		UID:              12345,
		GID:              12345,
		Dir:              "/home/unix-user",
		Shell:            "/bin/bash",
		ProviderUsername: "provider-user@example.com",
	}
	groups := []db.GroupRow{
		{Name: "unix-user", GID: 12345, UGID: "unix-user"},
		{Name: "staff", GID: 12346, UGID: "staff-id"},
	}
	require.NoError(t, userstestutils.DBManager(manager).UpdateUserEntry(user, groups, nil))

	got, err := client.GetUserByName(context.Background(), &authd.GetUserByNameRequest{
		Name: "PROVIDER-USER@EXAMPLE.COM",
	})
	require.NoError(t, err)
	require.Equal(t, "unix-user", got.GetName(), "lookup by provider username must return the Unix name")

	group, err := client.GetGroupByID(context.Background(), &authd.GetGroupByIDRequest{Id: 12345})
	require.NoError(t, err)
	require.Contains(t, group.GetMembers(), "unix-user",
		"supplementary group membership should use the Unix name")
	require.NotContains(t, group.GetMembers(), "provider-user@example.com",
		"provider aliases should not be duplicated in group membership")

	allUsers, err := client.ListUsers(context.Background(), &authd.Empty{})
	require.NoError(t, err)
	require.Len(t, allUsers.GetUsers(), 4, "aliases must not duplicate NSS enumeration")
	var listedNames []string
	for _, entry := range allUsers.GetUsers() {
		listedNames = append(listedNames, entry.GetName())
	}
	require.Contains(t, listedNames, "unix-user")
	require.NotContains(t, listedNames, "provider-user@example.com")

	staff, err := client.GetGroupByName(context.Background(), &authd.GetGroupByNameRequest{Name: "staff"})
	require.NoError(t, err)
	require.Equal(t, []string{"unix-user"}, staff.GetMembers(),
		"supplementary group membership must use the Unix username")
}

//nolint:dupl // This is not a duplicate test
func TestGetUserByID(t *testing.T) {
	tests := map[string]struct {
		uid uint32

		dbFile  string
		closeDB bool

		wantErr          bool
		wantErrNotExists bool
	}{
		"Return_existing_user": {uid: 1111},

		"Error_with_typed_GRPC_notfound_code_on_unexisting_user": {uid: 4242, wantErr: true, wantErrNotExists: true},
		"Error_on_missing_uid":    {wantErr: true},
		"Error_on_database_error": {uid: 1111, closeDB: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			got, err := client.GetUserByID(context.Background(), &authd.GetUserByIDRequest{Id: tc.uid})
			requireExpectedResult(t, "GetUserByID", got, err, tc.wantErr, tc.wantErrNotExists)
		})
	}
}

func TestGetGroupByName(t *testing.T) {
	tests := map[string]struct {
		groupname string

		dbFile  string
		closeDB bool

		wantErr          bool
		wantErrNotExists bool
	}{
		"Return_existing_group":                {groupname: "group1"},
		"Return_existing_group_with_uppercase": {groupname: "GROUP1"},

		"Error_with_typed_GRPC_notfound_code_on_unexisting_user": {groupname: "does-not-exists", wantErr: true, wantErrNotExists: true},
		"Error_on_missing_name":                                  {wantErr: true},
		"Error_on_database_error":                                {groupname: "group1", closeDB: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			group, err := client.GetGroupByName(context.Background(), &authd.GetGroupByNameRequest{Name: tc.groupname})
			requireExpectedResult(t, "GetGroupByName", group, err, tc.wantErr, tc.wantErrNotExists)

			// Check that the group name is lowercase
			if group != nil {
				require.Equal(t, group.Name, strings.ToLower(group.Name), "Group name should be lowercase")
			}
		})
	}
}

//nolint:dupl // This is not a duplicate test
func TestGetGroupByID(t *testing.T) {
	tests := map[string]struct {
		gid uint32

		dbFile  string
		closeDB bool

		wantErr          bool
		wantErrNotExists bool
	}{
		"Return_existing_group": {gid: 11111},

		"Error_with_typed_GRPC_notfound_code_on_unexisting_user": {gid: 4242, wantErr: true, wantErrNotExists: true},
		"Error_on_missing_uid":    {wantErr: true},
		"Error_on_database_error": {gid: 11111, closeDB: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			got, err := client.GetGroupByID(context.Background(), &authd.GetGroupByIDRequest{Id: tc.gid})
			requireExpectedResult(t, "GetGroupByID", got, err, tc.wantErr, tc.wantErrNotExists)
		})
	}
}

func TestListUsers(t *testing.T) {
	tests := map[string]struct {
		dbFile  string
		closeDB bool

		wantErr bool
	}{
		"Return_all_users":        {},
		"Return_no_users":         {dbFile: "empty.db.yaml"},
		"Error_on_database_error": {closeDB: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.dbFile == "" {
				tc.dbFile = "default.db.yaml"
			}

			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			resp, err := client.ListUsers(context.Background(), &authd.Empty{})
			requireExpectedListResult(t, "ListUsers", resp.GetUsers(), err, tc.wantErr)
		})
	}
}

func TestListGroups(t *testing.T) {
	tests := map[string]struct {
		dbFile  string
		closeDB bool

		wantErr bool
	}{
		"Return_all_groups":       {},
		"Return_no_groups":        {dbFile: "empty.db.yaml"},
		"Error_on_database_error": {closeDB: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.dbFile == "" {
				tc.dbFile = "default.db.yaml"
			}

			client, m := newUserServiceClient(t, tc.dbFile)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			resp, err := client.ListGroups(context.Background(), &authd.Empty{})
			if tc.wantErr {
				require.Error(t, err, "ListGroups should return an error")
				s, ok := status.FromError(err)
				require.True(t, ok, "ListGroups should return a gRPC error")
				require.NotEqual(t, codes.NotFound, s.Code(), "ListGroups should not return NotFound error even with empty list")
				return
			}

			golden.CheckOrUpdateYAML(t, resp)
		})
	}
}

func TestLockUser(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		username           string
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_lock_user":                {username: "user1@example.com"},
		"Successfully_lock_user_with_uppercase": {username: "user1@example.com"},

		"Error_when_username_is_empty":   {wantErr: true},
		"Error_when_user_does_not_exist": {username: "doesnotexist@example.com", wantErr: true},
		"Error_when_not_root":            {username: "notroot@example.com", currentUserNotRoot: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			_, err := client.LockUser(context.Background(), &authd.LockUserRequest{Name: tc.username})
			if tc.wantErr {
				require.Error(t, err, "LockUser should return an error, but did not")
				return
			}
			require.NoError(t, err, "LockUser should not return an error, but did")

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestUnlockUser(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		username           string
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_unlock_user":                {username: "user1@example.com"},
		"Successfully_unlock_user_with_uppercase": {username: "user1@example.com"},

		"Error_when_username_is_empty":   {wantErr: true},
		"Error_when_user_does_not_exist": {username: "doesnotexist@example.com", wantErr: true},
		"Error_when_not_root":            {username: "notroot@example.com", currentUserNotRoot: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.sourceDB == "" {
				tc.sourceDB = "locked-user.db.yaml"
			}

			client, m := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			_, err := client.UnlockUser(context.Background(), &authd.UnlockUserRequest{Name: tc.username})
			if tc.wantErr {
				require.Error(t, err, "UnlockUser should return an error, but did not")
				return
			}
			require.NoError(t, err, "UnlockUser should not return an error, but did")

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

//nolint:dupl // This is not a duplicate test
func TestSetUserID(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		username           string
		newUID             uint32
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_set_user_id":                {username: "user1@example.com", newUID: 5555},
		"Successfully_set_user_id_with_uppercase": {username: "USER1@EXAMPLE.COM", newUID: 5555},

		"Error_when_username_is_empty":   {wantErr: true},
		"Error_when_user_does_not_exist": {username: "doesnotexist@example.com", newUID: 5555, wantErr: true},
		"Error_when_not_root":            {username: "user1@example.com", newUID: 5555, currentUserNotRoot: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if !tc.wantErr {
				userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
			}

			client, _ := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			resp, err := client.SetUserID(context.Background(), &authd.SetUserIDRequest{Name: tc.username, Id: tc.newUID})
			if tc.wantErr {
				require.Error(t, err, "SetUserID should return an error, but did not")
				return
			}
			require.NoError(t, err, "SetUserID should not return an error, but did")

			golden.CheckOrUpdateYAML(t, resp)
		})
	}
}

//nolint:dupl // This is not a duplicate test
func TestSetGroupID(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		groupname          string
		newGID             uint32
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_set_group_id":                {groupname: "group1", newGID: 6666},
		"Successfully_set_group_id_with_uppercase": {groupname: "GROUP1", newGID: 6666},

		"Error_when_groupname_is_empty":   {wantErr: true},
		"Error_when_group_does_not_exist": {groupname: "doesnotexist", newGID: 6666, wantErr: true},
		"Error_when_not_root":             {groupname: "group1", newGID: 6666, currentUserNotRoot: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if !tc.wantErr {
				userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
			}

			client, _ := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			resp, err := client.SetGroupID(context.Background(), &authd.SetGroupIDRequest{Name: tc.groupname, Id: tc.newGID})
			if tc.wantErr {
				require.Error(t, err, "SetGroupID should return an error, but did not")
				return
			}
			require.NoError(t, err, "SetGroupID should not return an error, but did")

			golden.CheckOrUpdateYAML(t, resp)
		})
	}
}

func TestSetShell(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		username           string
		newShell           string
		closeDB            bool
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_set_shell":                                  {username: "user1@example.com", newShell: "/bin/sh"},
		"Successfully_set_shell_when_username_has_uppercase_char": {username: "USER1@example.com", newShell: "/bin/sh"},

		"Error_when_not_root":                         {username: "user1@example.com", newShell: "/bin/sh", currentUserNotRoot: true, wantErr: true},
		"Error_when_users_manager_fails_to_set_shell": {username: "doesnotexist", newShell: "/bin/sh", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			if tc.closeDB {
				// Close the database to trigger a database error
				err := userstestutils.DBManager(m).Close()
				require.NoError(t, err, "Setup: failed to close database")
			}

			resp, err := client.SetShell(context.Background(), &authd.SetShellRequest{Name: tc.username, Shell: tc.newShell})
			if tc.wantErr {
				require.Error(t, err, "SetShell should return an error, but did not")
				return
			}
			require.NoError(t, err, "SetShell should not return an error, but did")

			golden.CheckOrUpdateYAML(t, resp, golden.WithPath("response"))

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent, golden.WithPath("database"))
		})
	}
}

func TestSetHomeDir(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		username           string
		newHome            string
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_set_home_dir":                                  {username: "user1@example.com", newHome: "/home/user1-new"},
		"Successfully_set_home_dir_when_username_has_uppercase_char": {username: "USER1@example.com", newHome: "/home/user1-new"},

		"Error_when_not_root":                            {username: "user1@example.com", newHome: "/home/user1-new", currentUserNotRoot: true, wantErr: true},
		"Error_when_username_is_empty":                   {newHome: "/home/user1-new", wantErr: true},
		"Error_when_users_manager_fails_to_set_home_dir": {username: "doesnotexist", newHome: "/home/user1-new", wantErr: true},
		"Error_when_path_is_not_absolute":                {username: "user1@example.com", newHome: "relative/path", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if !tc.wantErr {
				userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
			}

			client, m := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			resp, err := client.SetHomeDir(context.Background(), &authd.SetHomeDirRequest{Name: tc.username, Home: tc.newHome})
			if tc.wantErr {
				require.Error(t, err, "SetHomeDir should return an error, but did not")
				return
			}
			require.NoError(t, err, "SetHomeDir should not return an error, but did")

			golden.CheckOrUpdateYAML(t, resp, golden.WithPath("response"))

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent, golden.WithPath("database"))
		})
	}
}

func TestDeleteUser(t *testing.T) {
	tests := map[string]struct {
		sourceDB           string
		username           string
		currentUserNotRoot bool

		wantErr      bool
		wantWarnings int
	}{
		"Successfully_delete_user":                {username: "user1@example.com"},
		"Successfully_delete_user_with_uppercase": {username: "USER1@EXAMPLE.COM"},

		"Error_when_username_is_empty":   {wantErr: true},
		"Error_when_user_does_not_exist": {username: "doesnotexist@example.com", wantErr: true},
		"Error_when_not_root":            {username: "user1@example.com", currentUserNotRoot: true, wantErr: true},

		"Warning_when_broker_fails_to_delete": {username: "delete_error@example.com", wantWarnings: 1},
		"Warning_when_broker_not_found":       {sourceDB: "default.db.yaml", username: "user1@example.com", wantWarnings: 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if !tc.wantErr {
				userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
			}

			dbFile := tc.sourceDB
			if dbFile == "" {
				dbFile = "delete-user.db.yaml"
			}

			client, m := newUserServiceClient(t, dbFile, tc.currentUserNotRoot)

			resp, err := client.DeleteUser(context.Background(), &authd.DeleteUserRequest{Name: tc.username})
			if tc.wantErr {
				require.Error(t, err, "DeleteUser should return an error, but did not")
				return
			}
			require.NoError(t, err, "DeleteUser should not return an error, but did")
			require.Len(t, resp.Warnings, tc.wantWarnings, "Unexpected number of warnings")
			golden.CheckOrUpdateYAML(t, resp, golden.WithPath("response"))

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent, golden.WithPath("database"))
		})
	}
}

func TestSetUserName(t *testing.T) {
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
	groupPath := filepath.Join(t.TempDir(), "group")
	require.NoError(t, os.WriteFile(groupPath, nil, 0600))
	localentries.Z_ForTests_SetGroupPath(groupPath, groupPath)
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)

	client, manager := newUserServiceClient(t, "")
	database := userstestutils.DBManager(manager)
	row, groups, localGroups, err := database.UserWithGroups("user1@example.com")
	require.NoError(t, err)
	row.BrokerID = "broker-id"
	row.ProviderID = "provider-id"
	row.ProviderUsername = "provider-name@example.com"
	require.NoError(t, database.UpdateUserEntry(row, groups, localGroups))

	ctx := context.Background()
	resp, err := client.SetUserName(ctx, &authd.SetUserNameRequest{
		OldName: strings.ToUpper(row.ProviderUsername),
		NewName: "USER1-RENAMED",
	})
	require.NoError(t, err)
	require.Equal(t, row.Name, resp.GetOldName())
	require.Equal(t, "user1-renamed", resp.GetNewName())

	_, err = client.GetUserByName(ctx, &authd.GetUserByNameRequest{Name: row.ProviderUsername})
	require.Equal(t, codes.NotFound, status.Code(err))
	entry, err := client.GetUserByName(ctx, &authd.GetUserByNameRequest{Name: resp.GetNewName()})
	require.NoError(t, err)
	require.Equal(t, row.UID, entry.GetUid())
}

func TestSetUserNameRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged caller")
	}
	client, _ := newUserServiceClient(t, "", true)
	_, err := client.SetUserName(context.Background(), &authd.SetUserNameRequest{
		OldName: "user1@example.com",
		NewName: "user1-renamed",
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestUserMutationsByProviderUsername(t *testing.T) {
	for _, method := range []string{"LockUser", "UnlockUser", "SetUserID", "SetShell", "SetHomeDir", "DeleteUser"} {
		t.Run(method, func(t *testing.T) {
			userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

			client, manager := newUserServiceClient(t, "")
			database := userstestutils.DBManager(manager)
			userRow, groups, localGroups, err := database.UserWithGroups("user1@example.com")
			require.NoError(t, err)
			userRow.ProviderUsername = "renamed@example.com"
			require.NoError(t, database.UpdateUserEntry(userRow, groups, localGroups))
			if method == "UnlockUser" {
				// UpdateUserEntry preserves the existing lock state, so lock the
				// user explicitly before testing the unlock.
				require.NoError(t, database.UpdateLockedFieldForUser(userRow.Name, true))
				userRow.Locked = true
				lockedIdentity, err := manager.LoginIdentityByName(userRow.Name)
				require.NoError(t, err)
				require.True(t, lockedIdentity.Locked, "Setup: user should be locked")
			}

			name := strings.ToUpper(userRow.ProviderUsername)
			ctx := context.Background()
			switch method {
			case "LockUser":
				_, err = client.LockUser(ctx, &authd.LockUserRequest{Name: name})
				userRow.Locked = true
			case "UnlockUser":
				_, err = client.UnlockUser(ctx, &authd.UnlockUserRequest{Name: name})
				userRow.Locked = false
			case "SetUserID":
				_, err = client.SetUserID(ctx, &authd.SetUserIDRequest{Name: name, Id: 5555})
				userRow.UID = 5555
			case "SetShell":
				_, err = client.SetShell(ctx, &authd.SetShellRequest{Name: name, Shell: "/bin/sh"})
				userRow.Shell = "/bin/sh"
			case "SetHomeDir":
				home := filepath.Join(t.TempDir(), "new-home")
				_, err = client.SetHomeDir(ctx, &authd.SetHomeDirRequest{Name: name, Home: home})
				userRow.Dir = home
			case "DeleteUser":
				_, err = client.DeleteUser(ctx, &authd.DeleteUserRequest{Name: name})
			}
			require.NoError(t, err, "mutation should accept a provider alias directly over gRPC")

			got, err := database.UserByName(userRow.Name)
			if method == "DeleteUser" {
				require.ErrorIs(t, err, users.NoDataFoundError{})
				return
			}
			require.NoError(t, err)
			require.Equal(t, userRow, got, "mutation should update the canonical account")
		})
	}
}

func TestDeleteUserUsesProviderUsernameForBrokerCleanup(t *testing.T) {
	for _, tc := range []struct {
		name, unixName, alias string
		wantWarning           bool
	}{
		{
			name: "Report_error_from_provider_username", unixName: "user1@example.com",
			alias: "delete_error-provider@example.com", wantWarning: true,
		},
		{
			name: "Do_not_also_delete_by_Unix_name", unixName: "delete_error@example.com",
			alias: "renamed-provider@example.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

			client, manager := newUserServiceClient(t, "delete-user.db.yaml")
			database := userstestutils.DBManager(manager)
			row, groups, localGroups, err := database.UserWithGroups(tc.unixName)
			require.NoError(t, err)
			require.Empty(t, row.ProviderID, "Setup: use a v2 account")

			row.ProviderUsername = tc.alias
			require.NoError(t, database.UpdateUserEntry(row, groups, localGroups))

			resp, err := client.DeleteUser(t.Context(), &authd.DeleteUserRequest{Name: tc.alias})
			require.NoError(t, err, "DeleteUser must succeed even when broker cleanup fails")
			if tc.wantWarning {
				require.Len(t, resp.GetWarnings(), 1, "the broker must receive the provider username")
			} else {
				require.Empty(t, resp.GetWarnings(), "the broker must not receive the Unix name too")
			}
			_, err = database.UserByID(row.UID)
			require.ErrorIs(t, err, users.NoDataFoundError{})
		})
	}
}

func TestDeleteGroup(t *testing.T) {
	tests := map[string]struct {
		sourceDB string

		groupname          string
		currentUserNotRoot bool

		wantErr bool
	}{
		"Successfully_delete_group":                {groupname: "commongroup"},
		"Successfully_delete_group_with_uppercase": {groupname: "COMMONGROUP"},

		"Error_when_groupname_is_empty":                         {wantErr: true},
		"Error_when_group_does_not_exist":                       {groupname: "doesnotexist", wantErr: true},
		"Error_when_not_root":                                   {groupname: "commongroup", currentUserNotRoot: true, wantErr: true},
		"Error_when_group_is_primary_group_of_an_existing_user": {groupname: "group1", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client, m := newUserServiceClient(t, tc.sourceDB, tc.currentUserNotRoot)

			_, err := client.DeleteGroup(context.Background(), &authd.DeleteGroupRequest{Name: tc.groupname})
			if tc.wantErr {
				require.Error(t, err, "DeleteGroup should return an error, but did not")
				return
			}
			require.NoError(t, err, "DeleteGroup should not return an error, but did")

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Setup: failed to dump database for comparing")
			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestPrivateGroupLoginAlias(t *testing.T) {
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)
	client, m := newUserServiceClient(t, "")
	database := userstestutils.DBManager(m)
	const full = "short-account@example.com"
	const short = "short-account"
	const primaryGID = 34601
	row := db.NewUserRow(short, primaryGID, primaryGID, "", "", "", "broker", "subject", full)
	privateGroup := db.NewGroupRow(short, primaryGID, short)
	require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{privateGroup}, nil))

	req := &authd.GetGroupByNameRequest{Name: strings.ToUpper(full)}
	g, err := client.GetGroupByName(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, short, g.GetName())
	require.Equal(t, uint32(primaryGID), g.GetGid())

	resp, err := client.SetGroupID(t.Context(), &authd.SetGroupIDRequest{Name: full, Id: 6666})
	require.NoError(t, err)
	require.True(t, resp.GetIdChanged())
	user, err := m.UserByName(short)
	require.NoError(t, err)
	require.Equal(t, uint32(6666), user.GID)
	_, err = client.DeleteGroup(t.Context(), &authd.DeleteGroupRequest{Name: full})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	const otherName = "another-account"
	const exactGID = 34602
	other := db.NewUserRow(otherName, exactGID, exactGID, "", "", "", "broker", "other-subject", "other@example.com")
	exactGroup := db.NewGroupRow(full, exactGID, "exact-group")
	require.NoError(t, database.UpdateUserEntry(other, []db.GroupRow{exactGroup}, nil))

	g, err = client.GetGroupByName(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, full, g.GetName(), "the exact group must take precedence over the alias")
	require.Equal(t, uint32(exactGID), g.GetGid())
	_, err = client.GetGroupByName(t.Context(), &authd.GetGroupByNameRequest{Name: other.ProviderUsername})
	require.Equal(t, codes.NotFound, status.Code(err), "a primary group not named after its owner must not get an alias")

	_, err = client.SetGroupID(t.Context(), &authd.SetGroupIDRequest{Name: full, Id: 6667})
	require.NoError(t, err)
	g, err = client.GetGroupByName(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, uint32(6667), g.GetGid(), "mutation must target the exact group")
	g, err = client.GetGroupByName(t.Context(), &authd.GetGroupByNameRequest{Name: short})
	require.NoError(t, err)
	require.Equal(t, uint32(6666), g.GetGid(), "the private group must not change")
}

// newUserServiceClient returns a new gRPC client for the CLI service.
func newUserServiceClient(t *testing.T, dbFile string, currentUserNotRoot ...bool) (client authd.UserServiceClient, userManager *users.Manager) {
	t.Helper()

	tmpDir, err := os.MkdirTemp("", "authd-socket-dir")
	require.NoError(t, err, "Setup: could not setup temporary socket dir path")
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	socketPath := filepath.Join(tmpDir, "authd.sock")

	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err, "Setup: could not create unix socket")

	dbDir := t.TempDir()
	if dbFile != "" {
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", dbFile), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")
	}

	userManager = newUserManagerForTests(t, dbFile)
	brokerManager := newBrokersManagerForTests(t)

	var permissionsManager permissions.Manager
	if len(currentUserNotRoot) > 0 && currentUserNotRoot[0] {
		permissionsManager = permissions.New()
	} else {
		permissionsManager = permissions.New(permissions.Z_ForTests_WithCurrentUserAsRoot())
	}
	service := user.NewService(context.Background(), userManager, brokerManager, &permissionsManager)

	grpcServer := grpc.NewServer(permissions.WithUnixPeerCreds(), grpc.ChainUnaryInterceptor(errmessages.RedactErrorInterceptor))
	authd.RegisterUserServiceServer(grpcServer, service)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = grpcServer.Serve(listener)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		<-done
	})

	conn, err := grpc.NewClient("passthrough:///authd",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}))
	require.NoError(t, err, "Setup: Could not connect to gRPC server")

	t.Cleanup(func() { _ = conn.Close() }) // We don't care about the error on cleanup

	return authd.NewUserServiceClient(conn), userManager
}

// newUserManagerForTests returns a user manager object cleaned up with the test ends.
func newUserManagerForTests(t *testing.T, dbFile string) *users.Manager {
	t.Helper()

	dbDir := t.TempDir()
	if dbFile == "" {
		dbFile = "default.db.yaml"
	}
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", dbFile), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	managerOpts := []users.Option{
		users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)),
		users.WithIDGenerator(&users.IDGeneratorMock{
			UIDsToGenerate: []uint32{1234},
		}),
	}

	m, err := users.NewManager(users.DefaultConfig, dbDir, managerOpts...)
	require.NoError(t, err, "Setup: could not create user manager")

	t.Cleanup(func() { _ = m.Stop() })
	return m
}

// newBrokersManagerForTests returns a new broker manager with a broker mock for tests, it's cleaned when the test ends.
func newBrokersManagerForTests(t *testing.T) *brokers.Manager {
	t.Helper()

	cfg, cleanup, err := testutils.StartBusBrokerMock(t.TempDir(), "BrokerMock")
	require.NoError(t, err, "Setup: could not start bus broker mock")
	t.Cleanup(cleanup)

	m, err := brokers.NewManager(context.Background(), filepath.Dir(cfg), nil)
	require.NoError(t, err, "Setup: could not create broker manager")
	t.Cleanup(m.Stop)

	return m
}

// requireExpectedResult asserts expected results from a get request and checks or updates the golden file.
func requireExpectedResult[T authd.User | authd.Group](t *testing.T, funcName string, got *T, err error, wantErr, wantErrNotExists bool) {
	t.Helper()

	if wantErr {
		require.Error(t, err, fmt.Sprintf("%s should return an error but did not", funcName))
		s, ok := status.FromError(err)
		require.True(t, ok, "The error is always a gRPC error")
		if wantErrNotExists {
			require.Equal(t, codes.NotFound.String(), s.Code().String())
			return
		}
		require.NotEqual(t, codes.NotFound.String(), s.Code().String())
		return
	}
	require.NoError(t, err, fmt.Sprintf("%s should not return an error, but did", funcName))

	golden.CheckOrUpdateYAML(t, got)
}

// requireExpectedResult asserts expected results from a list request and checks or updates the golden file.
func requireExpectedListResult[T authd.User | authd.Group](t *testing.T, funcName string, got []*T, err error, wantErr bool) {
	t.Helper()

	if wantErr {
		require.Error(t, err, fmt.Sprintf("%s should return an error but did not", funcName))
		s, ok := status.FromError(err)
		require.True(t, ok, "The error is always a gRPC error")
		require.NotEqual(t, codes.NotFound, s.Code(), fmt.Sprintf("%s should never return NotFound error even with empty list", funcName))
		return
	}
	require.NoError(t, err, fmt.Sprintf("%s should not return an error, but did", funcName))

	golden.CheckOrUpdateYAML(t, got)
}

func TestMain(m *testing.M) {
	log.SetLevel(log.DebugLevel)

	cleanup, err := testutils.StartSystemBusMock()
	if err != nil {
		fmt.Println("Error starting system bus mock:", err)
		os.Exit(1)
	}
	defer cleanup()

	m.Run()
}
