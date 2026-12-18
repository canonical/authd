package db_test

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/canonical/authd/internal/consts"
	"github.com/canonical/authd/internal/fileutils"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/localentries"
	localgrouptestutils "github.com/canonical/authd/internal/users/localentries/testutils"
	userslocking "github.com/canonical/authd/internal/users/locking"
	"github.com/canonical/authd/log"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Parallel()

	perm0666 := os.FileMode(0666)
	perm0000 := os.FileMode(0000)

	tests := map[string]struct {
		dbFile          string
		perm            *fs.FileMode
		corruptedDbFile bool

		wantErr bool
	}{
		"New_without_any_initialized_database": {},
		"New_with_already_existing_database":   {dbFile: "multiple_users_and_groups"},

		"Error_on_non_existent_db_dir":                   {dbFile: "-", wantErr: true},
		"Error_on_corrupted_db_file":                     {corruptedDbFile: true, wantErr: true},
		"Error_on_insecure_permissions_on_database_file": {dbFile: "multiple_users_and_groups", perm: &perm0666, wantErr: true},
		"Error_on_unreadable_database_file":              {dbFile: "multiple_users_and_groups", perm: &perm0000, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			dbDestPath := filepath.Join(dbDir, consts.DefaultDatabaseFileName)

			var m *db.Manager

			if tc.dbFile == "-" {
				err := os.RemoveAll(dbDir)
				require.NoError(t, err, "Setup: could not remove temporary database directory")
			} else if tc.dbFile != "" {
				err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", tc.dbFile+".db.yaml"), dbDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}
			if tc.corruptedDbFile {
				err := os.WriteFile(dbDestPath, []byte("corrupted"), 0600)
				require.NoError(t, err, "Setup: could not write corrupted database file")
			}

			if tc.perm != nil {
				err := os.Chmod(dbDestPath, *tc.perm)
				require.NoError(t, err, "Setup: could not change mode of database file")

				if *tc.perm == perm0666 {
					currentUser, err := user.Current()
					require.NoError(t, err)
					if os.Getenv("AUTHD_SKIP_ROOT_TESTS") != "" && currentUser.Username == "root" {
						t.Skip("Can't do permission checks as root")
					}
				}
			}

			m, err := db.New(dbDir)
			if tc.wantErr {
				require.Error(t, err, "New should return an error but didn't")
				return
			}
			require.NoError(t, err)
			defer m.Close()

			got, err := db.Z_ForTests_DumpNormalizedYAML(m)
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)

			// check database permission
			fileInfo, err := os.Stat(dbDestPath)
			require.NoError(t, err, "Failed to stat database")
			perm := fileInfo.Mode().Perm()
			require.Equal(t, fs.FileMode(0600), perm, "Database permission should be 0600")
		})
	}
}

func TestDatabaseRemovedWhenSchemaCreationFails(t *testing.T) {
	// Don't run this test in parallel because it writes a global variable (via db.SetCreateSchemaQuery)
	origQuery := db.GetCreateSchemaQuery()
	db.SetCreateSchemaQuery("invalid query")
	t.Cleanup(func() {
		db.SetCreateSchemaQuery(origQuery)
	})

	dbDir := t.TempDir()
	dbDestPath := filepath.Join(dbDir, consts.DefaultDatabaseFileName)

	_, err := db.New(dbDir)
	require.Error(t, err, "New should return an error when schema creation fails")

	exists, err := fileutils.FileExists(dbDestPath)
	require.NoError(t, err, "Failed to check if database file exists")
	require.False(t, exists, "Database file should not exist after failed schema creation")
}

func TestMigrationToLowercaseUserAndGroupNames(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_with_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	err = os.WriteFile(groupsFilePath, []byte(`root:x:0:
other-local-group:x:1234:
other-local-group-with-users:x:4321:user-foo,user-bar
LocalTestGroup:x:12345:TestUser
`), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(groupsFilePath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))
}

func TestMigrationToLowercaseUserAndGroupNamesEmptyDB(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	dbFile := "empty.db.yaml"
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", dbFile), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	err = fileutils.Touch(groupsFilePath)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	groupsFilePath = localgrouptestutils.SetupGroupMock(t, groupsFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	require.NoFileExists(t, groupsFilePath, "No new group file should have been created")
}

func TestMigrationToLowercaseUserAndGroupNamesAlreadyUpdated(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_with_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	err = os.WriteFile(groupsFilePath, []byte("LocalTestGroup:x:12345:testuser\n"), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	groupsFilePath = localgrouptestutils.SetupGroupMock(t, groupsFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	require.NoFileExists(t, groupsFilePath, "No new group file should have been created")
}

func TestMigrationToLowercaseUserAndGroupNamesWithSymlinkedGroupFile(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_with_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	realGroupsPath := filepath.Join(t.TempDir(), "real-groups")
	err = os.WriteFile(realGroupsPath, []byte("LocalTestGroup:x:12345:TestUser\n"), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	err = os.Symlink(realGroupsPath, groupsFilePath)
	require.NoError(t, err, "Setup: could not symlink group file")

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	// Check the group file is still a symlink
	groupsLink, err := os.Readlink(groupsFilePath)
	require.Equal(t, realGroupsPath, groupsLink)
	require.NoError(t, err)

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(realGroupsPath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))

	// Check the content of the backup group file
	backupFilePath := groupsFilePath + "-"
	usersGroupBackupContent, err := os.ReadFile(backupFilePath)
	require.NoError(t, err)
	golden.CheckOrUpdate(t, string(usersGroupBackupContent), golden.WithPath("groups-backup"))
}

func TestMigrationToLowercaseUserAndGroupNamesWithPreviousBackup(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_fully_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	originalGroupFileContents := []byte("LOCALTESTGROUP:x:12345:TESTUSER\n")
	err = os.WriteFile(groupsFilePath, originalGroupFileContents, 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	backupFilePath := groupsFilePath + "-"
	// Create a temporary user group file backup for testing
	err = os.WriteFile(backupFilePath, []byte("LocalTestGroup:x:12345:TestUserBackup\n"), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(groupsFilePath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))

	// Check the content of the backup group file
	userGroupBackupContent, err := os.ReadFile(backupFilePath)
	require.NoError(t, err)
	golden.CheckOrUpdate(t, string(userGroupBackupContent), golden.WithPath("groups-backup"))
}

func TestMigrationToLowercaseUserAndGroupNamesWithSymlinkedPreviousBackup(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_fully_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	originalGroupFileContents := []byte("LOCALTESTGROUP:x:12345:TESTUSER\n")
	err = os.WriteFile(groupsFilePath, originalGroupFileContents, 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	// Create a temporary user group file backup for testing
	realGroupsBackup := filepath.Join(t.TempDir(), "groups-backup")
	err = os.WriteFile(realGroupsBackup, []byte("LocalTestGroup:x:12345:TestUserBackup\n"), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Symlink it to the backup path
	backupFilePath := groupsFilePath + "-"
	err = os.Symlink(realGroupsBackup, backupFilePath)
	require.NoError(t, err, "Setup: could not create group file backup symlink")

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(groupsFilePath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))

	// Ensure the backup is not anymore a symlink
	fi, err := os.Lstat(backupFilePath)
	require.NoError(t, err)
	require.Zero(t, fi.Mode()&os.ModeSymlink, "Group file backup must not be a symlink")

	// Check the content of the backup group file
	userGroupBackupContent, err := os.ReadFile(backupFilePath)
	require.NoError(t, err)
	golden.CheckOrUpdate(t, string(userGroupBackupContent), golden.WithPath("groups-backup"))
}

func TestMigrationToLowercaseUserAndGroupNamesFails(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_fully_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	originalGroupFileContents := []byte("LOCALTESTGROUP:x:12345:USER\n")
	err = os.WriteFile(groupsFilePath, originalGroupFileContents, 0600)
	require.NoError(t, err, "Setup: could not create group file")

	err = os.Chmod(groupsFilePath, 0000)
	require.NoError(t, err, "Setup: setting chmod to %q", groupsFilePath)

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.Error(t, err, "Updating db fails")
	require.Nil(t, m, "Db should be unset")

	err = os.Chmod(groupsFilePath, 0600)
	require.NoError(t, err, "Setup: setting chmod to %q", groupsFilePath)

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(groupsFilePath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))
}

func TestMigrationToLowercaseUserAndGroupNamesWithBackupFailure(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationToLowercaseUserAndGroupNames/one_users_multiple_groups_with_uppercase.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Create a temporary user group file for testing
	groupsFilePath := filepath.Join(t.TempDir(), "groups")
	err = os.WriteFile(groupsFilePath, []byte("LocalTestGroup:x:12345:TestUser\n"), 0600)
	require.NoError(t, err, "Setup: could not create group file")

	// Make the localentries package use the test group file.
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	localentries.Z_ForTests_SetGroupPath(groupsFilePath, groupsFilePath)

	// To trigger all the errors we should handle, we create a non-empty
	// directory as backup file. So that we cannot copy or remove it.
	backupFilePath := groupsFilePath + "-"
	err = os.Mkdir(backupFilePath, 0700)
	require.NoError(t, err, "Setup: creating directory %q", backupFilePath)

	err = fileutils.Touch(filepath.Join(backupFilePath, "a-file"))
	require.NoError(t, err, "Setup: touching a file in %q", backupFilePath)

	// Make the userutils package to use test locking for the group file
	userslocking.Z_ForTests_OverrideLockingWithCleanup(t)

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent, golden.WithPath("db"))

	// Check the content of the user group file
	userGroupContent, err := os.ReadFile(groupsFilePath)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, string(userGroupContent), golden.WithPath("groups"))
}

func TestMigrationAddLockedColumnToUsersTable(t *testing.T) {
	// Create a database from the testdata
	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddLockedColumnToUsersTable/one_user_and_group_without_locked_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent)
}

func TestMigrationAddProviderIDColumnToUsersTable(t *testing.T) {
	// Create a database from the testdata, which predates the provider_id column.
	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Run the migrations
	m, err := db.New(dbDir)
	require.NoError(t, err)

	// Check the content of the SQLite database. The pre-migration users must be preserved with an
	// empty provider_id and the schema version must be bumped.
	dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	golden.CheckOrUpdate(t, dbContent)
}

func TestMigrationAddProviderUsernameColumnToUsersTable(t *testing.T) {
	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m, err := db.New(dbDir)
	require.NoError(t, err)
	defer m.Close()

	for _, name := range []string{"user1", "user2"} {
		got, err := m.UserByName(name)
		require.NoError(t, err, "pre-migration user should remain available")
		require.Equal(t, name, got.ProviderUsername, "provider username should be backfilled from the existing Unix name")
	}
}

func TestMigrationAddProviderUsernameColumnFromYAML(t *testing.T) {
	dbDir := t.TempDir()
	yamlFile := "TestMigrationAddProviderUsernameColumnFromYAML/users_without_provider_username.db.yaml"
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", yamlFile), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m, err := db.New(dbDir)
	require.NoError(t, err, "migration should backfill provider usernames and create the unique index")

	for _, name := range []string{"user1", "user2"} {
		got, err := m.UserByName(name)
		require.NoError(t, err)
		require.Equal(t, name, got.ProviderUsername, "provider username should be backfilled from the Unix name")
	}

	duplicate := db.UserRow{Name: "user3", UID: 3333, GID: 3333, ProviderUsername: "user1"}
	group := db.GroupRow{Name: duplicate.Name, GID: duplicate.GID, UGID: duplicate.Name}
	err = m.UpdateUserEntry(duplicate, []db.GroupRow{group}, nil)
	require.ErrorContains(t, err, "UNIQUE constraint failed: users.provider_username")

	require.NoError(t, m.Close())

	rawDB, err := sql.Open("sqlite3", filepath.Join(dbDir, consts.DefaultDatabaseFileName))
	require.NoError(t, err)
	defer rawDB.Close()

	var version int
	err = rawDB.QueryRow(`SELECT version FROM schema_version`).Scan(&version)
	require.NoError(t, err)
	require.GreaterOrEqual(t, version, 4, "migration should advance the schema version to at least v4")
}

func TestMigrationAddProviderUsernameColumnIsRetrySafe(t *testing.T) {
	for name, dropIndex := range map[string]bool{
		"existing_index": false,
		"missing_index":  true,
	} {
		t.Run(name, func(t *testing.T) {
			dbDir := t.TempDir()
			m, err := db.New(dbDir)
			require.NoError(t, err)

			// Backfilling user1's empty alias would conflict with user2's alias.
			withAlias := db.UserRow{Name: "user2", UID: 2222, GID: 2222, BrokerID: "broker", ProviderUsername: "user1"}
			withoutAlias := db.UserRow{Name: "user1", UID: 1111, GID: 1111, BrokerID: "broker"}
			users := []db.UserRow{withAlias, withoutAlias}
			for _, u := range users {
				group := db.GroupRow{Name: u.Name, GID: u.GID, UGID: u.Name}
				require.NoError(t, m.UpdateUserEntry(u, []db.GroupRow{group}, nil))
			}
			require.NoError(t, m.Close())

			rawDB, err := sql.Open("sqlite3", filepath.Join(dbDir, consts.DefaultDatabaseFileName))
			require.NoError(t, err)
			if dropIndex {
				_, err = rawDB.Exec(`DROP INDEX idx_user_provider_username`)
				require.NoError(t, err)
			}
			// Simulate an interruption before the schema version was updated.
			_, err = rawDB.Exec(`UPDATE schema_version SET version = 3`)
			require.NoError(t, err)
			require.NoError(t, rawDB.Close())

			m, err = db.New(dbDir)
			require.NoError(t, err, "retrying the migration should succeed")
			defer m.Close()
			for _, u := range users {
				got, err := m.UserByName(u.Name)
				require.NoError(t, err)
				require.Equal(t, u.ProviderUsername, got.ProviderUsername, "retry must preserve existing aliases, including empty aliases")
			}

			duplicate := withoutAlias
			duplicate.ProviderUsername = withAlias.ProviderUsername
			group := db.GroupRow{Name: duplicate.Name, GID: duplicate.GID, UGID: duplicate.Name}
			err = m.UpdateUserEntry(duplicate, []db.GroupRow{group}, nil)
			require.ErrorContains(t, err, "UNIQUE constraint failed: users.provider_username")
		})
	}
}

func TestMigrationEnforceUniqueProviderUsernames(t *testing.T) {
	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create a database without provider usernames")

	m, err := db.New(dbDir)
	require.NoError(t, err, "migration should create a unique provider username index")
	defer m.Close()

	users := []db.UserRow{
		{Name: "unix-user-3", UID: 3333, GID: 3333, ProviderUsername: "shared-provider-name"},
		{Name: "unix-user-4", UID: 4444, GID: 4444, ProviderUsername: "shared-provider-name"},
	}
	for i, user := range users {
		group := db.GroupRow{Name: user.Name, GID: user.GID, UGID: user.Name}
		err := m.UpdateUserEntry(user, []db.GroupRow{group}, nil)
		if i == 0 {
			require.NoError(t, err)
			continue
		}
		require.ErrorContains(t, err, "UNIQUE constraint failed: users.provider_username")
	}
}

func TestProviderUsernameIndexAllowsLegacyInserts(t *testing.T) {
	t.Parallel()

	for _, migrated := range []bool{false, true} {
		name := "fresh"
		if migrated {
			name = "migrated"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			if migrated {
				sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
				err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
				require.NoError(t, err)
			}

			m, err := db.New(dbDir)
			require.NoError(t, err)
			require.NoError(t, m.Close())

			rawDB, err := sql.Open("sqlite3", filepath.Join(dbDir, consts.DefaultDatabaseFileName))
			require.NoError(t, err)
			defer rawDB.Close()

			// Older versions omit provider_username when creating users.
			for i, name := range []string{"legacy-user-1", "legacy-user-2"} {
				_, err := rawDB.Exec(`INSERT INTO users (name, uid, gid) VALUES (?, ?, ?)`, name, 3333+i, 3333+i)
				require.NoError(t, err, "multiple users without provider usernames should be allowed")
			}

			_, err = rawDB.Exec(`INSERT INTO users (name, uid, gid, provider_username)
				VALUES ('named-user', 5555, 5555, 'shared-provider-name')`)
			require.NoError(t, err)
			_, err = rawDB.Exec(`INSERT INTO users (name, uid, gid, provider_username)
				VALUES ('duplicate-user', 6666, 6666, 'shared-provider-name')`)
			require.ErrorContains(t, err, "UNIQUE constraint failed: users.provider_username")

			m, err = db.New(dbDir)
			require.NoError(t, err)
			defer m.Close()
			for _, name := range []string{"legacy-user-1", "legacy-user-2"} {
				got, err := m.UserByName(name)
				require.NoError(t, err)
				require.False(t, got.NameIsLocalOverride, "legacy inserts must not enable the override")
			}
		})
	}
}

func TestMigrationAddProviderIDColumnIsIdempotent(t *testing.T) {
	// Create a database from the testdata, which predates the provider_id column.

	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Run the migrations a first time.
	m, err := db.New(dbDir)
	require.NoError(t, err)
	want, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)
	m.Close()

	// Re-open the database to make sure running the migrations again is a no-op.
	m, err = db.New(dbDir)
	require.NoError(t, err)
	defer m.Close()

	got, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	require.Equal(t, want, got, "Re-running migrations should not change the database")
}

func TestMigrationAddNameIsLocalOverrideColumn(t *testing.T) {
	m := initDB(t, "one_user_with_private_group_and_local_groups")
	dbPath := m.Path()
	require.NoError(t, m.Close())

	rawDB, err := sql.Open("sqlite3", dbPath)
	require.NoError(t, err)
	defer rawDB.Close()

	// Prepare the v4 layout with its existing provider alias.
	_, err = rawDB.Exec(`ALTER TABLE users DROP COLUMN name_is_local_override;
		UPDATE schema_version SET version = 4`)
	require.NoError(t, err)

	migrated, err := db.New(filepath.Dir(dbPath))
	require.NoError(t, err)
	defer migrated.Close()
	u, err := migrated.UserByLoginName("user1@example.com")
	require.NoError(t, err)
	require.Equal(t, "user1", u.Name)
	require.False(t, u.NameIsLocalOverride)
	require.NoError(t, migrated.SetUserName(u.Name, "renamed", true, true))
	beforeRetry, err := db.Z_ForTests_DumpNormalizedYAML(migrated)
	require.NoError(t, err)
	require.NoError(t, migrated.Close())

	// The schema change can commit before the version is written.
	_, err = rawDB.Exec(`UPDATE schema_version SET version = 4`)
	require.NoError(t, err)
	retried, err := db.New(filepath.Dir(dbPath))
	require.NoError(t, err)
	defer retried.Close()
	afterRetry, err := db.Z_ForTests_DumpNormalizedYAML(retried)
	require.NoError(t, err)
	require.Equal(t, beforeRetry, afterRetry)
}

func TestUserByLoginName(t *testing.T) {
	t.Parallel()

	m, err := db.New(t.TempDir())
	require.NoError(t, err)
	defer m.Close()

	group := db.GroupRow{Name: "unix-user", GID: 1111, UGID: "unix-user"}
	require.NoError(t, m.UpdateUserEntry(db.UserRow{
		Name:             "unix-user",
		UID:              1111,
		GID:              1111,
		ProviderUsername: "provider-user@example.com",
	}, []db.GroupRow{group}, nil))

	got, err := m.UserByLoginName("provider-user@example.com")
	require.NoError(t, err)
	require.Equal(t, "unix-user", got.Name, "provider alias lookup must return the canonical Unix record")
	require.Equal(t, "provider-user@example.com", got.ProviderUsername)

	_, err = m.UserByName("provider-user@example.com")
	require.Error(t, err, "UserByName must continue to be an exact Unix-name lookup")

	otherGroup := db.GroupRow{Name: "provider-user@example.com", GID: 2222, UGID: "provider-user@example.com"}
	require.NoError(t, m.UpdateUserEntry(db.UserRow{
		Name:             "provider-user@example.com",
		UID:              2222,
		GID:              2222,
		ProviderUsername: "other-provider-user@example.com",
	}, []db.GroupRow{otherGroup}, nil))

	got, err = m.UserByLoginName("provider-user@example.com")
	require.NoError(t, err, "an exact Unix-name match must take precedence over a provider username")
	require.Equal(t, uint32(2222), got.UID)

	got, err = m.UserByNameOrProviderUsername("provider-user@example.com")
	require.NoError(t, err)
	require.Equal(t, uint32(2222), got.UID, "internal identity resolution must also prefer exact names")
}

func TestEmptyProviderIdentitiesDoNotMatchUsers(t *testing.T) {
	t.Parallel()

	m, err := db.New(t.TempDir())
	require.NoError(t, err)
	defer m.Close()

	for i, identity := range []struct {
		brokerID   string
		providerID string
	}{
		{"", ""},
		{"broker", ""},
		{"", "provider"},
	} {
		uid := uint32(1111 + i)
		name := "user-" + identity.brokerID + identity.providerID
		require.NoError(t, m.UpdateUserEntry(db.UserRow{
			Name:       name,
			UID:        uid,
			GID:        uid,
			BrokerID:   identity.brokerID,
			ProviderID: identity.providerID,
		}, []db.GroupRow{{Name: name, GID: uid, UGID: name}}, nil))

		_, err = m.UserByProviderID(identity.brokerID, identity.providerID)
		require.ErrorIs(t, err, db.NoDataFoundError{})
	}

	_, err = m.UserByLoginName("")
	require.ErrorIs(t, err, db.NoDataFoundError{})
	conflict, err := m.UserLoginNameConflict("", 9999)
	require.NoError(t, err)
	require.Empty(t, conflict)
}

// TestProviderIDUniquenessEnforcedAfterMigration ensures that the partial unique index created by
// the provider_id migration is actually active for rows inserted after the migration: it enforces
// uniqueness on (broker_id, provider_id) when both are non-empty, while still allowing multiple
// users with an empty provider_id (i.e. pre-migration users and users authenticated via v2 brokers).
func TestProviderIDUniquenessEnforcedAfterMigration(t *testing.T) {
	// Create a database from the testdata, which predates the provider_id column and contains two
	// pre-migration users that share the same broker_id and have an empty provider_id.
	dbDir := t.TempDir()
	sqlDump := "TestMigrationAddProviderIDColumnToUsersTable/two_users_without_provider_id_column.sql"
	err := db.Z_ForTests_CreateDBFromDump(filepath.Join("testdata", sqlDump), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	// Run the migrations, which creates the partial unique index.
	m, err := db.New(dbDir)
	require.NoError(t, err)
	defer m.Close()

	const brokerID = "broker-id"
	group := db.GroupRow{Name: "group3", GID: 33333, UGID: "33333333"}

	newUser := func(name string, uid uint32, providerID string) db.UserRow {
		return db.UserRow{
			Name:       name,
			UID:        uid,
			GID:        group.GID,
			Dir:        "/home/" + name,
			Shell:      "/bin/bash",
			BrokerID:   brokerID,
			ProviderID: providerID,
		}
	}

	// The pre-migration users (empty provider_id, same broker_id) must have survived the migration.
	_, err = m.UserByName("user1")
	require.NoError(t, err, "Pre-migration user1 should still exist after migration")
	_, err = m.UserByName("user2")
	require.NoError(t, err, "Pre-migration user2 should still exist after migration")

	// Inserting a user with a non-empty provider_id works.
	err = m.UpdateUserEntry(newUser("user3", 3333, "provider-1"), []db.GroupRow{group}, nil)
	require.NoError(t, err, "Inserting a user with a non-empty provider ID should succeed")

	// Inserting a different user that reuses the same (broker_id, provider_id) must be rejected by
	// the partial unique index created during the migration.
	err = m.UpdateUserEntry(newUser("user4", 4444, "provider-1"), []db.GroupRow{group}, nil)
	require.Error(t, err, "Inserting a user with a duplicate broker-scoped provider ID should fail")

	// Inserting users with an empty provider_id is still allowed, even when they share the same
	// broker_id (this is what keeps pre-migration and v2-broker users working).
	err = m.UpdateUserEntry(newUser("user5", 5555, ""), []db.GroupRow{group}, nil)
	require.NoError(t, err, "Inserting a user with an empty provider ID should succeed")
	err = m.UpdateUserEntry(newUser("user6", 6666, ""), []db.GroupRow{group}, nil)
	require.NoError(t, err, "Inserting another user with an empty provider ID should succeed")

	// The same provider_id under a different broker_id must be allowed.
	otherBrokerUser := newUser("user7", 7777, "provider-1")
	otherBrokerUser.BrokerID = "other-broker-id"
	err = m.UpdateUserEntry(otherBrokerUser, []db.GroupRow{group}, nil)
	require.NoError(t, err, "Reusing a provider ID under a different broker should succeed")

	// Check the resulting database: the duplicate user (user4) must not have been persisted, while
	// all the allowed users must be present.
	got, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err, "Created database should be valid yaml content")

	golden.CheckOrUpdate(t, got)
}

func TestUpdateUserEntry(t *testing.T) {
	t.Parallel()

	userCases := map[string]db.UserRow{
		"user1": {
			Name:  "user1",
			UID:   1111,
			Gecos: "User1 gecos\nOn multiple lines",
			Dir:   "/home/user1",
			Shell: "/bin/bash",
		},
		"user1-new-attributes": {
			Name:  "user1",
			UID:   1111,
			Gecos: "New user1 gecos",
			Dir:   "/home/user1",
			Shell: "/bin/dash",
		},
		"user1-new-name": {
			Name:  "newuser1",
			UID:   1111,
			Gecos: "User1 gecos\nOn multiple lines",
			Dir:   "/home/user1",
			Shell: "/bin/bash",
		},
		"user1-new-homedir": {
			Name:  "user1",
			UID:   1111,
			Gecos: "User1 gecos\nOn multiple lines",
			Dir:   "/new/home/user1",
			Shell: "/bin/bash",
		},
		"user1-new-shell": {
			Name:  "user1",
			UID:   1111,
			Gecos: "User1 gecos\nOn multiple lines",
			Dir:   "/new/home/user1",
			Shell: "/new/shell",
		},
		"user1-without-gecos": {
			Name:  "user1",
			UID:   1111,
			Dir:   "/home/user1",
			Shell: "/bin/bash",
		},
		"user3": {
			Name:  "user3",
			UID:   3333,
			Gecos: "User3 gecos",
			Dir:   "/home/user3",
			Shell: "/bin/zsh",
		},
	}
	groupCases := map[string]db.GroupRow{
		"group1":                        {"group1", 11111, "12345678"},
		"group1-different-gid":          {"group1", 99999, "12345678"},
		"group1-different-ugid":         {"group1", 11111, "99999999"},
		"group1-different-gid-and-ugid": {"group1", 99999, "99999999"},
		"new-group-same-gid":            {"new-group-same-gid", 11111, "99999999"},
		"new-group-same-ugid":           {"new-group-same-ugid", 99999, "12345678"},
		"new-group-same-gid-and-ugid":   {"new-group-same-gid", 11111, "12345678"},
		"group2":                        {"group2", 22222, "56781234"},
		"group3":                        {"group3", 33333, "34567812"},
	}

	tests := map[string]struct {
		userCase    string
		groupCases  []string
		localGroups []string
		dbFile      string

		wantErr bool
	}{
		// New user
		"Insert_new_user": {},
		"Insert_new_user_without_optional_gecos_field": {userCase: "user1-without-gecos"},

		// User and Group updates
		"Update_user_by_changing_attributes":                      {userCase: "user1-new-attributes", dbFile: "one_user_and_group"},
		"Update_user_does_not_change_homedir_if_it_exists":        {userCase: "user1-new-homedir", dbFile: "one_user_and_group"},
		"Update_user_does_not_change_shell_if_it_exists":          {userCase: "user1-new-shell", dbFile: "one_user_and_group"},
		"Update_user_by_removing_optional_gecos_field_if_not_set": {userCase: "user1-without-gecos", dbFile: "one_user_and_group"},

		// Group updates
		"Update_user_by_adding_a_new_group":         {groupCases: []string{"group1", "group2"}, dbFile: "one_user_and_group"},
		"Update_user_by_adding_a_new_default_group": {groupCases: []string{"group2", "group1"}, dbFile: "one_user_and_group"},
		"Update_user_by_renaming_a_group":           {groupCases: []string{"new-group-same-gid-and-ugid"}, dbFile: "one_user_and_group"},
		"Remove_group_from_user":                    {groupCases: []string{"group2"}, dbFile: "one_user_and_group"},
		"Update_user_by_adding_a_new_local_group":   {localGroups: []string{"localgroup1"}, dbFile: "one_user_and_group"},

		// Multi users handling
		"Update_only_user_even_if_we_have_multiple_of_them":     {dbFile: "multiple_users_and_groups"},
		"Add_user_to_group_from_another_user":                   {groupCases: []string{"group1", "group2"}, dbFile: "multiple_users_and_groups"},
		"Remove_user_from_a_group_still_part_from_another_user": {userCase: "user3", groupCases: []string{"group3"}, dbFile: "multiple_users_and_groups"},

		// Renaming errors
		"Error_when_user_has_conflicting_uid": {userCase: "user1-new-name", dbFile: "one_user_and_group", wantErr: true},

		// Error cases
		"Error_when_new_group_has_conflicting_gid":                  {groupCases: []string{"new-group-same-gid"}, dbFile: "one_user_and_group", wantErr: true},
		"Error_when_new_group_has_conflicting_ugid":                 {groupCases: []string{"new-group-same-ugid"}, dbFile: "one_user_and_group", wantErr: true},
		"Error_when_group_has_same_name_and_ugid_but_different_gid": {groupCases: []string{"group1-different-gid"}, dbFile: "one_user_and_group", wantErr: true},
		"Error_when_group_has_same_name_and_gid_but_different_ugid": {groupCases: []string{"group1-different-ugid"}, dbFile: "one_user_and_group", wantErr: true},
		"Error_when_group_has_same_name_but_different_gid_and_ugid": {groupCases: []string{"group1-different-gid-and-ugid"}, dbFile: "one_user_and_group", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			if tc.userCase == "" {
				tc.userCase = "user1"
			}
			if tc.groupCases == nil {
				tc.groupCases = []string{"group1"}
			}

			user := userCases[tc.userCase]
			var groups []db.GroupRow
			for _, g := range tc.groupCases {
				groups = append(groups, groupCases[g])
			}
			user.GID = groups[0].GID

			err := c.UpdateUserEntry(user, groups, tc.localGroups)
			if err != nil {
				log.Errorf(context.Background(), "UpdateUserEntry error: %v", err)
			}
			if tc.wantErr {
				require.Error(t, err, "UpdateFromUserInfo should return an error but didn't")
				return
			}
			require.NoError(t, err)

			got, err := db.Z_ForTests_DumpNormalizedYAML(c)
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)
		})
	}
}

func TestUserByID(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_existing_user": {dbFile: "one_user_and_group"},

		"Error_on_missing_user": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.UserByID(1111)
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestUserByName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErrType error
		wantErr     bool
	}{
		"Get_existing_user": {dbFile: "one_user_and_group"},

		"Error_on_missing_user": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.UserByName("user1")
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestAllUsers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr bool
	}{
		"Get_one_user":       {dbFile: "one_user_and_group"},
		"Get_multiple_users": {dbFile: "multiple_users_and_groups"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.AllUsers()
			requireGetAssertions(t, got, tc.wantErr, nil, err)
		})
	}
}

func TestGroupByID(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_existing_group": {dbFile: "one_user_and_group"},

		"Error_on_missing_group": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.GroupByID(11111)
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestGroupWithMembersByID(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_existing_group": {dbFile: "one_user_and_group"},

		"Error_on_missing_group": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.GroupWithMembersByID(11111)
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestGroupByName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_existing_group": {dbFile: "one_user_and_group"},

		"Error_on_missing_group": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.GroupByName("group1")
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestGroupWithMembersByName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_existing_group": {dbFile: "one_user_and_group"},

		"Error_on_missing_group": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.GroupWithMembersByName("group1")
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestUserGroups(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_groups_of_existing_user": {dbFile: "one_user_and_group"},

		"Error_on_missing_user": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.UserGroups(1111)
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestAllGroupsWithMembers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Get_one_group":       {dbFile: "one_user_and_group"},
		"Get_multiple_groups": {dbFile: "multiple_users_and_groups"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			got, err := c.AllGroupsWithMembers()
			requireGetAssertions(t, got, tc.wantErr, tc.wantErrType, err)
		})
	}
}

func TestUpdateLockedFieldForUser(t *testing.T) {
	t.Parallel()

	c := initDB(t, "one_user_and_group")

	// Update broker for existent user
	err := c.UpdateLockedFieldForUser("user1", true)
	require.NoError(t, err, "UpdateLockedFieldForUser for an existent user should not return an error")

	// Error when updating broker for nonexistent user
	err = c.UpdateLockedFieldForUser("nonexistent", false)
	require.Error(t, err, "UpdateLockedFieldForUser for a nonexistent user should return an error")
}

func TestSetUserID(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		nonExistentUser bool
		uidAlreadyInUse bool
		uidAlreadySet   bool

		wantErr         bool
		wantErrType     error
		wantUnchangedDB bool
	}{
		"Set_user_id_for_existing_user": {},
		"No_op_if_uid_is_already_set":   {uidAlreadySet: true, wantUnchangedDB: true},

		"Error_on_nonexistent_user":   {nonExistentUser: true, wantErrType: db.NoDataFoundError{}},
		"Error_if_uid_already_in_use": {uidAlreadyInUse: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := initDB(t, "multiple_users_and_groups")

			username := "user1"
			if tc.nonExistentUser {
				username = "nonexistent"
			}

			var newUID uint32 = 1234
			if tc.uidAlreadyInUse {
				newUID = 2222
			}
			if tc.uidAlreadySet {
				newUID = 1111
			}

			var oldDBContent string
			var err error
			if tc.wantUnchangedDB {
				oldDBContent, err = db.Z_ForTests_DumpNormalizedYAML(m)
				require.NoError(t, err)
			}

			err = m.SetUserID(username, newUID)
			log.Infof(context.Background(), "SetUserID error: %v", err)

			if tc.wantErrType != nil {
				require.ErrorIs(t, err, tc.wantErrType, "SetUserID should return expected error")
				return
			}
			if tc.wantErr {
				require.Error(t, err, "SetUserID should return an error but didn't")
				return
			}
			require.NoError(t, err, "SetUserID should not return an error on existing user")

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
			require.NoError(t, err)

			if tc.wantUnchangedDB {
				require.Equal(t, oldDBContent, dbContent, "SetUserID should not change the database content")
				return
			}

			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestSetGroupID(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		nonExistentGroup bool
		gidAlreadyInUse  bool
		gidAlreadySet    bool

		wantErr         bool
		wantErrType     error
		wantUnchangedDB bool
	}{
		"Set_group_id_for_existing_group": {},
		"No_op_if_gid_is_already_set":     {gidAlreadySet: true, wantUnchangedDB: true},

		"Error_on_nonexistent_group":  {nonExistentGroup: true, wantErrType: db.NoDataFoundError{}},
		"Error_if_gid_already_in_use": {gidAlreadyInUse: true, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := initDB(t, "multiple_users_and_groups")

			groupName := "group1"
			if tc.nonExistentGroup {
				groupName = "nonexistent"
			}

			var newGID uint32 = 12345
			if tc.gidAlreadyInUse {
				newGID = 22222 // gid used by group2 in test data
			}
			if tc.gidAlreadySet {
				newGID = 11111 // current gid of group1 in test data
			}

			var oldDBContent string
			var err error
			if tc.wantUnchangedDB {
				oldDBContent, err = db.Z_ForTests_DumpNormalizedYAML(m)
				require.NoError(t, err)
			}

			users, err := m.SetGroupID(groupName, newGID)
			log.Infof(context.Background(), "SetGroupID error: %v", err)

			if tc.wantErrType != nil {
				require.ErrorIs(t, err, tc.wantErrType, "SetGroupID should return expected error")
				return
			}
			if tc.wantErr {
				require.Error(t, err, "SetGroupID should return an error but didn't")
				return
			}
			require.NoError(t, err, "SetGroupID should not return an error on existing group")

			// Check the returned users list
			if tc.gidAlreadySet {
				require.Nil(t, users, "SetGroupID should return nil users list if gid was already set")
			} else {
				require.Len(t, users, 1, "SetGroupID should return a non-empty users list")
			}

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
			require.NoError(t, err)

			if tc.wantUnchangedDB {
				require.Equal(t, oldDBContent, dbContent, "SetGroupID should not change the database content")
				return
			}

			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestSetShell(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		nonExistentUser bool

		wantErr bool
	}{
		"Update_existing_user_shell": {},

		"Error_on_nonexistent_user": {nonExistentUser: true, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := initDB(t, "one_user_and_group")

			username := "user1"
			if tc.nonExistentUser {
				username = "nonexistent"
			}

			err := m.SetShell(username, "/bin/new-shell")
			if tc.wantErr {
				require.Error(t, err, "SetShell should return an error for case %q", name)
				return
			}
			require.NoError(t, err, "SetShell should not return an error for case %q", name)

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
			require.NoError(t, err)

			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestSetHomeDir(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		nonExistentUser bool
		closeDB         bool

		wantErr bool
	}{
		"Update_existing_user_home_dir": {},

		"Error_on_nonexistent_user": {nonExistentUser: true, wantErr: true},
		"Error_when_db_is_closed":   {closeDB: true, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := initDB(t, "one_user_and_group")

			username := "user1"
			if tc.nonExistentUser {
				username = "nonexistent"
			}

			if tc.closeDB {
				require.NoError(t, m.Close(), "Setup: could not close database")
			}

			err := m.SetHomeDir(username, "/home/new-home")
			if tc.wantErr {
				require.Error(t, err, "SetHomeDir should return an error for case %q", name)
				return
			}
			require.NoError(t, err, "SetHomeDir should not return an error for case %q", name)

			dbContent, err := db.Z_ForTests_DumpNormalizedYAML(m)
			require.NoError(t, err)

			golden.CheckOrUpdate(t, dbContent)
		})
	}
}

func TestSetUserName(t *testing.T) {
	t.Parallel()

	m := initDB(t, "one_user_with_private_group_and_local_groups")
	oldUser, err := m.UserByName("user1")
	require.NoError(t, err)
	oldGroup, err := m.GroupWithMembersByName(oldUser.ProviderUsername)
	require.NoError(t, err)

	before, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	require.NoError(t, m.SetUserName(oldUser.Name, "renamed", true, true))

	got, err := m.UserByLoginName("renamed")
	require.NoError(t, err)
	want := oldUser
	want.Name = "renamed"
	want.NameIsLocalOverride = true
	require.Equal(t, want, got, "renaming must leave provider identity, IDs and home untouched")

	_, err = m.UserByLoginName(oldUser.ProviderUsername)
	require.ErrorIs(t, err, db.NoDataFoundError{})
	got, err = m.UserByNameOrProviderUsername(oldUser.ProviderUsername)
	require.NoError(t, err)
	require.Equal(t, want, got, "the hidden alias must still identify the account internally")
	_, err = m.GroupByLoginName(oldUser.ProviderUsername)
	require.ErrorIs(t, err, db.NoDataFoundError{})
	_, err = m.GroupWithMembersByName(oldUser.ProviderUsername)
	require.ErrorIs(t, err, db.NoDataFoundError{})

	group, err := m.GroupWithMembersByName("renamed")
	require.NoError(t, err)
	require.Equal(t, db.NewGroupRow("renamed", oldGroup.GID, "renamed"), group.GroupRow)
	require.Equal(t, []string{"renamed"}, group.Users)
	localGroups, err := m.UserLocalGroups(got.UID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"localgroup1", "localgroup2"}, localGroups)

	require.NoError(t, m.SetUserName("renamed", oldUser.Name, oldUser.NameIsLocalOverride, true))
	rolledBack, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)
	require.Equal(t, before, rolledBack, "undoing a rename must restore the original name, group and override flag")

	// Updating an account after a broker login cannot clear its local override.
	require.NoError(t, m.SetUserName(oldUser.Name, "renamed", true, true))
	updated := db.NewUserRow(want.Name, want.UID, want.GID, "New gecos", want.Dir, want.Shell, want.BrokerID, want.ProviderID, "")
	require.NoError(t, m.UpdateUserEntry(updated, []db.GroupRow{group.GroupRow}, localGroups))
	got, err = m.UserByProviderID(want.BrokerID, want.ProviderID)
	require.NoError(t, err)
	want.Gecos = updated.Gecos
	require.Equal(t, want, got)
}

func TestSetUserNameKeepsNonPrivatePrimaryGroups(t *testing.T) {
	t.Parallel()

	m := initDB(t, "one_user_with_private_group_and_local_groups")

	// A same-name primary group with a different UGID is not a private group.
	_, err := m.GroupByLoginName("user2@example.com")
	require.ErrorIs(t, err, db.NoDataFoundError{})
	group, err := m.GroupWithMembersByName("user2")
	require.NoError(t, err)
	require.NoError(t, m.SetUserName("user2", "renamed", true, false))
	got, err := m.GroupWithMembersByName("user2")
	require.NoError(t, err)
	require.Equal(t, group.GroupRow, got.GroupRow)
	require.Equal(t, []string{"renamed"}, got.Users)

	// A missing primary group row does not stop the rename.
	require.NoError(t, m.SetUserName("user3", "no-private-group", true, false))
	_, err = m.UserByName("no-private-group")
	require.NoError(t, err)
}

func TestSetUserNameConflictsLeaveDatabaseUnchanged(t *testing.T) {
	t.Parallel()

	m := initDB(t, "one_user_with_private_group_and_local_groups")
	require.NoError(t, m.SetUserName("user2", "other-user", true, false))
	before, err := db.Z_ForTests_DumpNormalizedYAML(m)
	require.NoError(t, err)

	_, err = m.UserByLoginName("user2@example.com")
	require.ErrorIs(t, err, db.NoDataFoundError{}, "only the internal lookup can see this alias")

	for _, tc := range []struct {
		name string
		err  string
	}{
		{"other-user", `username "other-user" already in use`},
		{"user2@example.com", `username "user2@example.com" already in use`},
		{"sharedgroup", `group "sharedgroup" already in use`},
		{"sharedgroup-id", `group "sharedgroup-id" already in use`},
	} {
		require.ErrorContains(t, m.SetUserName("user1", tc.name, true, true), tc.err, "rename to %q", tc.name)
		after, err := db.Z_ForTests_DumpNormalizedYAML(m)
		require.NoError(t, err)
		require.Equal(t, before, after, "rename to %q", tc.name)
	}
	require.ErrorIs(t, m.SetUserName("missing", "new-name", true, true), db.NoDataFoundError{})
}

func TestSetUserNameRollsBackIfLegacyGroupUGIDChanges(t *testing.T) {
	t.Parallel()

	dbDir := t.TempDir()
	dump := filepath.Join("testdata", "TestLoadSchemaV2WithIntUGID", "one_user_and_group_v2.sql")
	require.NoError(t, db.Z_ForTests_CreateDBFromDump(dump, dbDir))
	m, err := db.New(dbDir)
	require.NoError(t, err)
	defer m.Close()

	u := db.NewUserRow("private", 2222, 22222, "", "", "", "", "", "private")
	g := db.NewGroupRow(u.Name, u.GID, u.Name)
	require.NoError(t, m.UpdateUserEntry(u, []db.GroupRow{g}, nil))

	require.ErrorContains(t, m.SetUserName(u.Name, "0001", true, true), "cannot be stored as a private group")
	gotUser, err := m.UserByName(u.Name)

	require.NoError(t, err)
	require.Equal(t, u, gotUser)
	gotGroup, err := m.GroupByID(g.GID)
	require.NoError(t, err)
	require.Equal(t, g, gotGroup)
}

func TestRemoveDb(t *testing.T) {
	t.Parallel()

	c := initDB(t, "multiple_users_and_groups")
	dbDir := filepath.Dir(c.Path())

	// First call should return with no error.
	require.NoError(t, db.RemoveDB(dbDir), "RemoveDB should not return an error on the first call")
	require.NoFileExists(t, dbDir, "RemoveDB should remove the database file")

	// Second call should return ErrNotExist as the database file was already removed.
	require.ErrorIs(t, db.RemoveDB(dbDir), fs.ErrNotExist, "RemoveDB should return os.ErrNotExist on the second call")
}

func TestDeleteUser(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Deleting_last_user_from_a_group_keeps_the_group_record":  {dbFile: "one_user_and_group"},
		"Deleting_existing_user_keeps_other_group_members_intact": {dbFile: "multiple_users_and_groups"},

		"Error_on_missing_user": {wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			err := c.DeleteUser(1111)
			log.Debugf(context.Background(), "DeleteUser error: %v", err)
			if tc.wantErr {
				require.Error(t, err, "DeleteUser should return an error but didn't")
				return
			}
			if tc.wantErrType != nil {
				require.ErrorIs(t, err, tc.wantErrType, "DeleteUser should return expected error")
				return
			}
			require.NoError(t, err)

			got, err := db.Z_ForTests_DumpNormalizedYAML(c)
			require.NoError(t, err)
			golden.CheckOrUpdate(t, got)
		})
	}
}

func TestDeleteGroup(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string
		gid    uint32

		wantErr     bool
		wantErrType error
	}{
		"Deleting_sole_group_of_a_user_removes_group_and_memberships_but_keeps_user": {dbFile: "one_user_and_group", gid: 11111},
		"Deleting_shared_group_removes_only_that_group_and_its_memberships":          {dbFile: "multiple_users_and_groups", gid: 99999},

		"Error_on_nonexistent_group": {gid: 11111, wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := initDB(t, tc.dbFile)

			err := c.DeleteGroup(tc.gid)
			log.Debugf(context.Background(), "DeleteGroup error: %v", err)
			if tc.wantErr {
				require.Error(t, err, "DeleteGroup should return an error but didn't")
				return
			}
			if tc.wantErrType != nil {
				require.ErrorIs(t, err, tc.wantErrType, "DeleteGroup should return expected error")
				return
			}
			require.NoError(t, err)

			got, err := db.Z_ForTests_DumpNormalizedYAML(c)
			require.NoError(t, err)
			golden.CheckOrUpdate(t, got)
		})
	}
}

// TestBackwardCompatibilityAndMigrations covers loading legacy schemas (e.g., v2 with INT ugid)
// and migrating older schemas (e.g., v1 without 'locked' column) to the latest schema.
func TestBackwardCompatibilityAndMigrations(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dump string
	}{
		"SchemaV2_IntUGID":        {dump: filepath.Join("testdata", "TestLoadSchemaV2WithIntUGID", "one_user_and_group_v2.sql")},
		"SchemaV1_NoLockedColumn": {dump: filepath.Join("testdata", "TestMigrationAddLockedColumnToUsersTable", "one_user_and_group_without_locked_column.sql")},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tempDir := t.TempDir()

			err := db.Z_ForTests_CreateDBFromDump(tc.dump, tempDir)
			require.NoError(t, err, "Setup: could not create database from dump")

			// Open using current manager, it'll trigger a migration depending on schema_version.
			m, err := db.New(tempDir)
			require.NoError(t, err, "Setup: could not open manager for database")
			t.Cleanup(func() { _ = m.Close() })

			// Validate user can be read and that locked is false (either set or default).
			u, err := m.UserByID(1111)
			require.NoError(t, err, "Should read user from DB")
			require.Equal(t, "user1", u.Name)
			require.EqualValues(t, 11111, u.GID)
			require.False(t, u.Locked, "locked should be false in both old and migrated schemas")

			// Validate group and members. ugid should read as string regardless of underlying type.
			g, err := m.GroupWithMembersByID(11111)
			require.NoError(t, err, "Should read group from DB")
			require.Equal(t, "group1", g.Name)
			require.Equal(t, "12345678", g.UGID)
			require.Len(t, g.Users, 1)
			require.Equal(t, "user1", g.Users[0])

			// Also ensure lookup by UGID works with string input.
			gByUGID, err := m.GroupByUGID("12345678")
			require.NoError(t, err)
			require.EqualValues(t, 11111, gByUGID.GID)
		})
	}
}

// initDB returns a new database ready to be used alongside its database directory.
func initDB(t *testing.T, dbFile string) *db.Manager {
	t.Helper()

	dbDir, err := os.MkdirTemp("", "authd-db-test-*")
	require.NoError(t, err)

	if os.Getenv("SKIP_TEST_CLEANUP") == "" {
		t.Cleanup(func() {
			err := os.RemoveAll(dbDir)
			require.NoError(t, err, "Cleanup: could not remove temporary database directory")
		})
	}

	if dbFile != "" {
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", dbFile+".db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")
	}

	m, err := db.New(dbDir)
	require.NoError(t, err)
	t.Cleanup(func() { m.Close() })

	return m
}

func requireGetAssertions[E any](t *testing.T, got E, wantErr bool, wantErrType, err error) {
	t.Helper()

	if wantErrType != nil {
		require.ErrorIs(t, err, wantErrType, "Get should return expected error")
		return
	}
	if wantErr {
		require.Error(t, err, "Get should return an error")
		return
	}
	require.NoError(t, err)

	golden.CheckOrUpdateYAML(t, got)
}

func TestMain(m *testing.M) {
	log.SetLevel(log.DebugLevel)

	m.Run()
}
