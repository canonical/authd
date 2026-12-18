package users_test

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canonical/authd/internal/consts"
	"github.com/canonical/authd/internal/systemd"
	"github.com/canonical/authd/internal/testutils"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/internal/users"
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/localentries"
	localgroupstestutils "github.com/canonical/authd/internal/users/localentries/testutils"
	userslocking "github.com/canonical/authd/internal/users/locking"
	"github.com/canonical/authd/internal/users/proc"
	"github.com/canonical/authd/internal/users/tempentries"
	userstestutils "github.com/canonical/authd/internal/users/testutils"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestNewManager(t *testing.T) {
	tests := map[string]struct {
		dbFile          string
		corruptedDbFile bool
		uidMin          uint32
		uidMax          uint32
		gidMin          uint32
		gidMax          uint32

		wantErr bool
	}{
		"Successfully_create_manager_with_default_config":                           {},
		"Successfully_create_manager_with_custom_config":                            {uidMin: 10000, uidMax: 20000, gidMin: 10000, gidMax: 20000},
		"Successfully_create_manager_with_UID_range_next_to_systemd_dynamic_users":  {uidMin: users.SystemdDynamicUIDMax + 1, uidMax: users.SystemdDynamicUIDMax + 10000},
		"Successfully_create_manager_with_GID_range_next_to_systemd_dynamic_groups": {gidMin: users.SystemdDynamicUIDMin - 1000, gidMax: users.SystemdDynamicUIDMin - 1},

		"Warns_creating_manager_with_partially_invalid_UID_ranges": {uidMin: 1, uidMax: 20000},
		"Warns_creating_manager_with_partially_invalid_GID_ranges": {gidMin: 1, gidMax: 20000},

		// Corrupted databases
		"Error_when_database_is_corrupted": {corruptedDbFile: true, wantErr: true},
		"Error_if_dbDir_does_not_exist":    {dbFile: "-", wantErr: true},

		// Invalid UIDs/GIDs ranges
		"Error_if_UID_MIN_is_equal_to_UID_MAX":                    {uidMin: 1000, uidMax: 1000, wantErr: true},
		"Error_if_GID_MIN_is_equal_to_GID_MAX":                    {gidMin: 1000, gidMax: 1000, wantErr: true},
		"Error_if_UID_range_is_too_small":                         {uidMin: 1000, uidMax: 2000, wantErr: true},
		"Error_if_UID_range_overlaps_with_systemd_dynamic_users":  {uidMin: users.SystemdDynamicUIDMin, uidMax: users.SystemdDynamicUIDMax, wantErr: true},
		"Error_if_GID_range_overlaps_with_systemd_dynamic_groups": {gidMin: users.SystemdDynamicUIDMin, gidMax: users.SystemdDynamicUIDMax, wantErr: true},
		"Error_if_UID_range_is_larger_than_max_signed_int32":      {uidMin: 0, uidMax: math.MaxInt32 + 1, wantErr: true},
		"Error_if_GID_range_is_larger_than_max_signed_int32":      {gidMin: 0, gidMax: math.MaxInt32 + 1, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			destGroupFile := localgroupstestutils.SetupGroupMock(t,
				filepath.Join("testdata", "groups", "users_in_groups.group"))

			dbDir := t.TempDir()
			if tc.dbFile == "" {
				tc.dbFile = "multiple_users_and_groups"
			}
			if tc.dbFile == "-" {
				err := os.RemoveAll(dbDir)
				require.NoError(t, err, "Setup: could not remove temporary db directory")
			} else if tc.dbFile != "" {
				err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}
			if tc.corruptedDbFile {
				err := os.WriteFile(filepath.Join(dbDir, consts.DefaultDatabaseFileName), []byte("Corrupted db"), 0600)
				require.NoError(t, err, "Setup: Can't update the file with invalid db content")
			}

			config := users.DefaultConfig
			if tc.uidMin != 0 {
				config.UIDMin = tc.uidMin
			}
			if tc.uidMax != 0 {
				config.UIDMax = tc.uidMax
			}
			if tc.gidMin != 0 {
				config.GIDMin = tc.gidMin
			}
			if tc.gidMax != 0 {
				config.GIDMax = tc.gidMax
			}

			m, err := users.NewManager(config, dbDir,
				users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
			if tc.wantErr {
				t.Logf("Manager creation exited with %v", err)
				require.Error(t, err, "NewManager should return an error, but did not")
				return
			}
			require.NoError(t, err, "NewManager should not return an error, but did")
			t.Cleanup(func() { _ = m.Stop() })

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)

			idGenerator := m.RealIDGenerator()

			require.Equal(t, int(config.UIDMin), int(idGenerator.UIDMin),
				"ID generator UIDMin has not the expected value")
			require.Equal(t, int(config.UIDMax), int(idGenerator.UIDMax),
				"ID generator UIDMax has not the expected value")
			require.Equal(t, int(config.GIDMin), int(idGenerator.GIDMin),
				"ID generator GIDMin has not the expected value")
			require.Equal(t, int(config.GIDMax), int(idGenerator.GIDMax),
				"ID generator GIDMax has not the expected value")

			localgroupstestutils.RequireGroupFile(t, destGroupFile, golden.Path(t))
		})
	}
}

func TestStop(t *testing.T) {
	dbDir := t.TempDir()
	m := newManagerForTests(t, dbDir)
	require.NoError(t, m.Stop(), "Stop should not return an error, but did")

	// Should fail, because the db is closed
	_, err := userstestutils.DBManager(m).AllUsers()

	require.Error(t, err, "AllUsers should return an error, but did not")
}

func TestPreAuthIdentityAcrossRestart(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	dbDir := t.TempDir()
	m := newManagerForTests(t, dbDir)
	first, _ := preAuthOwner(t)
	second, _ := preAuthOwner(t)
	aliceUID, err := m.RegisterUserPreAuth("alice@example.com", first)
	require.NoError(t, err)
	overlapUID, err := m.RegisterUserPreAuth("alice@example.com", second)
	require.NoError(t, err)
	require.Equal(t, aliceUID, overlapUID)
	aliceTemporaryGroup, err := m.GroupByID(aliceUID)
	require.NoError(t, err)
	require.NoError(t, m.Stop())

	m = newManagerForTests(t, dbDir)
	bobUID, err := m.RegisterUserPreAuth("bob@example.com")
	require.NoError(t, err)
	require.NotEqual(t, aliceUID, bobUID, "a live SSH connection still holds Alice's UID and GID")
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "bob@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
		Groups: []types.GroupInfo{{Name: "shared@example.com", UGID: "shared"}},
	}))
	shared, err := m.GroupByName("shared@example.com")
	require.NoError(t, err)
	require.NotEqual(t, aliceUID, shared.GID, "Alice's primary GID must not be assigned to another group")
	require.NoError(t, m.Stop())

	m = newManagerForTests(t, dbDir)
	t.Cleanup(func() { require.NoError(t, m.Stop()) })
	retryUID, err := m.RegisterUserPreAuth("alice@example.com", first)
	require.NoError(t, err)
	require.Equal(t, aliceUID, retryUID)
	restoredGroup, err := m.GroupByID(aliceUID)
	require.NoError(t, err)
	require.Equal(t, aliceTemporaryGroup, restoredGroup)
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "alice@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
	}))
	alice, err := m.UserByName("alice@example.com")
	require.NoError(t, err)
	require.Equal(t, aliceUID, alice.UID)
	require.Equal(t, aliceUID, alice.GID)
	bob, err := m.UserByName("bob@example.com")
	require.NoError(t, err)
	require.Equal(t, bobUID, bob.UID)
	require.Equal(t, bobUID, bob.GID)
}

func TestPreAuthRejectsUIDOwnedByAnotherUser(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%t", restart), func(t *testing.T) {
			localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
			dbDir := t.TempDir()
			m := newManagerForTests(t, dbDir)
			owner, _ := preAuthOwner(t)
			uid, err := m.RegisterUserPreAuth("alice@example.com", owner)
			require.NoError(t, err)
			bob := db.NewUserRow("bob@example.com", uid, uid, "", "/nonexistent", "/bin/bash", "", "", "bob@example.com")
			require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(bob,
				[]db.GroupRow{db.NewGroupRow(bob.Name, uid, bob.Name)}, nil),
				"simulate a downgrade or offline database edit")
			if restart {
				require.NoError(t, m.Stop())
				m = newManagerForTests(t, dbDir)
			}
			require.ErrorContains(t, m.UpdateUser(types.UserInfo{
				Name: "alice@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
			}), "already assigned to")
			unchanged, err := userstestutils.DBManager(m).UserByID(uid)
			require.NoError(t, err)
			require.Equal(t, bob, unchanged)
			retryUID, err := m.RegisterUserPreAuth("alice@example.com", owner)
			require.NoError(t, err)
			require.Equal(t, uid, retryUID, "a conflict must not discard the live connection's IDs")
		})
	}
}

func TestRestoreCompletesProviderAliasPreAuth(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	dbDir := t.TempDir()
	m := newManagerForTests(t, dbDir)
	owner, _ := preAuthOwner(t)
	const unixName, alias = "unix-restore", "provider-restore@example.com"
	uid, err := m.RegisterUserPreAuth(alias, owner)
	require.NoError(t, err)

	row := db.NewUserRow(unixName, uid, uid, "", "/nonexistent", "/bin/bash", "broker-id", "provider-id", alias)
	require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(row,
		[]db.GroupRow{db.NewGroupRow(row.Name, uid, row.Name)}, nil))
	require.NoError(t, m.Stop())

	m = newManagerForTests(t, dbDir)
	deleted, err := m.DeleteUser(strings.ToUpper(alias), false)
	require.NoError(t, err)
	require.Equal(t, types.LoginIdentity{
		Name: unixName, UID: uid, BrokerID: row.BrokerID, ProviderID: row.ProviderID, ProviderUsername: alias,
	}, deleted, "deletion by alias must return the stored identity")
	_, err = m.UserByID(uid)
	require.ErrorIs(t, err, db.NoDataFoundError{},
		"a restored matching alias reservation must complete even while its owner is alive")
}

func TestPreAuthRejectsProviderUIDOwnedByAnotherUser(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	m := newManagerForTests(t, t.TempDir())
	owner, _ := preAuthOwner(t)
	const unixName, alias = "unix-collision", "provider-collision@example.com"
	uid, err := m.RegisterUserPreAuth(alias, owner)
	require.NoError(t, err)

	bob := db.NewUserRow("bob@example.com", uid, uid, "", "/nonexistent", "/bin/bash", "", "", "bob@example.com")
	require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(bob,
		[]db.GroupRow{db.NewGroupRow(bob.Name, uid, bob.Name)}, nil),
		"simulate a downgrade or offline database edit")

	err = m.UpdateUser(types.UserInfo{
		Name: unixName, ProviderUsername: alias, BrokerID: "broker-id", ProviderID: "provider-id",
	})
	require.ErrorContains(t, err, "pre-auth UID")
	unchanged, err := userstestutils.DBManager(m).UserByID(uid)
	require.NoError(t, err)
	require.Equal(t, bob, unchanged, "the conflicting row must not be overwritten")
	retryUID, err := m.RegisterUserPreAuth(alias, owner)
	require.NoError(t, err)
	require.Equal(t, uid, retryUID, "a conflict must not discard the live connection's IDs")
}

func TestIdentityChangesRejectPreAuthReservations(t *testing.T) {
	for _, idType := range []string{"UID", "GID"} {
		t.Run(idType, func(t *testing.T) {
			localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
			m := newManagerForTests(t, t.TempDir())
			require.NoError(t, m.UpdateUser(types.UserInfo{
				Name: "bob@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
			}))
			bob, err := m.UserByName("bob@example.com")
			require.NoError(t, err)
			owner, exit := preAuthOwner(t)
			uid, err := m.RegisterUserPreAuth("alice@example.com", owner)
			require.NoError(t, err)

			setID := func(id uint32) error {
				if idType == "UID" {
					_, err := m.SetUserID(bob.Name, id)
					return err
				}
				_, err := m.SetGroupID(bob.Name, id)
				return err
			}
			oldID := bob.UID
			if idType == "GID" {
				oldID = bob.GID
			}
			require.NoError(t, setID(oldID), "an unchanged ID must remain a no-op")
			require.ErrorContains(t, setID(uid), "ID is held by a pre-authentication connection")
			unchanged, err := m.UserByName(bob.Name)
			require.NoError(t, err)
			require.Equal(t, bob, unchanged, "a rejected reassignment must not change the account")

			exit()
			require.Eventually(t, func() bool { return setID(uid) == nil }, 3*time.Second, time.Millisecond,
				"an abandoned reservation must not block reassignment")
			updated, err := m.UserByName(bob.Name)
			require.NoError(t, err)
			if idType == "UID" {
				require.Equal(t, uid, updated.UID)
			} else {
				require.Equal(t, uid, updated.GID)
			}
		})
	}
}

func TestCompletedPreAuthAllowsIdentityChanges(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	dbDir := t.TempDir()
	first, _ := preAuthOwner(t)
	second, _ := preAuthOwner(t)
	m := newManagerForTests(t, dbDir)
	uid, err := m.RegisterUserPreAuth("alice@example.com", first)
	require.NoError(t, err)
	_, err = m.RegisterUserPreAuth("alice@example.com", second)
	require.NoError(t, err)
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "alice@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
	}))
	_, err = m.SetUserID("alice@example.com", uid+100)
	require.NoError(t, err)
	_, err = m.SetGroupID("alice@example.com", uid+100)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		ids, err := m.UsedUIDs()
		return err == nil && !slices.Contains(ids, uid)
	}, 3*time.Second, time.Millisecond, "completed reservations must release while their owners are alive")
	require.NoError(t, m.Stop())
	m = newManagerForTests(t, dbDir)
	t.Cleanup(func() { require.NoError(t, m.Stop()) })

	_, err = m.DeleteUser("alice@example.com", false)
	require.NoError(t, err)
	reusedUID, err := m.RegisterUserPreAuth("bob@example.com")
	require.NoError(t, err)
	require.Equal(t, uid, reusedUID, "the released ID is available while the original owners are alive")
}

func TestPreAuthKeepsAliasReservationWithDifferentUID(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	m := newManagerForTests(t, t.TempDir())
	const unixName, alias = "unix-account", "provider@example.com"
	uid, err := m.RegisterUserPreAuth(unixName)
	require.NoError(t, err)
	aliasUID, err := m.RegisterUserPreAuth(alias)
	require.NoError(t, err)
	temporary, err := m.UserByID(aliasUID)
	require.NoError(t, err)

	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: unixName, ProviderUsername: alias, BrokerID: "broker-id", ProviderID: "provider-id",
		Dir: "/nonexistent", Shell: "/bin/bash",
	}))

	account, err := m.UserByLoginName(alias)
	require.NoError(t, err)
	require.Equal(t, uid, account.UID, "the canonical reservation supplies the saved UID")
	require.Equal(t, uid, account.GID)
	got, err := m.UserByID(aliasUID)
	require.NoError(t, err, "the alias reservation must remain until its owner exits")
	require.Equal(t, temporary, got)

	_, err = m.DeleteUser(unixName, false)
	require.NoError(t, err)
	_, err = m.UserByID(uid)
	require.ErrorIs(t, err, db.NoDataFoundError{}, "the matching canonical reservation must complete")
}

func TestPreAuthCompletionRequiresMatchingPrimaryGID(t *testing.T) {
	for _, phase := range []string{"After_account_update", "On_startup"} {
		t.Run(phase, func(t *testing.T) {
			localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
			dbDir := t.TempDir()
			m := newManagerForTests(t, dbDir)
			const unixName, alias = "unix-account", "provider@example.com"
			uid, err := m.RegisterUserPreAuth(alias)
			require.NoError(t, err)
			temporary, err := m.UserByID(uid)
			require.NoError(t, err)
			gid := uid + 100

			row := db.NewUserRow(unixName, uid, gid, "", "/nonexistent", "/bin/bash", "broker-id", "provider-id", alias)
			require.NoError(t, userstestutils.DBManager(m).UpdateUserEntry(row,
				[]db.GroupRow{db.NewGroupRow(unixName, gid, unixName)}, nil),
				"simulate an offline change to the user's primary GID")

			if phase == "On_startup" {
				require.NoError(t, m.Stop())
				m = newManagerForTests(t, dbDir)
			} else {
				require.NoError(t, m.UpdateUser(types.UserInfo{
					Name: unixName, ProviderUsername: alias, BrokerID: row.BrokerID, ProviderID: row.ProviderID,
					Gecos: "Updated user", Dir: row.Dir, Shell: row.Shell,
				}))
			}
			_, err = m.DeleteUser(alias, false)
			require.NoError(t, err)
			got, err := m.UserByID(uid)
			require.NoError(t, err, "a different primary GID must leave the reservation active")
			require.Equal(t, temporary, got)
		})
	}
}

func TestPreAuthCleanupFailureStillUpdatesLocalGroups(t *testing.T) {
	groupFile := localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	dbDir := t.TempDir()
	store := systemd.Z_ForTests_NewDescriptorStore(t)
	owner, exit := preAuthOwner(t)
	generator := &ownerExitingIDGenerator{IDGeneratorIface: &users.IDGenerator{
		UIDMin: 10000, UIDMax: 60000, GIDMin: 10000, GIDMax: 60000,
	}, exit: exit}
	m := newManagerForTests(t, dbDir, users.WithPreAuthStore(store), users.WithIDGenerator(generator))
	uid, err := m.RegisterUserPreAuth("alice@example.com", owner)
	require.NoError(t, err)
	store.SetFailRemove(true)
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "alice@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
		Groups: []types.GroupInfo{
			{Name: "localgroup1"},
			{Name: "shared@example.com", UGID: "shared"},
		},
	}), "background cleanup failures must not fail account creation")
	alice, err := userstestutils.DBManager(m).UserByName("alice@example.com")
	require.NoError(t, err, "the account must be saved before its reservation is released")
	require.Equal(t, uid, alice.UID)
	groups, err := os.ReadFile(groupFile)
	require.NoError(t, err)
	require.Contains(t, string(groups), "localgroup1:x:41:user1@example.com,alice@example.com")
	require.NoError(t, m.Stop())

	store.SetFailRemove(false)
	m = newManagerForTests(t, dbDir, users.WithPreAuthStore(store))
	_, err = m.DeleteUser("alice@example.com", false)
	require.NoError(t, err)
	ids, err := m.UsedUIDs()
	require.NoError(t, err)
	require.NotContains(t, ids, uid, "startup must release reservations whose owners have exited")
}

type ownerExitingIDGenerator struct {
	users.IDGeneratorIface
	exit func()
}

func (g *ownerExitingIDGenerator) GenerateGID(entries *localentries.UserDBLocked, owner users.IDOwner) (uint32, func(), error) {
	gid, cleanup, err := g.IDGeneratorIface.GenerateGID(entries, owner)
	g.exit()
	return gid, cleanup, err
}

func TestAbandonedPreAuthUIDReused(t *testing.T) {
	dbDir := t.TempDir()
	owner, exit := preAuthOwner(t)
	m := newManagerForTests(t, dbDir)
	uid, err := m.RegisterUserPreAuth("alice@example.com", owner)
	require.NoError(t, err)
	require.NoError(t, m.Stop())
	exit()
	m = newManagerForTests(t, dbDir)
	t.Cleanup(func() { require.NoError(t, m.Stop()) })
	reusedUID, err := m.RegisterUserPreAuth("bob@example.com")
	require.NoError(t, err)
	require.Equal(t, uid, reusedUID)
}

func preAuthOwner(t *testing.T) (*proc.Process, func()) {
	t.Helper()
	cmd := exec.Command("sleep", "600")
	require.NoError(t, cmd.Start())
	var once sync.Once
	exit := func() {
		once.Do(func() {
			require.NoError(t, cmd.Process.Kill())
			_ = cmd.Wait()
		})
	}
	t.Cleanup(exit)
	owner, err := proc.OpenProcess(cmd.Process.Pid)
	require.NoError(t, err)
	t.Cleanup(func() { _ = owner.Close() })
	return owner, exit
}

func TestFailedUpdateKeepsPreAuthReservation(t *testing.T) {
	localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "users_in_groups.group"))
	dbDir := t.TempDir()
	m := newManagerForTests(t, dbDir)
	uid, err := m.RegisterUserPreAuth("alice@example.com")
	require.NoError(t, err)
	require.Error(t, m.UpdateUser(types.UserInfo{
		Name: "alice@example.com", Groups: []types.GroupInfo{{UGID: "invalid"}},
	}))
	require.NoError(t, m.Stop())

	m = newManagerForTests(t, dbDir)
	t.Cleanup(func() { require.NoError(t, m.Stop()) })
	retryUID, err := m.RegisterUserPreAuth("alice@example.com")
	require.NoError(t, err)
	require.Equal(t, uid, retryUID, "failed registration must not release an ID already returned to NSS")
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "alice@example.com", Dir: "/nonexistent", Shell: "/bin/bash",
	}))
	alice, err := m.UserByName("alice@example.com")
	require.NoError(t, err)
	require.Equal(t, uid, alice.UID)
	require.Equal(t, uid, alice.GID)
}

func TestPreAuthRequiresSavedReservation(t *testing.T) {
	dbDir := t.TempDir()
	store := systemd.Z_ForTests_NewDescriptorStore(t)
	m := newManagerForTests(t, dbDir, users.WithPreAuthStore(store))
	t.Cleanup(func() { require.NoError(t, m.Stop()) })
	store.FailPut = true

	uid, err := m.RegisterUserPreAuth("alice@example.com")
	require.Error(t, err)
	require.Zero(t, uid, "NSS must not receive an ID that could be lost on restart")
}

type userCase struct {
	types.UserInfo
	UID uint32 // The UID to generate for this user
}

type groupCase struct {
	types.GroupInfo
	GID uint32 // The GID to generate for this group
}

func TestUpdateUser(t *testing.T) {
	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	userCases := map[string]userCase{
		"user1":                             {UserInfo: types.UserInfo{Name: "user1@example.com"}, UID: 1111},
		"nameless":                          {UID: 1111},
		"user2":                             {UserInfo: types.UserInfo{Name: "user2@example.com"}, UID: 2222},
		"same-name-different-uid":           {UserInfo: types.UserInfo{Name: "user1@example.com"}, UID: 3333},
		"different-name-same-uid":           {UserInfo: types.UserInfo{Name: "newuser1@example.com"}, UID: 1111},
		"different-capitalization-same-uid": {UserInfo: types.UserInfo{Name: "User1@example.com"}, UID: 1111},
		"user-exists-on-system":             {UserInfo: types.UserInfo{Name: "root"}, UID: 1111},
	}

	groupsCases := map[string][]groupCase{
		"authd-group":                {{GroupInfo: types.GroupInfo{Name: "group1", UGID: "1"}, GID: 11111}},
		"local-group":                {{GroupInfo: types.GroupInfo{Name: "localgroup1", UGID: ""}}},
		"authd-group-with-uppercase": {{GroupInfo: types.GroupInfo{Name: "Group1", UGID: "1"}, GID: 11111}},
		"mixed-groups-authd-first": {
			{GroupInfo: types.GroupInfo{Name: "group1", UGID: "1"}, GID: 11111},
			{GroupInfo: types.GroupInfo{Name: "localgroup1", UGID: ""}},
		},
		"mixed-groups-local-first": {
			{GroupInfo: types.GroupInfo{Name: "localgroup1", UGID: ""}},
			{GroupInfo: types.GroupInfo{Name: "group1", UGID: "1"}, GID: 11111},
		},
		"nameless-group":          {{GroupInfo: types.GroupInfo{Name: "", UGID: "1"}, GID: 11111}},
		"different-name-same-gid": {{GroupInfo: types.GroupInfo{Name: "newgroup1", UGID: "1"}, GID: 11111}},
		"group-exists-on-system":  {{GroupInfo: types.GroupInfo{Name: "root", UGID: "1"}, GID: 11111}},
		"no-groups":               {},
		// This group case has no GID to generate, because it's expected that the GID of the old group is re-used
		"different-name-same-ugid": {{GroupInfo: types.GroupInfo{Name: "renamed-group", UGID: "12345678"}}},
	}

	tests := map[string]struct {
		userCase   string
		groupsCase string

		dbFile          string
		localGroupsFile string

		wantErr     bool
		noOutput    bool
		wantSameUID bool
	}{
		"Successfully_update_user":                                          {groupsCase: "authd-group"},
		"Successfully_update_user_updating_local_groups":                    {groupsCase: "mixed-groups-authd-first", localGroupsFile: "users_in_groups.group"},
		"Successfully_update_user_updating_local_groups_with_changes":       {groupsCase: "mixed-groups-authd-first", localGroupsFile: "user_mismatching_groups.group"},
		"UID_does_not_change_if_user_already_exists":                        {userCase: "same-name-different-uid", dbFile: "one_user_and_group", wantSameUID: true},
		"GID_does_not_change_if_group_with_same_UGID_exists":                {groupsCase: "different-name-same-ugid", dbFile: "one_user_and_group"},
		"GID_does_not_change_if_group_with_same_name_and_empty_UGID_exists": {groupsCase: "authd-group", dbFile: "group-with-empty-UGID"},
		"Removing_last_user_from_a_group_keeps_the_group_record":            {groupsCase: "no-groups", dbFile: "one_user_and_group"},
		"Allow_login_with_existing_group_on_system":                         {groupsCase: "group-exists-on-system"},
		"User_private_group_GID_preserved_across_logins":                    {dbFile: "user_with_primary_group_gid_changed"},

		"Error_if_user_has_no_username":                           {userCase: "nameless", wantErr: true, noOutput: true},
		"Error_if_group_has_no_name":                              {groupsCase: "nameless-group", wantErr: true, noOutput: true},
		"Error_if_group_has_conflicting_gid":                      {groupsCase: "different-name-same-gid", dbFile: "one_user_and_group", wantErr: true, noOutput: true},
		"Error_if_group_with_same_name_but_different_UGID_exists": {groupsCase: "authd-group", dbFile: "one_user_and_group", wantErr: true, noOutput: true},
		"Error_if_user_exists_on_system":                          {userCase: "user-exists-on-system", wantErr: true, noOutput: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.localGroupsFile == "" {
				t.Parallel()
			}

			var destGroupFile string
			if tc.localGroupsFile != "" {
				destGroupFile = localgroupstestutils.SetupGroupMock(t,
					filepath.Join("testdata", "groups", tc.localGroupsFile))
			}

			if tc.userCase == "" {
				tc.userCase = "user1"
			}

			user := userCases[tc.userCase]
			user.Dir = "/home/" + user.Name
			user.Shell = "/bin/bash"
			user.Gecos = "gecos for " + user.Name
			for _, g := range groupsCases[tc.groupsCase] {
				user.Groups = append(user.Groups, g.GroupInfo)
			}

			dbDir := t.TempDir()
			if tc.dbFile != "" {
				err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}

			var gids []uint32
			for _, group := range groupsCases[tc.groupsCase] {
				if group.GID != 0 {
					gids = append(gids, group.GID)
				}
			}

			managerOpts := []users.Option{
				users.WithIDGenerator(&users.IDGeneratorMock{
					UIDsToGenerate: []uint32{user.UID},
					GIDsToGenerate: gids,
				}),
			}
			m := newManagerForTests(t, dbDir, managerOpts...)

			var oldUID uint32
			if tc.wantSameUID {
				oldUser, err := m.UserByName(user.Name)
				require.NoError(t, err, "UserByName should not return an error, but did")
				oldUID = oldUser.UID
			}

			err := m.UpdateUser(user.UserInfo)
			log.Debugf(context.Background(), "UpdateUser error: %v", err)

			requireErrorAssertions(t, err, nil, tc.wantErr)
			if tc.wantErr && tc.noOutput {
				return
			}

			if tc.wantSameUID {
				newUser, err := m.UserByName(user.Name)
				require.NoError(t, err, "UserByName should not return an error, but did")
				require.Equal(t, oldUID, newUser.UID, "UID should not have changed")
			}

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)

			localgroupstestutils.RequireGroupFile(t, destGroupFile, golden.Path(t))
		})
	}
}

func TestNewShortUnixAccount(t *testing.T) {
	const short = "authd-short-account"
	const full = short + "@example.com"
	for _, tc := range []struct {
		title string
		name  string
		dir   string
		want  string
	}{
		{title: "broker default home", name: full, dir: "Authd-Short-Account@Example.com", want: short},
		{title: "explicit home", name: full, dir: "custom", want: short},
		{title: "explicit Unix name", name: short + "-custom@example.com", dir: full, want: short + "-custom@example.com"},
		{title: "unsafe local part", name: ".@example.com", dir: "custom", want: ".@example.com"},
		{title: "empty local part", name: "@example.com", dir: "custom", want: "@example.com"},
		{title: "local part exceeds NAME_MAX", name: strings.Repeat("a", 256) + "@example.com", dir: "custom", want: strings.Repeat("a", 256) + "@example.com"},
		{title: "system user", name: "root@example.com", dir: "Root@Example.com", want: "root@example.com"},
		{title: "local group", name: full, dir: full, want: full},
		{title: "authd group name", name: full, dir: full, want: full},
		{title: "authd group UGID", name: full, dir: full, want: full},
		{title: "active login alias", name: full, dir: full, want: full},
		{title: "active pre-auth login", name: full, dir: full, want: full},
		{title: "group in broker reply", name: full, dir: full, want: full},
		{title: "home directory used by another authd user", name: full, dir: full, want: full},
		{title: "other user home contains proposed short home", name: full, dir: full, want: full},
		{title: "other user home is nested under proposed short home", name: full, dir: full, want: full},
		{title: "root system home does not block short name", name: full, dir: full, want: short},
		{title: "uncreated home under symlinked parents", name: full, dir: full, want: full},
		{title: "different uncreated homes under symlinked parents", name: full, dir: full, want: short},
		{title: "orphaned home directory on disk", name: full, dir: full, want: full},
		{title: "symlink at home directory on disk", name: full, dir: full, want: full},
		{title: "dangling symlink at home directory on disk", name: full, dir: full, want: full},
		{title: "other user home is dangling symlink to short home", name: full, dir: full, want: full},
	} {
		t.Run(tc.title, func(t *testing.T) {
			var reserved uint32
			var other *db.UserRow
			var group *db.GroupRow
			parent := filepath.Join(t.TempDir(), full)
			info := types.UserInfo{
				Name: tc.name, Dir: filepath.Join(parent, tc.dir), BrokerID: "broker", ProviderID: "subject",
			}
			if tc.title == "explicit Unix name" {
				info.ProviderUsername = full
			}
			wantHome := info.Dir
			if tc.title == "broker default home" || tc.title == "root system home does not block short name" {
				wantHome = filepath.Join(parent, short)
			}
			if tc.title == "local group" {
				groupFile := filepath.Join(t.TempDir(), "group")
				require.NoError(t, os.WriteFile(groupFile, []byte(short+":x:45678:\n"), 0600))
				localgroupstestutils.SetupGroupMock(t, groupFile)
			}

			m := newManagerForShortNameTests(t, t.TempDir(), true)
			database := userstestutils.DBManager(m)
			switch tc.title {
			case "authd group name", "authd group UGID", "active login alias":
				row := db.NewUserRow("another-account", 44411, 44411, "", "", "", "broker", "other-subject", "another@example.com")
				g := db.NewGroupRow(row.Name, row.GID, row.Name)
				switch tc.title {
				case "authd group name":
					g.Name = short
				case "authd group UGID":
					g.UGID = short
				case "active login alias":
					row.ProviderUsername = short
				}
				require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{g}, nil))
				other, group = &row, &g
			case "active pre-auth login":
				var err error
				reserved, err = m.RegisterUserPreAuth(short)
				require.NoError(t, err)
			case "group in broker reply":
				info.Groups = []types.GroupInfo{{Name: short, UGID: "remote-group"}}
			case "home directory used by another authd user", "uncreated home under symlinked parents", "different uncreated homes under symlinked parents":
				assigned := filepath.Join(parent, short)
				if tc.title != "home directory used by another authd user" {
					realHome := t.TempDir()
					otherParent := filepath.Join(t.TempDir(), "other")
					require.NoError(t, os.Symlink(realHome, parent))
					require.NoError(t, os.Symlink(realHome, otherParent))
					assigned = filepath.Join(otherParent, "missing", short)
					subdir := "missing"
					if tc.want == short {
						subdir = "different"
					}
					info.Dir = filepath.Join(parent, subdir, full)
					wantHome = filepath.Join(parent, subdir, tc.want)
				}
				row := db.NewUserRow("renamed-owner", 44412, 44412, "", assigned, "", "broker", "other-subject", "other@example.com")
				g := db.NewGroupRow(row.Name, row.GID, row.Name)
				require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{g}, nil))
				other, group = &row, &g
			case "orphaned home directory on disk":
				require.NoError(t, os.MkdirAll(filepath.Join(parent, short), 0700))
			case "symlink at home directory on disk":
				require.NoError(t, os.MkdirAll(parent, 0700))
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(parent, short)))
			case "dangling symlink at home directory on disk":
				require.NoError(t, os.MkdirAll(parent, 0700))
				require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing"), filepath.Join(parent, short)))
			case "other user home is dangling symlink to short home":
				require.NoError(t, os.MkdirAll(parent, 0700))
				danglingHome := filepath.Join(parent, "bob-home")
				require.NoError(t, os.Symlink(filepath.Join(parent, short), danglingHome))
				row := db.NewUserRow("bob", 44413, 44413, "", danglingHome, "", "broker", "other-subject", "bob@example.com")
				g := db.NewGroupRow(row.Name, row.GID, row.Name)
				require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{g}, nil))
				other, group = &row, &g
			case "other user home contains proposed short home", "other user home is nested under proposed short home", "root system home does not block short name":
				assigned := parent
				switch tc.title {
				case "other user home is nested under proposed short home":
					assigned = filepath.Join(parent, short, "sub")
				case "root system home does not block short name":
					assigned = string(os.PathSeparator)
				}
				row := db.NewUserRow("overlap-owner", 44414, 44414, "", assigned, "", "broker", "other-subject", "overlap@example.com")
				g := db.NewGroupRow(row.Name, row.GID, row.Name)
				require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{g}, nil))
				other, group = &row, &g
			}

			updated, err := m.UpdateAuthenticatedUser(info)
			require.NoError(t, err)
			require.Equal(t, tc.want, updated.Name)
			require.Equal(t, wantHome, updated.Dir)

			alias := info.ProviderUsername
			if alias == "" {
				alias = info.Name
			}
			stored, err := m.UserByLoginName(alias)
			require.NoError(t, err)
			require.Equal(t, tc.want, stored.Name)
			require.Equal(t, wantHome, stored.Dir)
			require.Equal(t, stored.UID, stored.GID)
			privateGroup, err := m.GroupByID(stored.GID)
			require.NoError(t, err)
			require.Equal(t, tc.want, privateGroup.Name)

			if other != nil {
				got, err := database.UserByID(other.UID)
				require.NoError(t, err)
				require.Equal(t, *other, got)
				gotGroup, err := database.GroupByID(group.GID)
				require.NoError(t, err)
				require.Equal(t, *group, gotGroup)
			}
			if reserved != 0 {
				require.NotEqual(t, reserved, stored.UID)
				entry, err := m.UserByID(reserved)
				require.NoError(t, err)
				require.Equal(t, short, entry.Gecos, "the unrelated reservation must remain pending")
			}
		})
	}
}

func TestShortNameCollisionResolvesSymlinkDotsInOrder(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	home := filepath.Join(root, "home")
	srv := filepath.Join(root, "srv")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "branch"), 0700))
	require.NoError(t, os.MkdirAll(srv, 0700))
	require.NoError(t, os.Symlink("../srv/link/../alice", filepath.Join(home, "bob")))
	require.NoError(t, os.Symlink(filepath.Join(home, "branch"), filepath.Join(srv, "link")))

	bobHome := filepath.Join(home, "bob")
	require.Equal(t, filepath.Join(home, "alice"), users.ResolvePathForComparison(bobHome))
	require.NotEqual(t, filepath.Join(srv, "alice"), users.ResolvePathForComparison(bobHome))

	loop := filepath.Join(home, "loop")
	require.NoError(t, os.Symlink("loop", loop))
	require.Equal(t, loop, users.ResolvePathForComparison(loop))

	m := newManagerForShortNameTests(t, t.TempDir(), true)
	_, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: "bob", Dir: bobHome, BrokerID: "broker", ProviderID: "bob-provider",
	})
	require.NoError(t, err)
	const alice = "alice@example.com"
	updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: alice, Dir: filepath.Join(home, alice), BrokerID: "broker", ProviderID: "alice-provider",
	})
	require.NoError(t, err)
	require.Equal(t, alice, updated.Name, "the symlinked Bob home must force Alice to keep her full name")
	require.Equal(t, filepath.Join(home, alice), updated.Dir)
}

func TestShortNamesPreAuthKeepsFullLoginUID(t *testing.T) {
	const short = "authd-short-preauth"
	first, second := short+"@example.com", short+"@other.example.com"
	m := newManagerForShortNameTests(t, t.TempDir(), true)
	parent := t.TempDir()
	precheck := func(name string) types.UserEntry {
		t.Helper()
		dir := filepath.Join(parent, name)
		entry, err := m.RegisterUserPreAuthEntry(name, types.UserEntry{Name: name, Dir: dir})
		require.NoError(t, err)
		require.Equal(t, name, entry.Name)
		require.Equal(t, dir, entry.Dir)
		return entry
	}
	firstEntry, secondEntry := precheck(first), precheck(second)
	require.NotEqual(t, firstEntry.UID, secondEntry.UID)
	for _, tc := range []struct {
		entry types.UserEntry
		name  string
	}{
		{firstEntry, short},
		{secondEntry, second},
	} {
		got, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: tc.entry.Name, Dir: tc.entry.Dir, BrokerID: "broker", ProviderID: tc.entry.Name,
		})
		require.NoError(t, err)
		require.Equal(t, tc.name, got.Name)
		require.Equal(t, tc.entry.UID, got.UID)
		stored, err := m.UserByID(tc.entry.UID)
		require.NoError(t, err)
		require.Equal(t, tc.name, stored.Name)
		require.Equal(t, tc.entry.GID, stored.GID)
		require.Equal(t, filepath.Join(parent, tc.name), stored.Dir)
	}
}

func TestShortNameRepeatLoginSkipsUnnecessaryWriteAndKeepsHome(t *testing.T) {
	const short = "authd-short-repeat"
	const full = short + "@example.com"
	parent := t.TempDir()
	shortHome := filepath.Join(parent, short)
	brokerHome := filepath.Join(parent, full)

	m := newManagerForShortNameTests(t, t.TempDir(), true)
	info := types.UserInfo{
		Name: full, Dir: brokerHome, Shell: "/bin/bash", Gecos: "Initial",
		BrokerID: "broker", ProviderID: "subject",
	}
	created, err := m.UpdateAuthenticatedUser(info)
	require.NoError(t, err)
	require.Equal(t, short, created.Name)
	require.Equal(t, shortHome, created.Dir)

	// An unchanged repeat login must treat the profile as up to date (no write).
	sawUpToDate := false
	onUpdateDebugMessage(t, "User %q in database is up to date with current user info", func() {
		sawUpToDate = true
	})
	repeat, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: short, ProviderUsername: full, Dir: brokerHome, Shell: "/bin/sh", Gecos: "Initial",
		BrokerID: "broker", ProviderID: "subject",
	})
	require.NoError(t, err)
	require.True(t, sawUpToDate, "repeat login with unchanged profile must not rewrite the account")
	require.Equal(t, shortHome, repeat.Dir)
	require.Equal(t, "/bin/bash", repeat.Shell)

	// When another field changes, the updated UserInfo must still carry the stored home and shell.
	updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: short, ProviderUsername: full, Dir: brokerHome, Shell: "/bin/sh", Gecos: "Changed",
		BrokerID: "broker", ProviderID: "subject",
	})
	require.NoError(t, err)
	require.Equal(t, shortHome, updated.Dir)
	require.Equal(t, "/bin/bash", updated.Shell)
	require.Equal(t, "Changed", updated.Gecos)
}

func TestShortNamesConfigToggleKeepsUnixAccount(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("initially_enabled=%t", enabled), func(t *testing.T) {
			dbDir := t.TempDir()
			m := newManagerForShortNameTests(t, dbDir, enabled)
			const short = "authd-short-toggle"
			const full = short + "@example.com"
			info := types.UserInfo{
				Name: full, Dir: filepath.Join(t.TempDir(), full), BrokerID: "broker", ProviderID: "subject",
			}
			_, err := m.UpdateAuthenticatedUser(info)
			require.NoError(t, err)
			name := full
			if enabled {
				name = short
			}
			const customGID = 48889
			_, err = userstestutils.DBManager(m).SetGroupID(name, customGID)
			require.NoError(t, err)
			before, err := m.UserByName(name)
			require.NoError(t, err)
			require.NoError(t, m.Stop())

			m = newManagerForShortNameTests(t, dbDir, !enabled)
			info.Name = "new-provider-name@example.com"
			info.ProviderUsername = info.Name
			info.Dir = filepath.Join(filepath.Dir(info.Dir), info.Name)
			updated, err := m.UpdateAuthenticatedUser(info)
			require.NoError(t, err)
			require.Equal(t, name, updated.Name)
			after, err := m.UserByLoginName(info.ProviderUsername)
			require.NoError(t, err)
			require.Equal(t, before, after, "the Unix name, UID, GID and home must stay unchanged")
			g, err := m.GroupByName(info.ProviderUsername)
			require.NoError(t, err)
			require.Equal(t, name, g.Name)
			require.Equal(t, uint32(customGID), g.GID)
		})
	}
}

func newManagerForShortNameTests(t *testing.T, dbDir string, enabled bool) *users.Manager {
	t.Helper()

	cfg := users.DefaultConfig
	cfg.UseShortUsernames = enabled
	m, err := users.NewManager(cfg, dbDir, users.WithPreAuthStore(systemd.Z_ForTests_NewDescriptorStore(t)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Stop() })
	return m
}

func TestUpdateUserUsesProviderUsernamePreAuthUID(t *testing.T) {
	t.Parallel()

	suffix := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	unixUsername := "unix-" + suffix
	providerUsername := "provider-" + suffix
	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	preAuthUID, err := m.RegisterUserPreAuth(providerUsername)
	require.NoError(t, err, "RegisterUserPreAuth should succeed")

	err = m.UpdateUser(types.UserInfo{
		Name:             unixUsername,
		ProviderUsername: providerUsername,
		BrokerID:         "broker-id",
		ProviderID:       "provider-id",
		Groups:           []types.GroupInfo{{Name: "remote-" + suffix, UGID: "remote-group-id"}},
	})
	require.NoError(t, err, "UpdateUser should persist the account")

	user, err := m.UserByName(unixUsername)
	require.NoError(t, err, "the Unix user should be persisted")
	require.Equal(t, preAuthUID, user.UID, "the account should inherit the alias pre-auth UID")

	privateGroup, err := m.GroupByID(user.GID)
	require.NoError(t, err)
	require.Equal(t, unixUsername, privateGroup.Name, "the private group must not be overwritten by a remote group")
	remoteGroup, err := m.GroupByName("remote-" + suffix)
	require.NoError(t, err)
	require.NotEqual(t, user.GID, remoteGroup.GID, "the pre-auth GID must remain reserved during group allocation")

	userByAlias, err := m.UserByLoginName(providerUsername)
	require.NoError(t, err, "the provider username should resolve to the account")
	require.Equal(t, unixUsername, userByAlias.Name, "the alias should resolve to the Unix user")

	userByID, err := m.UserByID(preAuthUID)
	require.NoError(t, err, "the pre-auth UID should resolve after persistence")
	require.Equal(t, unixUsername, userByID.Name,
		"the persisted user should replace the temporary pre-auth record")
}

func TestRegisterUserPreAuthReturnsNewlyStoredAlias(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })
	const alias = "newly-stored-alias"
	_, err := m.UserByLoginName(alias)
	require.ErrorIs(t, err, db.NoDataFoundError{})

	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: "unix-account", ProviderUsername: alias, BrokerID: "broker-id", ProviderID: "provider-id",
		Gecos: "Stored user", Dir: "/home/unix-account", Shell: "/bin/bash",
	}))
	_, err = userstestutils.DBManager(m).SetGroupID("unix-account", 54321)
	require.NoError(t, err)
	stored, err := m.UserByName("unix-account")
	require.NoError(t, err)
	uidsBefore, err := m.UsedUIDs()
	require.NoError(t, err)
	got, err := m.RegisterUserPreAuthEntry(alias, types.UserEntry{
		Name: "pre-check-name", Dir: "/home/pre-check", Shell: "/bin/sh",
	})
	require.NoError(t, err)
	require.Equal(t, stored, got, "a late alias match must return the whole stored NSS entry")
	allUsers, err := m.AllUsers()
	require.NoError(t, err)
	require.Equal(t, []types.UserEntry{stored}, allUsers, "do not allocate a temporary identity for the alias")
	uidsAfter, err := m.UsedUIDs()
	require.NoError(t, err)
	require.Equal(t, uidsBefore, uidsAfter, "UsedUIDs must not include a temporary reservation for the alias")
}

func TestRegisterUserPreAuthRejectsDifferentBrokerName(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })
	uidsBefore, err := m.UsedUIDs()
	require.NoError(t, err)
	_, err = m.RegisterUserPreAuthEntry("requested-name", types.UserEntry{Name: "other-name"})
	require.ErrorContains(t, err, "does not match requested login name")
	allUsers, err := m.AllUsers()
	require.NoError(t, err)
	require.Empty(t, allUsers, "a rejected pre-check must not allocate a temporary identity")
	uidsAfter, err := m.UsedUIDs()
	require.NoError(t, err)
	require.Equal(t, uidsBefore, uidsAfter, "a rejected pre-check must not leave a temporary reservation")
}

func TestBrokerUnixNameCannotClaimExistingAlias(t *testing.T) {
	for _, providerID := range []string{"", "other-provider-id"} {
		for _, resolveFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("ProviderID=%s/ResolveFirst=%t", providerID, resolveFirst), func(t *testing.T) {
				m := newManagerForTests(t, t.TempDir())
				original := types.UserInfo{
					Name:             "alice",
					ProviderUsername: "alice@example.com",
					BrokerID:         "broker-id",
					ProviderID:       "alice-provider-id",
					Dir:              "/home/alice",
					Shell:            "/bin/bash",
				}
				require.NoError(t, m.UpdateUser(original))
				before, err := userstestutils.DBManager(m).UserByName(original.Name)
				require.NoError(t, err)

				incoming := types.UserInfo{
					Name:             original.ProviderUsername,
					ProviderUsername: "other@example.com",
					BrokerID:         original.BrokerID,
					ProviderID:       providerID,
					Dir:              "/home/other",
					Shell:            "/bin/bash",
				}
				if resolveFirst {
					_, err = m.ResolveAuthenticatedIdentity(incoming.ProviderUsername, incoming.BrokerID,
						incoming.ProviderID, incoming.ProviderUsername, incoming.Name)
					require.Error(t, err)
				} else {
					_, err = m.UpdateAuthenticatedUser(incoming)
					require.Error(t, err)
				}
				after, err := userstestutils.DBManager(m).UserByName(original.Name)
				require.NoError(t, err)
				require.Equal(t, before, after, "a broker-returned Unix name must not claim another user's alias")
				_, err = userstestutils.DBManager(m).UserByName(incoming.Name)
				require.ErrorIs(t, err, db.NoDataFoundError{})
			})
		}
	}
}

func TestResolveAuthenticatedIdentityAllowsProviderUsernameCollisionForMatchingSession(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	prefix := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_"))
	unixUsername := "unix-" + prefix + "@example.com"
	conflictingUsername := "conflict-" + prefix + "@example.com"
	conflictingAlias := "alias-" + prefix + "@example.com"
	providerID := "providerid-" + prefix
	for _, user := range []types.UserInfo{
		{
			Name:             unixUsername,
			ProviderUsername: "old-" + prefix + "@example.com",
			BrokerID:         "broker-id",
			ProviderID:       providerID,
			Dir:              "/home/" + unixUsername,
			Shell:            "/bin/bash",
		},
		{
			Name:             conflictingUsername,
			ProviderUsername: conflictingAlias,
			BrokerID:         "broker-id",
			ProviderID:       "providerid-conflicting-" + prefix,
			Dir:              "/home/" + conflictingUsername,
			Shell:            "/bin/bash",
		},
	} {
		require.NoError(t, m.UpdateUser(user), "Setup: could not create test account")
	}

	for _, tc := range []struct {
		name             string
		providerUsername string
	}{
		{name: "Unix_name_collision", providerUsername: conflictingUsername},
		{name: "Provider_alias_collision", providerUsername: conflictingAlias},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			identity, err := m.ResolveAuthenticatedIdentity(
				unixUsername, "broker-id", providerID, tc.providerUsername, tc.providerUsername)
			require.NoError(t, err, "the stable ID and session should identify the account")
			require.Equal(t, unixUsername, identity.Name)

			_, err = m.ResolveAuthenticatedIdentity(
				conflictingUsername, "broker-id", providerID, tc.providerUsername, tc.providerUsername)
			require.ErrorContains(t, err, "conflicts with the selected account",
				"a login selecting the account that owns the conflicting name must be denied")
		})
	}
}

func TestResolveAuthenticatedIdentityRejectsTakenNewUnixName(t *testing.T) {
	t.Parallel()

	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group.db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m := newManagerForTests(t, dbDir)
	t.Cleanup(func() { _ = m.Stop() })

	_, err = m.ResolveAuthenticatedIdentity(
		"other@example.com",
		"broker-id",
		"other-provider-id",
		"other@example.com",
		"user1@example.com")
	require.ErrorContains(t, err, `unix name "user1@example.com" is already used`,
		"a new identity must not claim an existing Unix name")

	stored, err := userstestutils.DBManager(m).UserByName("user1@example.com")
	require.NoError(t, err, "the existing account should remain readable")
	require.Empty(t, stored.ProviderID, "a rejected identity must not be bound to the existing account")
}

func TestResolveAuthenticatedIdentityBindsFirstProviderIDToStoredUsername(t *testing.T) {
	tests := []struct {
		name             string
		dbFixture        string
		providerID       string
		providerUsername string
		wantErr          string
	}{
		{
			name:             "Reject_different_username_before_first_provider_ID",
			dbFixture:        "one_user_and_group.db.yaml",
			providerID:       "attacker-provider-id",
			providerUsername: "attacker@example.com",
			wantErr:          "conflicts with the stored identity",
		},
		{
			name:             "Accept_first_provider_ID_for_matching_username",
			dbFixture:        "one_user_and_group.db.yaml",
			providerID:       "providerid-user1",
			providerUsername: "user1@example.com",
		},
		{
			name:             "Allow_username_change_for_stable_provider_ID",
			dbFixture:        "one_user_and_group_with_providerid.db.yaml",
			providerID:       "providerid-user1",
			providerUsername: "newuser1@example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFixture), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)
			t.Cleanup(func() { _ = m.Stop() })

			got, err := m.ResolveAuthenticatedIdentity(
				"user1@example.com",
				"broker-id",
				tc.providerID,
				tc.providerUsername,
				tc.providerUsername,
			)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)

				_, updateErr := m.UpdateAuthenticatedUser(types.UserInfo{
					Name:             "user1@example.com",
					BrokerID:         "broker-id",
					ProviderID:       tc.providerID,
					ProviderUsername: tc.providerUsername,
				})
				require.ErrorContains(t, updateErr, tc.wantErr,
					"the locked update must enforce the same identity checks as resolution")
				stored, err := userstestutils.DBManager(m).UserByName("user1@example.com")
				require.NoError(t, err, "the existing account should remain readable")
				require.Empty(t, stored.ProviderID, "a rejected login must not bind a provider ID")
				return
			}

			require.NoError(t, err)
			require.Equal(t, "user1@example.com", got.Name,
				"an existing account should keep its Unix name")
			updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
				Name:             got.Name,
				BrokerID:         "broker-id",
				ProviderID:       tc.providerID,
				ProviderUsername: tc.providerUsername,
			})
			require.NoError(t, err)
			require.Equal(t, got.UID, updated.UID)
			stored, err := userstestutils.DBManager(m).UserByName(got.Name)
			require.NoError(t, err)
			require.Equal(t, got.UID, stored.UID)
			require.Equal(t, tc.providerID, stored.ProviderID)
			require.Equal(t, tc.providerUsername, stored.ProviderUsername)
		})
	}
}

func TestResolveAuthenticatedIdentityWithoutStoredProviderUsername(t *testing.T) {
	t.Parallel()

	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAMLReader(strings.NewReader(`
schema_version: 4
users:
  - name: legacy-user
    uid: 1111
    gid: 1111
    broker_id: broker-id
    provider_username: ""
groups:
  - name: legacy-user
    gid: 1111
    ugid: legacy-user
users_to_groups:
  - uid: 1111
    gid: 1111
`), dbDir)
	require.NoError(t, err)
	m := newManagerForTests(t, dbDir)
	t.Cleanup(func() { _ = m.Stop() })

	_, err = m.ResolveAuthenticatedIdentity("legacy-user", "broker-id", "provider-id", "other-user", "other-user")
	require.ErrorContains(t, err, "conflicts with the stored identity",
		"an empty provider username must not allow another identity to claim the account")

	identity, err := m.ResolveAuthenticatedIdentity("legacy-user", "broker-id", "provider-id", "legacy-user", "legacy-user")
	require.NoError(t, err, "users created by an older daemon should authenticate with their Unix name")
	require.Equal(t, uint32(1111), identity.UID)

	for range 2 {
		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name:             identity.Name,
			ProviderUsername: "legacy-user",
			BrokerID:         "broker-id",
			ProviderID:       "provider-id",
		})
		require.NoError(t, err)
		require.Equal(t, identity.UID, updated.UID, "return the stored UID even when no update is needed")
	}
	stored, err := userstestutils.DBManager(m).UserByName("legacy-user")
	require.NoError(t, err)
	require.Equal(t, "legacy-user", stored.ProviderUsername)
	require.Equal(t, "provider-id", stored.ProviderID)
	require.Equal(t, identity.UID, stored.UID)
}

func TestUpdateAuthenticatedUserAfterDowngradeNameCollision(t *testing.T) {
	t.Parallel()

	dbDir := t.TempDir()
	require.NoError(t, db.Z_ForTests_CreateDBFromYAMLReader(strings.NewReader(`
schema_version: 4
users:
  - name: first
    uid: 1111
    gid: 1111
    broker_id: broker-id
    provider_id: first-id
    provider_username: second
  - name: second
    uid: 2222
    gid: 2222
    broker_id: broker-id
    provider_id: second-id
    provider_username: ""
groups:
  - name: first
    gid: 1111
    ugid: first
  - name: second
    gid: 2222
    ugid: second
users_to_groups:
  - uid: 1111
    gid: 1111
  - uid: 2222
    gid: 2222
`), dbDir))
	m := newManagerForTests(t, dbDir)
	t.Cleanup(func() { _ = m.Stop() })
	first, err := userstestutils.DBManager(m).UserByName("first")
	require.NoError(t, err)

	// A v2/legacy account without a provider ID must still resolve when an
	// older daemon created another account with its provider username as Unix name.
	legacyDir := t.TempDir()
	require.NoError(t, db.Z_ForTests_CreateDBFromYAMLReader(strings.NewReader(`
schema_version: 4
users:
  - name: alice
    uid: 1111
    gid: 1111
    broker_id: broker-id
    provider_id: ""
    provider_username: shadow@example.com
  - name: shadow@example.com
    uid: 2222
    gid: 2222
    broker_id: broker-id
    provider_id: ""
    provider_username: ""
groups:
  - name: alice
    gid: 1111
    ugid: alice
  - name: shadow@example.com
    gid: 2222
    ugid: shadow@example.com
users_to_groups:
  - uid: 1111
    gid: 1111
  - uid: 2222
    gid: 2222
`), legacyDir))
	legacyMgr := newManagerForTests(t, legacyDir)
	t.Cleanup(func() { _ = legacyMgr.Stop() })
	resolved, err := legacyMgr.ResolveAuthenticatedIdentity("alice", "broker-id", "", "shadow@example.com", "shadow@example.com")
	require.NoError(t, err, "a shadowed provider alias must still resolve for its owner without a provider ID")
	require.Equal(t, "alice", resolved.Name)
	require.Equal(t, uint32(1111), resolved.UID)

	// "root" exercises a downgrade-shadowed alias whose fallback name is
	// already another account's provider username.
	for _, alias := range []string{"", "second", "root"} {
		identity, err := m.ResolveAuthenticatedIdentity("second", "broker-id", "second-id", "second", "second")
		require.NoError(t, err)
		require.Equal(t, uint32(2222), identity.UID)
		err = m.UpdateUser(types.UserInfo{
			Name: "second", BrokerID: "broker-id", ProviderID: "second-id", ProviderUsername: alias,
		})
		require.NoError(t, err)
		stored, err := userstestutils.DBManager(m).UserByName("second")
		require.NoError(t, err)
		require.Equal(t, uint32(2222), stored.UID)
		require.Empty(t, stored.ProviderUsername, "do not steal the other account's alias")
		unchanged, err := userstestutils.DBManager(m).UserByName("first")
		require.NoError(t, err)
		require.Equal(t, first, unchanged)
	}

	secondBefore, err := userstestutils.DBManager(m).UserByName("second")
	require.NoError(t, err)
	updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: "first", BrokerID: "broker-id", ProviderID: "first-id", ProviderUsername: "second",
		Gecos: "Changed gecos", Shell: "/bin/sh",
		Groups: []types.GroupInfo{{Name: "extra", UGID: "extra"}},
	})
	require.NoError(t, err, "an existing alias collision must not block other account updates")
	require.Equal(t, first.UID, updated.UID)
	stored, err := userstestutils.DBManager(m).UserByName("first")
	require.NoError(t, err)
	require.Equal(t, "second", stored.ProviderUsername)
	require.Equal(t, "Changed gecos", stored.Gecos)
	require.Equal(t, first.Shell, stored.Shell, "keep the existing shell, as for other account updates")
	group, err := userstestutils.DBManager(m).GroupByName("extra")
	require.NoError(t, err)
	members, err := userstestutils.DBManager(m).GroupWithMembersByID(group.GID)
	require.NoError(t, err)
	require.Equal(t, []string{"first"}, members.Users)
	secondAfter, err := userstestutils.DBManager(m).UserByName("second")
	require.NoError(t, err)
	require.Equal(t, secondBefore, secondAfter)
}

func TestUpdateAuthenticatedUserReturnsSelectedAccount(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	t.Cleanup(func() { _ = m.Stop() })

	first, err := m.ResolveAuthenticatedIdentity("first", "broker-id", "provider-id", "first", "first")
	require.NoError(t, err)
	second, err := m.ResolveAuthenticatedIdentity("root", "broker-id", "provider-id", "second", "root")
	require.NoError(t, err)
	require.NotEqual(t, first.Name, second.Name)

	stored, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: first.Name, BrokerID: "broker-id", ProviderID: "provider-id", ProviderUsername: "first",
	})
	require.NoError(t, err)
	updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: second.Name, BrokerID: "broker-id", ProviderID: "provider-id", ProviderUsername: "second",
	})
	require.NoError(t, err)
	require.Equal(t, stored.Name, updated.Name, "return the Unix name chosen by the locked update, not the stale proposal")
	require.Equal(t, stored.UID, updated.UID)
	_, err = m.UserByName("root")
	require.ErrorIs(t, err, db.NoDataFoundError{})
}

func TestUpdateUserProviderIDHandling(t *testing.T) {
	// This test and its subtests are intentionally not parallel: some subtests use SetupGroupMock,
	// which mutates the process-global localentries options. Running concurrently with other tests
	// that read those options (e.g. via UpdateUser) would race on them.

	newUser := func(name, providerID string, groups ...types.GroupInfo) types.UserInfo {
		return types.UserInfo{
			Name:                               name,
			ProviderUsername:                   name,
			Gecos:                              "gecos for " + name,
			Dir:                                "/home/" + name,
			Shell:                              "/bin/bash",
			BrokerID:                           "broker-id",
			ProviderID:                         providerID,
			RequireStableProviderIDForNewUsers: true,
			Groups:                             groups,
		}
	}

	t.Run("Persist_providerid_on_first_post_migration_login", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		err = m.UpdateUser(newUser("user1@example.com", "providerid-user1"))
		require.NoError(t, err, "UpdateUser should not return an error, but did")

		got, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "UserByName should not return an error, but did")
		require.Equal(t, "providerid-user1", got.ProviderID, "provider ID should be persisted")
	})

	t.Run("Reject_mismatched_provider_username_when_binding_legacy_account", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		user := newUser("user1@example.com", "unexpected-provider-id")
		user.ProviderUsername = "other@example.com"
		err = m.UpdateUser(user)
		require.ErrorContains(t, err, "conflicts with the stored identity",
			"a first provider ID must match the legacy provider username")

		stored, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "the legacy account should remain readable")
		require.Empty(t, stored.ProviderID, "a rejected identity must not be bound to the legacy account")
	})

	t.Run("Reject_provider_username_change_without_provider_id", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		_, err = m.ResolveAuthenticatedIdentity("user1@example.com", "broker-id", "", "other@example.com", "user1@example.com")
		require.ErrorContains(t, err, "conflicts with the stored identity",
			"a broker without a provider ID must not rename the stored identity")

		_, err = m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "user1@example.com", ProviderUsername: "other@example.com", BrokerID: "broker-id",
		})
		require.ErrorContains(t, err, "conflicts with the stored identity",
			"an ID-less login must not rename a user that has a stored provider ID")

		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "user1@example.com", ProviderUsername: "user1@example.com", BrokerID: "broker-id",
		})
		require.NoError(t, err, "an unchanged provider username without a provider ID must still be accepted")
		require.Equal(t, uint32(1111), updated.UID)

		stored, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err)
		require.Equal(t, "providerid-user1", stored.ProviderID)
		require.Equal(t, "user1@example.com", stored.ProviderUsername)
	})

	t.Run("Allow_first_login_from_v2_broker_without_provider_id", func(t *testing.T) {
		m := newManagerForTests(t, t.TempDir())
		username := "legacy-user@example.com"

		user := newUser(username, "")
		user.RequireStableProviderIDForNewUsers = false
		err := m.UpdateUser(user)
		require.NoError(t, err, "an API v2 broker may omit the provider ID")

		got, err := userstestutils.DBManager(m).UserByName(username)
		require.NoError(t, err)
		require.Equal(t, "broker-id", got.BrokerID)
		require.Empty(t, got.ProviderID)

		require.NoError(t, m.UpdateUser(user), "the legacy user must be able to log in again")
		user.ProviderUsername = "renamed-user@example.com"
		require.ErrorContains(t, m.UpdateUser(user), "conflicts with the stored identity",
			"allowing legacy users must not allow an unverified provider rename")
	})

	t.Run("Preserve_unix_name_when_provider_username_changes", func(t *testing.T) {
		destGroupFile := localgroupstestutils.SetupGroupMock(t,
			filepath.Join("testdata", "groups", "single_localgroup_user1.group"))

		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid_and_local_group.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		oldUser, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "UserByName should not return an error, but did")

		err = m.UpdateUser(newUser("newuser1@example.com", "providerid-user1", types.GroupInfo{Name: "localgroup1", UGID: ""}))
		require.NoError(t, err, "UpdateUser should not return an error, but did")

		updated, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "Unix username should remain unchanged")
		require.Equal(t, oldUser.UID, updated.UID, "UID should be preserved")
		require.Equal(t, "providerid-user1", updated.ProviderID, "provider ID should be preserved")
		require.Equal(t, "newuser1@example.com", updated.ProviderUsername, "provider username should be updated")
		_, err = m.UserByName("newuser1@example.com")
		require.Error(t, err, "provider username should not become the Unix username")

		_, _, localGroups, err := userstestutils.DBManager(m).UserWithGroups("user1@example.com")
		require.NoError(t, err, "could not read the user's local groups")
		require.Equal(t, []string{"localgroup1"}, localGroups,
			"local group membership should remain tied to the Unix username")
		require.NoFileExists(t, destGroupFile,
			"an unchanged local membership should not trigger a group-file rewrite")
	})

	t.Run("Rename_onto_an_existing_different_username_fails_gracefully", func(t *testing.T) {
		// An IdP-side email change can land on a login name that already belongs to a different
		// account. The provider ID must not cause that alias to be attached to another user.
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "two_users_with_providerid_and_local_group.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		// user1 (matched by providerid-user1) changes its provider username to one owned by
		// newuser1 (uid 2222, providerid-newuser1).
		err = m.UpdateUser(newUser("newuser1@example.com", "providerid-user1"))
		require.Error(t, err, "colliding with another account's login name must fail")
		require.Contains(t, err.Error(), `authenticated provider username "newuser1@example.com" conflicts with the selected account`,
			"the failure must identify the conflicting login name")

		// Both original users must survive intact (no partial corruption from the failed rename).
		user1, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "the original user1 must still exist")
		require.Equal(t, "providerid-user1", user1.ProviderID, "user1 keeps its provider ID")
		require.Equal(t, uint32(1111), user1.UID, "user1 keeps its UID")

		newuser1, err := userstestutils.DBManager(m).UserByName("newuser1@example.com")
		require.NoError(t, err, "the colliding newuser1 must still exist")
		require.Equal(t, uint32(2222), newuser1.UID, "newuser1 keeps its UID")
	})

	t.Run("Keep_stored_provider_username_when_new_alias_is_used_by_another_user", func(t *testing.T) {
		m := newManagerForTests(t, t.TempDir())

		nameOwner := newUser("name-owner", "providerid-name-owner")
		nameOwner.ProviderUsername = "name-owner-alias"
		require.NoError(t, m.UpdateUser(nameOwner))

		providerUsernameOwner := newUser("provider-username-owner", "providerid-provider-username-owner")
		providerUsernameOwner.ProviderUsername = "provider-username-alias"
		require.NoError(t, m.UpdateUser(providerUsernameOwner))

		incoming := newUser("name-owner", "providerid-name-owner")
		incoming.ProviderUsername = "provider-username-alias"
		_, err := m.UpdateAuthenticatedUser(incoming)
		require.NoError(t, err,
			"a stable identity should not be blocked by a colliding new alias")

		storedNameOwner, err := userstestutils.DBManager(m).UserByName("name-owner")
		require.NoError(t, err)
		require.Equal(t, "name-owner-alias", storedNameOwner.ProviderUsername,
			"keep the existing login alias when the new one belongs to another user")

		storedAliasOwner, err := userstestutils.DBManager(m).UserByName("provider-username-owner")
		require.NoError(t, err)
		require.Equal(t, "provider-username-alias", storedAliasOwner.ProviderUsername,
			"the conflicting account must retain its username")
	})

	t.Run("Preserve_locked_state_across_providerid_rename", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		// An admin disables the account.
		err = m.LockUser("user1@example.com")
		require.NoError(t, err, "Setup: LockUser should not return an error")

		// The user's email changes at the IdP and they log in under the new name. The provider ID still
		// matches, so authd updates the alias on the existing locked row.
		err = m.UpdateUser(newUser("newuser1@example.com", "providerid-user1"))
		require.NoError(t, err, "UpdateUser should not return an error, but did")

		// The lock must survive the rename: a disabled account must not be silently re-enabled by an
		// IdP-side username change.
		updated, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "Unix username should remain")
		require.Equal(t, "newuser1@example.com", updated.ProviderUsername)
		require.True(t, updated.Locked, "locked state must be preserved across a provider username change")

		lockedIdentity, err := m.LoginIdentityByName("newuser1@example.com")
		require.NoError(t, err, "LoginIdentityByName should not return an error")
		require.True(t, lockedIdentity.Locked, "the provider username must resolve to the locked account")
	})

	t.Run("Keep_stored_provider_username_when_the_new_one_is_used_by_a_system_account", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		for range 3 {
			u := newUser("user1@example.com", "providerid-user1")
			u.ProviderUsername = "root"
			identity, err := m.ResolveAuthenticatedIdentity(u.Name, u.BrokerID, u.ProviderID, u.ProviderUsername, u.Name)
			require.NoError(t, err)
			updated, err := m.UpdateAuthenticatedUser(u)
			require.NoError(t, err, "a conflicting provider alias must not block an existing account's login")
			require.Equal(t, identity.UID, updated.UID)
			require.Equal(t, "user1@example.com", updated.ProviderUsername)
		}

		stored, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err)
		require.Equal(t, "user1@example.com", stored.ProviderUsername,
			"a rejected alias must not change the stored identity")
	})

	t.Run("Reject_new_user_with_provider_username_used_by_a_system_account", func(t *testing.T) {
		m := newManagerForTests(t, t.TempDir())

		u := newUser("newuser@example.com", "providerid-newuser")
		u.ProviderUsername = "root"
		_, err := m.UpdateAuthenticatedUser(u)
		require.ErrorContains(t, err, "already used by a system user",
			"a provider alias must not shadow a local system account")

		_, err = userstestutils.DBManager(m).UserByName(u.Name)
		require.ErrorIs(t, err, db.NoDataFoundError{}, "a rejected new user must not be stored")
	})

	t.Run("Keep_old_username_in_local_groups_when_rename_fails", func(t *testing.T) {
		destGroupFile := localgroupstestutils.SetupGroupMock(t,
			filepath.Join("testdata", "groups", "single_localgroup_user1.group"))

		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "two_users_with_providerid_and_local_group.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		// Changing the provider username to newuser1@example.com must fail because that login name
		// already belongs to a different account. The existing local group membership must remain.
		err = m.UpdateUser(newUser("newuser1@example.com", "providerid-user1", types.GroupInfo{Name: "localgroup1", UGID: ""}))
		require.Error(t, err, "UpdateUser should return an error when the rename collides with an existing user")

		stillThere, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "old username should still exist after the failed rename")
		require.Equal(t, "providerid-user1", stillThere.ProviderID, "old user should keep its provider ID")

		// The group file must not have been mutated at all: no membership was rewritten or removed,
		// so the old user remains in localgroup1 exactly as before.
		require.NoFileExists(t, destGroupFile,
			"local groups must not be modified when the rename fails")
	})

	t.Run("Provider_ID_match_is_scoped_by_broker", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir, users.WithIDGenerator(&users.IDGeneratorMock{
			UIDsToGenerate: []uint32{2222},
			GIDsToGenerate: []uint32{22222},
		}))

		userFromOtherBroker := newUser("newuser1@example.com", "providerid-user1")
		userFromOtherBroker.BrokerID = "other-broker-id"
		err = m.UpdateUser(userFromOtherBroker)
		require.NoError(t, err, "UpdateUser should not return an error, but did")

		oldUser, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "old username should still exist")
		require.Equal(t, "broker-id", oldUser.BrokerID, "old user should keep its broker ID")

		newUser, err := userstestutils.DBManager(m).UserByName("newuser1@example.com")
		require.NoError(t, err, "new username should exist")
		require.Equal(t, "other-broker-id", newUser.BrokerID, "new user should use its broker ID")
		require.Equal(t, "providerid-user1", newUser.ProviderID, "provider ID should be allowed under another broker")
	})

	t.Run("Preserve_providerid_when_broker_does_not_return_it", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		err = m.UpdateUser(newUser("user1@example.com", ""))
		require.NoError(t, err, "UpdateUser should not return an error, but did")

		got, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "UserByName should not return an error, but did")
		require.Equal(t, "providerid-user1", got.ProviderID, "provider ID should be preserved when broker does not return it")
	})

	t.Run("Reject_login_with_a_different_broker", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		userFromOtherBroker := newUser("user1@example.com", "providerid-user1")
		userFromOtherBroker.BrokerID = "other-broker-id"
		err = m.UpdateUser(userFromOtherBroker)
		require.Error(t, err, "UpdateUser should reject a login with a different broker")

		got, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "UserByName should not return an error, but did")
		require.Equal(t, "broker-id", got.BrokerID, "user should remain bound to its original broker")
	})

	t.Run("Reject_reassigned_username", func(t *testing.T) {
		destGroupFile := localgroupstestutils.SetupGroupMock(t,
			filepath.Join("testdata", "groups", "single_localgroup_user1.group"))
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid_and_local_group.db.yaml"), dbDir)
		require.NoError(t, err)
		m := newManagerForTests(t, dbDir)
		dbManager := userstestutils.DBManager(m)
		oldUser, oldGroups, oldLocalGroups, err := dbManager.UserWithGroups("user1@example.com")
		require.NoError(t, err)
		require.False(t, oldUser.Locked)

		err = m.UpdateUser(newUser(oldUser.Name, "replacement-account"))
		require.ErrorContains(t, err, "conflicts with the stored identity")

		gotUser, gotGroups, gotLocalGroups, err := dbManager.UserWithGroups(oldUser.Name)
		require.NoError(t, err)
		require.Equal(t, oldUser, gotUser, "the UID, home and original identity must not change")
		require.Equal(t, oldGroups, gotGroups)
		require.Equal(t, oldLocalGroups, gotLocalGroups)
		require.NoFileExists(t, destGroupFile, "local groups must not be modified")
	})

	t.Run("Database_rejects_reassigned_username", func(t *testing.T) {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group_with_providerid.db.yaml"), dbDir)
		require.NoError(t, err)
		m := newManagerForTests(t, dbDir)
		dbManager := userstestutils.DBManager(m)
		oldUser, groups, localGroups, err := dbManager.UserWithGroups("user1@example.com")
		require.NoError(t, err)
		replacement := oldUser
		replacement.ProviderID = "replacement-account"

		err = dbManager.UpdateUserEntry(replacement, groups, localGroups)
		require.ErrorContains(t, err, "already bound to a different provider ID")
		got, err := dbManager.UserByName(oldUser.Name)
		require.NoError(t, err)
		require.Equal(t, oldUser, got)
	})

	t.Run("Rename_user_whose_private_group_has_ugid_equal_to_name", func(t *testing.T) {
		// The private group is keyed by the Unix name and must not change when the
		// provider username changes.
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_with_private_group_ugid_equals_name.db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		err = m.UpdateUser(newUser("newuser1@example.com", "providerid-user1"))
		require.NoError(t, err, "UpdateUser should preserve the canonical private group")

		user, err := userstestutils.DBManager(m).UserByName("user1@example.com")
		require.NoError(t, err, "canonical username should remain after the provider rename")
		require.Equal(t, "newuser1@example.com", user.ProviderUsername)

		_, err = m.UserByName("newuser1@example.com")
		require.Error(t, err, "provider username must not replace the Unix name")
	})

	t.Run("Reject_new_API_v3_user_without_provider_ID", func(t *testing.T) {
		dbDir := t.TempDir()
		m := newManagerForTests(t, dbDir)

		err := m.UpdateUser(newUser("brandnew@example.com", ""))
		require.Error(t, err, "UpdateUser should reject a new broker user without a provider ID")

		_, err = m.UserByName("brandnew@example.com")
		require.Error(t, err, "user without a provider ID should not have been created")
	})

	t.Run("Reject_provider_ID_without_broker_ID", func(t *testing.T) {
		dbDir := t.TempDir()
		m := newManagerForTests(t, dbDir)

		u := newUser("brandnew@example.com", "providerid-brandnew")
		u.BrokerID = ""
		err := m.UpdateUser(u)
		require.Error(t, err, "UpdateUser should reject a provider ID that is not scoped by a broker ID")
		require.Contains(t, err.Error(), "not scoped by a broker ID")

		_, err = m.UserByName("brandnew@example.com")
		require.Error(t, err, "user with unscoped provider ID should not have been created")
	})
}

func TestRegisterUserPreauth(t *testing.T) {
	t.Parallel()

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	userCases := map[string]userCase{
		"user1":                   {UserInfo: types.UserInfo{Name: "user1@example.com"}, UID: 1111},
		"nameless":                {UID: 1111},
		"same-name-different-uid": {UserInfo: types.UserInfo{Name: "user1@example.com"}, UID: 3333},
		"user-exists-on-system":   {UserInfo: types.UserInfo{Name: "root"}, UID: 1111},
	}

	tests := map[string]struct {
		userCase string

		dbFile string

		wantUserInDB bool
		wantErr      bool
	}{
		"Successfully_update_user": {},
		"Successfully_if_user_already_exists_on_db": {
			userCase: "same-name-different-uid", dbFile: "one_user_and_group", wantUserInDB: true,
		},

		"Error_if_user_has_no_username":  {userCase: "nameless", wantErr: true},
		"Error_if_user_exists_on_system": {userCase: "user-exists-on-system", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tc.userCase == "" {
				tc.userCase = "user1"
			}

			user := userCases[tc.userCase]

			dbDir := t.TempDir()
			if tc.dbFile != "" {
				err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
				require.NoError(t, err, "Setup: could not create database from testdata")
			}

			managerOpts := []users.Option{
				users.WithIDGenerator(&users.IDGeneratorMock{
					UIDsToGenerate: []uint32{user.UID},
				}),
			}
			m := newManagerForTests(t, dbDir, managerOpts...)

			uid, err := m.RegisterUserPreAuth(user.Name)

			requireErrorAssertions(t, err, nil, tc.wantErr)
			if tc.wantErr {
				return
			}

			_, err = m.UserByName(user.Name)
			if tc.wantUserInDB {
				require.NoError(t, err, "UserByName should not return an error, but did")
			} else {
				require.Error(t, err, "UserByName should return an error, but did not")
			}

			newUser, err := m.UserByID(uid)
			require.NoError(t, err, "UserByID should not return an error, but did")

			require.Equal(t, uid, newUser.UID, "UID should not have changed")

			if tc.wantUserInDB {
				require.Equal(t, user.Name, newUser.Name, "User name does not match")
			} else {
				require.True(t, strings.HasPrefix(newUser.Name, tempentries.UserPrefix),
					"Pre-auth users should have %q as prefix: %q", tempentries.UserPrefix,
					newUser.Name)
				newUser.Name = tempentries.UserPrefix + "-{{random-suffix}}"
			}

			golden.CheckOrUpdateYAML(t, newUser)
		})
	}
}

func TestConcurrentUserUpdate(t *testing.T) {
	t.Parallel()

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	const nIterations = 100
	const preAuthIterations = 3
	const perUserGroups = 3
	const userUpdateRetries = 3

	dbDir := t.TempDir()
	const dbFile = "one_user_and_group_with_matching_gid"
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	const registeredUserPrefix = "authd-test-maybe-pre-check-user"

	lockedEntries, entriesUnlock, err := localentries.WithUserDBLock()
	require.NoError(t, err, "Failed to lock the local entries")
	systemPasswd, err := lockedEntries.GetUserEntries()
	require.NoError(t, err, "GetPasswdEntries should not fail but it did")
	systemGroups, err := lockedEntries.GetGroupEntries()
	require.NoError(t, err, "GetGroupEntries should not fail but it did")

	err = entriesUnlock()
	require.NoError(t, err, "entriesUnlock should not fail to unlock the local entries")

	idGenerator := &users.IDGenerator{
		UIDMin: 0,
		//nolint: gosec // we're in tests, overflow is very unlikely to happen.
		UIDMax: uint32(len(systemPasswd)) + nIterations*preAuthIterations + uint32(len(systemGroups)),
		GIDMin: 0,
		//nolint: gosec // we're in tests, overflow is very unlikely to happen.
		GIDMax: uint32(len(systemGroups)) + nIterations*perUserGroups + uint32(len(systemGroups)),
	}
	m := newManagerForTests(t, dbDir, users.WithIDGenerator(idGenerator))

	originalDBUsers, err := m.AllUsers()
	require.NoError(t, err, "AllUsers should not fail but it did")
	originalDBGroups, err := m.AllGroups()
	require.NoError(t, err, "AllGroups should not fail but it did")

	wg := sync.WaitGroup{}
	wg.Add(nIterations)

	// These tests are meant to stress-test in parallel our users manager,
	// this is happening by updating new users or pre-auth some of them
	// using a very limited UID and GID set, to retry more their generation.
	// concurrently so that users gets registered first and then updated.
	// Finally ensure that the generated UIDs and GIDs are not clashing.
	for idx := range nIterations {
		t.Run(fmt.Sprintf("Iteration_%d", idx), func(t *testing.T) {
			t.Parallel()

			t.Logf("Running iteration %d", idx)

			idx := idx
			doPreAuth := idx%3 == 0
			userName := fmt.Sprintf("authd-test-user%d", idx)
			t.Cleanup(wg.Done)

			var preauthUID atomic.Uint32
			// var err error
			if doPreAuth {
				// In the pre-auth case we do even more parallelization, so that
				// the pre-auth happens without a defined order of the actual
				// registration.
				userName = fmt.Sprintf("%s%d", registeredUserPrefix, idx)

				//nolint:thelper // This is actually a test function!
				preAuth := func(t *testing.T) {
					t.Parallel()

					t.Logf("Registering pre-auth user %q", userName)
					uid, err := m.RegisterUserPreAuth(userName)
					require.NoError(t, err, "RegisterPreAuthUser should not fail but it did")
					preauthUID.Store(uid)
					t.Logf("Registered pre-auth user %q with UID %d", userName, uid)
				}

				for i := range preAuthIterations {
					t.Run(fmt.Sprintf("Pre_auth%d", i), preAuth)
				}
			}

			//nolint:thelper // This is actually a test function!
			userUpdate := func(t *testing.T) {
				t.Parallel()

				uid := preauthUID.Load()
				t.Logf("Updating user %q (using UID %d)", userName, uid)
				u := types.UserInfo{
					Name:   userName,
					UID:    uid,
					Dir:    "/home-prefixes/" + userName,
					Shell:  "/usr/sbin/nologin",
					Groups: []types.GroupInfo{{Name: fmt.Sprintf("authd-test-local-group%d", idx)}},
				}

				// One user group matching the user is automatically added by authd.
				for gdx := range perUserGroups - 1 {
					u.Groups = append(u.Groups, types.GroupInfo{
						Name: fmt.Sprintf("authd-test-group%d.%d", idx, gdx),
						UGID: fmt.Sprintf("authd-test-ugid%d.%d", idx, gdx),
					})
				}

				err := m.UpdateUser(u)
				require.NoError(t, err, "UpdateUser should not fail but it did")
				t.Logf("Updated user %q using UID %d", userName, uid)
			}

			testName := "Update_user"
			if doPreAuth {
				testName = "Maybe_finish_registration"
			}

			for i := range userUpdateRetries {
				t.Run(fmt.Sprintf("%s%d", testName, i), userUpdate)
			}
		})
	}

	// Test that adding users with the same name as system users fails
	for _, u := range systemPasswd {
		t.Run(fmt.Sprintf("Error_updating_user_with_name_conflict_%s", u.Name), func(t *testing.T) {
			t.Parallel()

			err := m.UpdateUser(types.UserInfo{
				Name:  u.Name,
				Dir:   "/home-prefixes/" + u.Name,
				Shell: "/usr/sbin/nologin",
			})
			require.Error(t, err, "Updating user %q must fail but it does not", u.Name)
		})
	}

	// Test that adding users with groups with the same name as local groups does not fail (we print a warning instead).
	for idx, g := range systemGroups {
		t.Run(fmt.Sprintf("Allow_updating_user_with_group_name_conflict_%s", g.Name), func(t *testing.T) {
			t.Parallel()

			userName := fmt.Sprintf("%s-with-group-name-conflict%d", registeredUserPrefix, idx)
			err := m.UpdateUser(types.UserInfo{
				Name:  userName,
				Dir:   "/home-prefixes/" + g.Name,
				Shell: "/usr/sbin/nologin",
				Groups: []types.GroupInfo{{
					Name: g.Name,
					UGID: fmt.Sprintf("authd-test-ugid-for-%s", g.Name),
				}, {
					Name: fmt.Sprintf("authd-test-local-group%d", idx),
				}},
			})
			// UpdateUser call should pass although the user would not be added to the system group
			require.NoError(t, err, "Updating user %q with group name conflict %q should not fail but it did", userName, g.Name)
		})
	}

	t.Run("Database_checks", func(t *testing.T) {
		t.Parallel()

		// Wait for the other tests to be completed, not using t.Cleanup here
		// since this is actually a test.
		wg.Wait()

		// This includes the extra user that was already in the DB and the
		// users registered via non-local groups loop.
		users, err := m.AllUsers()
		require.NoError(t, err, "AllUsers should not fail but it did")
		require.Len(t, users, nIterations+1+len(systemGroups), "Number of registered users mismatch")

		// This includes the extra group that was already in the DB and the
		// private groups for users registered via the non-local groups loop.
		groups, err := m.AllGroups()
		require.NoError(t, err, "AllGroups should not fail but it did")
		require.Len(t, groups, nIterations*3+1+len(systemGroups), "Number of registered groups mismatch")

		lockedEntries, entriesUnlock, err := localentries.WithUserDBLock()
		require.NoError(t, err, "Failed to lock the local entries")
		defer func() {
			err := entriesUnlock()
			require.NoError(t, err, "entriesUnlock should not fail to unlock the local entries")
		}()

		localPasswd, err := lockedEntries.GetUserEntries()
		require.NoError(t, err, "GetPasswdEntries should not fail but it did")
		localGroups, err := lockedEntries.GetGroupEntries()
		require.NoError(t, err, "GetGroupEntries should not fail but it did")

		uniqueUIDs := make(map[uint32]types.UserEntry)
		uniqueGIDs := make(map[uint32]string)

		for _, u := range users {
			require.NotZero(t, u.UID, "No user should have the UID equal to zero, but %q has", u.Name)
			require.Equal(t, u.UID, u.GID, "GID does not match UID for user %q", u.Name)

			old, ok := uniqueUIDs[u.UID]
			require.False(t, ok,
				"UID %d must be unique across entries, but it's used both %q and %q",
				u.UID, u.Name, old)
			uniqueUIDs[u.UID] = u
			require.Equal(t, int(u.UID), int(u.GID), "User %q UID should match its GID", u.Name)

			if slices.ContainsFunc(originalDBUsers, func(dbU types.UserEntry) bool {
				return dbU.UID == u.UID && dbU.Name == u.Name
			}) {
				// Ignore the local user checks for users already in the DB.
				continue
			}

			require.GreaterOrEqual(t, u.UID, idGenerator.UIDMin,
				"Generated UID should be an ID greater or equal to the minimum")
			require.LessOrEqual(t, u.UID, idGenerator.UIDMax,
				"Generate UID should be an ID less or equal to the maximum")

			localgroups, err := m.DB().UserLocalGroups(u.UID)
			require.NoError(t, err, "UserLocalGroups for %q should not fail but it did", u.Name)
			require.Len(t, localgroups, 1,
				"Number of registered local groups for %q mismatch", u.Name)

			isLocal := slices.ContainsFunc(localPasswd, func(lu types.UserEntry) bool {
				return lu.UID == u.UID
			})
			require.False(t, isLocal, "UID %d for user %q should not be a local user ID but it is",
				u.UID, u.Name)
		}

		for _, g := range groups {
			require.NotZero(t, g.GID, "No group should have the GID equal to zero, but %q has", g.Name)

			old, ok := uniqueGIDs[g.GID]
			require.False(t, ok, "GID %d must be unique across entries, but it's used both %q and %q",
				g.GID, g.Name, old)
			uniqueGIDs[g.GID] = g.Name

			u, ok := uniqueUIDs[g.GID]
			if ok {
				require.Equal(t, int(g.GID), int(u.GID),
					"Group %q can only match its user, not to %q", g.Name, u.Name)
			}

			isLocal := slices.ContainsFunc(localGroups, func(lg types.GroupEntry) bool {
				return lg.GID == g.GID
			})
			require.False(t, isLocal, "GID %d for group %q should not be a local user GID but it is",
				g.GID, g.Name)

			if slices.ContainsFunc(originalDBGroups, func(dbU types.GroupEntry) bool {
				return dbU.GID == g.GID && dbU.Name == g.Name
			}) {
				// Ignore the local user checks for users already in the DB.
				continue
			}

			require.GreaterOrEqual(t, g.GID, idGenerator.GIDMin,
				"Generated GID should be an ID greater or equal to the minimum")
			// The GID of user private groups is set to the same value as the UID, even if GIDMax is smaller,
			// so we need to check that the generated GID is less or equal to the maximum between GIDMax and UIDMax.
			gidMax := max(idGenerator.GIDMax, idGenerator.UIDMax)
			require.LessOrEqual(t, g.GID, gidMax,
				"Generate GID should be an ID less or equal to the maximum")
		}
	})
}

func TestUpdateWhenNoMoreIDsAreAvailable(t *testing.T) {
	t.Parallel()

	const maxIDs = uint32(10)

	tests := map[string]struct {
		idGenerator users.IDGeneratorIface
	}{
		"Errors_after_registering_the_max_amount_of_users_for_lower_IDs": {
			idGenerator: &users.IDGenerator{
				UIDMin: 0,
				UIDMax: 0 + maxIDs - 1,
				GIDMin: 0,
				GIDMax: 0 + maxIDs - 1,
			},
		},
		"Errors_after_registering_the_max_amount_of_users_for_highest_IDs": {
			idGenerator: &users.IDGenerator{
				UIDMin: math.MaxUint32 - maxIDs + 1,
				UIDMax: math.MaxUint32,
				GIDMin: math.MaxUint32 - maxIDs + 1,
				GIDMax: math.MaxUint32,
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			const dbFile = "one_user_and_group_with_matching_gid"
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir, users.WithIDGenerator(tc.idGenerator))

			// Let'ts fill the manager first...
			for idx := range maxIDs {
				userName := fmt.Sprintf("authd-test-lucky-user-%d", idx)
				t.Logf("Updating user %q", userName)

				err := m.UpdateUser(types.UserInfo{
					Name:  userName,
					Dir:   "/home-prefixes/" + userName,
					Shell: "/usr/sbin/nologin",
				})

				// We do not care about the return value now...
				t.Logf("UpdateUser for %q exited with %v", userName, err)
			}

			// Now try to add more users, we must fail for all of them.
			for idx := range maxIDs {
				t.Run(fmt.Sprintf("Adding_more_users%d", idx), func(t *testing.T) {
					t.Parallel()

					userName := fmt.Sprintf("authd-test-unlucky-user-%d", idx)
					t.Logf("Updating user %q", userName)

					err := m.UpdateUser(types.UserInfo{
						Name:  userName,
						Dir:   "/home-prefixes/" + userName,
						Shell: "/usr/sbin/nologin",
					})

					require.Error(t, err, "UpdateUser should have failed for %q", userName)
				})
			}
		})
	}
}

func TestDeleteUser(t *testing.T) {
	tests := map[string]struct {
		username string
		dbFile   string

		localGroupsFile string
		removeHome      bool

		wantErr     bool
		wantErrType error
	}{
		"Successfully_delete_user":                                   {},
		"Successfully_delete_user_removes_them_from_local_groups":    {localGroupsFile: "users_in_groups.group"},
		"Successfully_delete_user_keeps_other_users_in_shared_group": {username: "user2@example.com"},
		"Successfully_delete_user_keeps_primary_group_if_other_users_still_use_it": {
			username: "user1@example.com",
			dbFile:   "multiple_users_shared_primary_group_with_tmp_home",
		},
		"Successfully_delete_user_and_remove_home": {removeHome: true},

		"Error_if_user_does_not_exist": {username: "doesnotexist@example.com", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			groupFile := tc.localGroupsFile
			if tc.localGroupsFile == "" {
				groupFile = "empty.group"
			}
			destGroupFile := localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", groupFile))

			if tc.username == "" {
				tc.username = "user1@example.com"
			}

			dbDir := t.TempDir()
			dbFile := tc.dbFile
			if dbFile == "" {
				dbFile = "multiple_users_and_groups_with_tmp_home"
			}
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			var userHome string
			if tc.username != "doesnotexist@example.com" {
				user, err := m.UserByName(tc.username)
				require.NoError(t, err, "Setup: could not look up user")
				userHome = user.Dir
				if userHome != "" {
					err = os.MkdirAll(userHome, 0o700)
					require.NoError(t, err, "Setup: could not create home directory for %s", tc.username)
				}
			}
			// We expect db file to have user home directories under
			// /tmp/authd-delete-user-test to keep the cleanup logic simple
			t.Cleanup(func() { _ = os.RemoveAll("/tmp/authd-delete-user-test/") })

			_, err = m.DeleteUser(tc.username, tc.removeHome)
			log.Debugf(context.Background(), "DeleteUser error: %v", err)

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			if tc.removeHome {
				require.NoDirExists(t, userHome, "Home directory should have been removed")
			} else {
				require.DirExists(t, userHome, "Home directory should still exist")
			}

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)

			localgroupstestutils.RequireGroupFile(t, destGroupFile, golden.Path(t))
		})
	}
}

func TestDeleteGroup(t *testing.T) {
	tests := map[string]struct {
		groupname string
		dbFile    string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_delete_group_keeps_its_members_in_the_db":       {groupname: "nonprimarygroup", dbFile: "multiple_users_and_groups_with_non_primary_group"},
		"Successfully_delete_shared_group_leaves_other_groups_intact": {groupname: "commongroup", dbFile: "multiple_users_and_groups"},

		"Error_if_group_does_not_exist":                       {groupname: "doesnotexist", dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
		"Error_if_group_is_primary_group_of_an_existing_user": {groupname: "group1", dbFile: "multiple_users_and_groups", wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// We don't care about the output of gpasswd in this test, but we still need to mock it.
			_ = localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "empty.group"))

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			err = m.DeleteGroup(tc.groupname)
			log.Debugf(context.Background(), "DeleteGroup error: %v", err)

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)
		})
	}
}

func TestUsersWithPrimaryGroup(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		gid uint32

		wantErr bool
	}{
		"Returns_users_for_which_the_group_is_primary":             {gid: 11111},
		"Returns_empty_slice_when_no_user_has_it_as_primary":       {gid: 88888},
		"Returns_empty_slice_for_shared_group_that_is_not_primary": {gid: 99999},
		"Returns_multiple_users_when_group_is_primary_for_several": {gid: 55555},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "group_primary_check.db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			got, err := m.UsersWithPrimaryGroup(tc.gid)

			requireErrorAssertions(t, err, nil, tc.wantErr)
			if tc.wantErr {
				return
			}

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

//nolint:dupl // This is not a duplicate test
func TestLockUser(t *testing.T) {
	tests := map[string]struct {
		username string

		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_lock_user": {},

		"Error_if_user_does_not_exist": {username: "doesnotexist", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// We don't care about the output of gpasswd in this test, but we still need to mock it.
			_ = localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "empty.group"))

			if tc.username == "" {
				tc.username = "user1@example.com"
			}
			if tc.dbFile == "" {
				tc.dbFile = "multiple_users_and_groups"
			}

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			err = m.LockUser(tc.username)

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)
		})
	}
}

//nolint:dupl // This is not a duplicate test
func TestUnlockUser(t *testing.T) {
	tests := map[string]struct {
		username string

		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_enable_user": {},

		"Error_if_user_does_not_exist": {username: "doesnotexist", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// We don't care about the output of gpasswd in this test, but we still need to mock it.
			_ = localgroupstestutils.SetupGroupMock(t, filepath.Join("testdata", "groups", "empty.group"))

			if tc.username == "" {
				tc.username = "user1@example.com"
			}
			if tc.dbFile == "" {
				tc.dbFile = "locked_user"
			}

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			err = m.UnlockUser(tc.username)

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			got, err := db.Z_ForTests_DumpNormalizedYAML(userstestutils.DBManager(m))
			require.NoError(t, err, "Created database should be valid yaml content")

			golden.CheckOrUpdate(t, got)
		})
	}
}

func TestUserByIDAndName(t *testing.T) {
	t.Parallel()

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	tests := map[string]struct {
		uid        uint32
		username   string
		dbFile     string
		isTempUser bool

		wantErr     bool
		wantErrType error
	}{
		"Successfully_get_user_by_ID":           {uid: 1111, dbFile: "multiple_users_and_groups"},
		"Successfully_get_user_by_name":         {username: "user1@example.com", dbFile: "multiple_users_and_groups"},
		"Successfully_get_temporary_user_by_ID": {dbFile: "multiple_users_and_groups", isTempUser: true},

		"Error_if_user_does_not_exist_-_by_ID":   {uid: 0, dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
		"Error_if_user_does_not_exist_-_by_name": {username: "doesnotexist", dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			if tc.isTempUser {
				tc.uid, err = m.RegisterUserPreAuth("tempuser1@example.com")
				require.NoError(t, err, "RegisterUser should not return an error, but did")
			}

			var user types.UserEntry
			if tc.username != "" {
				user, err = m.UserByName(tc.username)
			} else {
				user, err = m.UserByID(tc.uid)
			}

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			// Registering a temporary user creates it with a random UID, GID, and gecos, so we have to make it
			// deterministic before comparing it with the golden file
			if tc.isTempUser {
				require.True(t, strings.HasPrefix(user.Name, tempentries.UserPrefix))
				user.Name = tempentries.UserPrefix + "{{random-suffix}}"
				require.Equal(t, tc.uid, user.UID)
				user.UID = 0
				require.Equal(t, tc.uid, user.GID)
				user.GID = 0
				require.NotEmpty(t, user.Gecos)
				user.Gecos = ""
			}

			golden.CheckOrUpdateYAML(t, user)
		})
	}
}

func TestGroupByNameCaseInsensitive(t *testing.T) {
	t.Parallel()

	m := newManagerForTests(t, t.TempDir())
	const name = "case-group-owner"
	const alias = "case.group.owner@example.com"
	require.NoError(t, m.UpdateUser(types.UserInfo{
		Name: name, ProviderUsername: alias, BrokerID: "broker-id", ProviderID: "subject",
	}))

	for _, lookup := range []string{name, strings.ToUpper(name), alias, strings.ToUpper(alias)} {
		group, err := m.GroupByName(lookup)
		require.NoError(t, err, "GroupByName(%q)", lookup)
		require.Equal(t, name, group.Name)
	}
}

func TestAllUsers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_get_all_users": {dbFile: "multiple_users_and_groups"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir)

			got, err := m.AllUsers()

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestGroupByIDAndName(t *testing.T) {
	t.Parallel()

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	tests := map[string]struct {
		gid         uint32
		groupname   string
		dbFile      string
		preAuthUser string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_get_group_by_ID":                  {gid: 11111, dbFile: "multiple_users_and_groups"},
		"Successfully_get_group_by_ID_for_preauth_user": {preAuthUser: "hello-authd", dbFile: "multiple_users_and_groups"},
		"Successfully_get_group_by_name":                {groupname: "group1", dbFile: "multiple_users_and_groups"},

		"Error_if_group_does_not_exist_-_by_ID":   {gid: 0, dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
		"Error_if_group_does_not_exist_-_by_name": {groupname: "doesnotexist", dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")
			m := newManagerForTests(t, dbDir, users.WithIDGenerator(&users.IDGeneratorMock{
				UIDsToGenerate: []uint32{12345},
				GIDsToGenerate: []uint32{12345},
			}))

			if tc.preAuthUser != "" {
				tc.gid, err = m.RegisterUserPreAuth(tc.preAuthUser)
				require.NoError(t, err, "RegisterUserPreAuth should not fail for %q, but it did",
					tc.preAuthUser)
			}

			var group types.GroupEntry
			if tc.groupname != "" {
				group, err = m.GroupByName(tc.groupname)
			} else {
				group, err = m.GroupByID(tc.gid)
			}

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			if tc.preAuthUser != "" {
				require.True(t, strings.HasPrefix(group.Name, tempentries.UserPrefix),
					"Pre-auth user group should have %q as prefix: %q", tempentries.UserPrefix,
					group.Name)
				group.Name = tempentries.UserPrefix + "-{{RANDOM_ID}}"

				require.Len(t, group.Users, 1, "Users length mismatch")
				require.True(t, strings.HasPrefix(group.Users[0], tempentries.UserPrefix),
					"Pre-auth user should have %q as prefix: %q", tempentries.UserPrefix,
					group.Users[0])
				group.Users[0] = tempentries.UserPrefix + "-{{RANDOM_ID}}"
			}

			golden.CheckOrUpdateYAML(t, group)
		})
	}
}

func TestAllGroups(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_get_all_groups": {dbFile: "multiple_users_and_groups"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			got, err := m.AllGroups()

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestShadowByName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		username string
		dbFile   string

		wantErr     bool
		wantErrType error
	}{
		"Successfully_get_shadow_by_name": {username: "user1@example.com", dbFile: "multiple_users_and_groups"},

		"Error_if_shadow_does_not_exist": {username: "doesnotexist", dbFile: "multiple_users_and_groups", wantErrType: db.NoDataFoundError{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			got, err := m.ShadowByName(tc.username)

			requireErrorAssertions(t, err, tc.wantErrType, tc.wantErr)
			if tc.wantErrType != nil || tc.wantErr {
				return
			}

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestAllShadows(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantErr bool
	}{
		"Successfully_get_all_users": {dbFile: "multiple_users_and_groups"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			got, err := m.AllShadows()

			requireErrorAssertions(t, err, nil, tc.wantErr)
			if tc.wantErr {
				return
			}

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestCompareNewUserInfoWithDB(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dbFile string

		wantUserExactMatch map[string]bool
		wantUserNoMatch    map[string]bool
	}{
		"Compare_all_valid_users": {
			dbFile:             "multiple_users_and_groups",
			wantUserExactMatch: map[string]bool{"user1@example.com": true},
		},
		"Compare_all_not_matching_users": {
			dbFile: "multiple_users_and_groups",
			wantUserNoMatch: map[string]bool{
				"user1@example.com": true, "user2@example.com": true, "user3@example.com": true, "userwithoutbroker@example.com": true,
			},
		},
	}
	for name, tc := range tests {
		dbDir := t.TempDir()
		err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", tc.dbFile+".db.yaml"), dbDir)
		require.NoError(t, err, "Setup: could not create database from testdata")

		m := newManagerForTests(t, dbDir)

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			userEntries, err := m.AllUsers()
			require.NoError(t, err, "AllUsers should not fail but it did")

			for _, u := range userEntries {
				testName, _, _ := strings.Cut(u.Name, "@")
				t.Run(testName, func(t *testing.T) {
					t.Parallel()

					u, err := m.GetOldUserInfoFromDB(u.Name)
					require.NoError(t, err, "GetOldUserInfoFromDB should not fail but it did")
					require.NotNil(t, u, "GetOldUserInfoFromDB user should not be nil but it is")

					dbUserInfo := *u
					golden.CheckOrUpdateYAML(t, dbUserInfo,
						golden.WithSuffix("-from-getOldUserInfoFromDB"))

					userInfoFile := filepath.Join("testdata", t.Name())
					content, err := os.ReadFile(userInfoFile)
					require.NoError(t, err, "ReadFile should not fail opening %q", userInfoFile)

					var wantUserInfo types.UserInfo
					err = yaml.Unmarshal(content, &wantUserInfo)
					require.NoError(t, err, "Cannot deserialize user info")

					if tc.wantUserExactMatch[u.Name] {
						require.Equal(t, wantUserInfo, dbUserInfo,
							"User infos be strictly equal, but they are not")
						require.True(t, wantUserInfo.Equals(dbUserInfo),
							"User infos be strictly equal, but they are not")
					} else {
						require.NotEqual(t, wantUserInfo, dbUserInfo,
							"User infos should not be strictly equal, but they are")
						require.False(t, wantUserInfo.Equals(dbUserInfo),
							"User infos should not be strictly equal, but they are")
					}

					got := users.CompareNewUserInfoWithUserInfoFromDB(wantUserInfo, dbUserInfo)
					require.Equal(t, !tc.wantUserNoMatch[u.Name], got,
						"User infos does not respect wanted equality check:"+
							"\nNew: %#v\n Old: %#v", wantUserInfo, dbUserInfo)
				})
			}
		})

		t.Run("not_existing_user", func(t *testing.T) {
			t.Parallel()

			user, err := m.GetOldUserInfoFromDB("ImustNot-exist")
			require.NoError(t, err, "GetOldUserInfoFromDB should not fail but it did")
			require.Nil(t, user, "returned user should be nil, but it was not")
		})
	}
}

func TestDiffNewUserInfoWithDBNormalizesMatchingGroupsWhenGroupCountsDiffer(t *testing.T) {
	t.Parallel()

	userPrivateGroupGID := uint32(11111)
	existingGroupGID := uint32(22222)

	dbUserInfo := types.UserInfo{
		Name:  "user1@example.com",
		UID:   1111,
		Gecos: "User1 gecos",
		Dir:   "/home/user1@example.com",
		Shell: "/bin/bash",
		Groups: []types.GroupInfo{
			{Name: "user1@example.com", UGID: "user1@example.com", GID: &userPrivateGroupGID},
			{Name: "group1@example.com", UGID: "12345678", GID: &existingGroupGID},
		},
	}

	newUserInfo := types.UserInfo{
		Name:  "user1@example.com",
		Gecos: "User1 gecos",
		Dir:   "/home/user1@example.com",
		Shell: "/bin/bash",
		Groups: []types.GroupInfo{
			{Name: "user1@example.com", UGID: "user1@example.com"},
			{Name: "group1@example.com", UGID: "12345678"},
			{Name: "group2@example.com", UGID: "87654321"},
		},
	}

	got := users.DiffNewUserInfoWithUserInfoFromDB(newUserInfo, dbUserInfo)

	require.Equal(t, []string{`group "group2@example.com" added`}, got)
}

func TestRegisterUserPreAuthWhenLocked(t *testing.T) {
	// This cannot be parallel

	userslocking.Z_ForTests_OverrideLockingAsLockedExternally(t, context.Background())
	userslocking.Z_ForTests_SetMaxWaitTime(t, testutils.MultipliedSleepDuration(750*time.Millisecond))

	dbFile := "one_user_and_group"
	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m := newManagerForTests(t, dbDir)

	uid, err := m.RegisterUserPreAuth("locked-user@example.com")
	require.ErrorIs(t, err, userslocking.ErrLock)
	require.Zero(t, uid, "Uid should be unset")
}

func TestRegisterUserPreAuthAfterUnlock(t *testing.T) {
	// This cannot be parallel

	// This test is flaky
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	waitTime := testutils.MultipliedSleepDuration(750 * time.Millisecond)
	lockCtx, lockCancel := context.WithTimeout(context.Background(), waitTime/2)
	t.Cleanup(lockCancel)

	userslocking.Z_ForTests_OverrideLockingAsLockedExternally(t, lockCtx)
	userslocking.Z_ForTests_SetMaxWaitTime(t, waitTime)

	t.Cleanup(func() { _ = userslocking.WriteUnlock() })

	dbFile := "one_user_and_group"
	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m := newManagerForTests(t, dbDir)

	uid, err := m.RegisterUserPreAuth("locked-user@example.com")
	require.NoError(t, err, "Registration should not fail")
	require.NotZero(t, uid, "UID should be set")
}

func TestUpdateUserWhenLocked(t *testing.T) {
	// This cannot be parallel

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	userslocking.Z_ForTests_OverrideLockingAsLockedExternally(t, context.Background())
	userslocking.Z_ForTests_SetMaxWaitTime(t, testutils.MultipliedSleepDuration(750*time.Millisecond))

	dbFile := "one_user_and_group"
	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m := newManagerForTests(t, dbDir)

	err = m.UpdateUser(types.UserInfo{UID: 1234, Name: "test-user@example.com"})
	require.ErrorIs(t, err, userslocking.ErrLock)
}

func TestUpdateUserAfterUnlock(t *testing.T) {
	// This cannot be parallel

	// This test is flaky, see https://github.com/canonical/authd/issues/1120
	if os.Getenv("AUTHD_SKIP_FLAKY_TESTS") != "" {
		t.Skip("skipping flaky test")
	}

	waitTime := testutils.MultipliedSleepDuration(750 * time.Millisecond)
	lockCtx, lockCancel := context.WithTimeout(context.Background(), waitTime/2)
	t.Cleanup(lockCancel)

	userslocking.Z_ForTests_OverrideLockingAsLockedExternally(t, lockCtx)
	userslocking.Z_ForTests_SetMaxWaitTime(t, waitTime)

	t.Cleanup(func() { _ = userslocking.WriteUnlock() })

	dbFile := "one_user_and_group"
	dbDir := t.TempDir()
	err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", dbFile+".db.yaml"), dbDir)
	require.NoError(t, err, "Setup: could not create database from testdata")

	m := newManagerForTests(t, dbDir)

	err = m.UpdateUser(types.UserInfo{UID: 1234, Name: "some-user-test"})
	require.NoError(t, err, "UpdateUser should not fail")
}

func TestSetShell(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		nonExistentUser bool
		emptyUsername   bool
		emptyShell      bool
		shell           string

		wantWarnings int
		wantErr      bool
	}{
		"Successfully_set_shell": {},

		"Warning_if_shell_is_not_in_etc_shells": {
			shell:        "/bin/ls",
			wantWarnings: 1,
		},
		"Warning_if_shell_does_not_exist": {
			shell:        "/doesnotexist",
			wantWarnings: 1,
		},
		"Warning_if_shell_is_directory": {
			shell:        "/etc",
			wantWarnings: 1,
		},
		"Warning_if_shell_is_not_executable": {
			shell:        "/etc/passwd",
			wantWarnings: 1,
		},

		// checkValidPasswdField error cases
		"Error_if_shell_is_empty": {
			emptyShell: true,
			wantErr:    true,
		},
		"Error_if_shell_contains_invalid_utf8": {
			shell:   "/bin/\xff\xfeinvalid",
			wantErr: true,
		},
		"Error_if_shell_contains_colon": {
			shell:   "/bin/sh:bash",
			wantErr: true,
		},
		"Error_if_shell_contains_control_characters": {
			shell:   "/bin/sh\x00",
			wantErr: true,
		},
		"Error_if_shell_contains_control_character_tab": {
			shell:   "/bin/sh\t",
			wantErr: true,
		},
		"Error_if_shell_contains_control_character_newline": {
			shell:   "/bin/sh\n",
			wantErr: true,
		},
		"Error_if_shell_contains_control_character_del": {
			shell:   "/bin/sh\x7f",
			wantErr: true,
		},

		// checkValidShellPath error cases
		"Error_if_shell_is_not_absolute_path": {
			shell:   "bin/sh",
			wantErr: true,
		},
		"Error_if_shell_path_is_not_normalized": {
			shell:   "/bin/../bin/sh",
			wantErr: true,
		},
		"Error_if_shell_path_is_not_normalized_with_dot": {
			shell:   "/bin/./sh",
			wantErr: true,
		},
		"Error_if_shell_path_is_too_long": {
			shell:   "/" + strings.Repeat("a", 4096),
			wantErr: true,
		},

		// other error cases
		"Error_if_user_does_not_exist": {
			nonExistentUser: true,
			wantErr:         true,
		},
		"Error_if_username_is_empty": {
			emptyUsername: true,
			wantErr:       true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group.db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			username := "user1@example.com"
			if tc.nonExistentUser {
				username = "nonexistent"
			} else if tc.emptyUsername {
				username = ""
			}

			shell := "/bin/sh"
			if tc.emptyShell {
				shell = ""
			} else if tc.shell != "" {
				shell = tc.shell
			}

			warnings, err := m.SetShell(username, shell)
			requireErrorAssertions(t, err, nil, tc.wantErr)

			require.Len(t, warnings, tc.wantWarnings, "Number of warnings mismatch")

			if tc.wantErr {
				return
			}

			yamlData, err := db.Z_ForTests_DumpNormalizedYAML(m.DB())
			require.NoError(t, err)
			golden.CheckOrUpdate(t, yamlData, golden.WithPath("db"))

			golden.CheckOrUpdateYAML(t, warnings, golden.WithPath("warnings"))
		})
	}
}

func TestSetHomeDir(t *testing.T) {
	// These tests acquire the user-management write lock and move directories on
	// disk, so they must not run in parallel: the test lock override returns an
	// error immediately when the lock is already held.
	tests := map[string]struct {
		emptyUsername     bool
		nonExistentUser   bool
		relativeNewHome   bool
		createOldHome     bool
		precreateNewHome  bool
		sameAsCurrentHome bool
		busyUser          bool
		newHomeNotAccess  bool
		oldHomeNotAccess  bool
		renameFails       bool
		dbReadOnly        bool

		wantErr      bool
		wantChanged  bool
		wantMoved    bool
		wantWarnings int
	}{
		"Successfully_move_existing_home_dir":  {createOldHome: true, wantChanged: true, wantMoved: true},
		"Update_db_only_when_old_home_missing": {wantChanged: true, wantWarnings: 1},
		"No-op_when_user_already_has_home_dir": {sameAsCurrentHome: true, wantWarnings: 1},

		"Error_when_destination_already_exists":   {createOldHome: true, precreateNewHome: true, wantErr: true},
		"Error_when_path_is_not_absolute":         {relativeNewHome: true, wantErr: true},
		"Error_when_username_is_empty":            {emptyUsername: true, wantErr: true},
		"Error_when_user_does_not_exist":          {nonExistentUser: true, wantErr: true},
		"Error_when_user_is_busy":                 {busyUser: true, createOldHome: true, wantErr: true},
		"Error_when_new_home_path_not_accessible": {newHomeNotAccess: true, createOldHome: true, wantErr: true},
		"Error_when_current_home_not_accessible":  {oldHomeNotAccess: true, wantErr: true},
		"Error_when_rename_fails":                 {renameFails: true, createOldHome: true, wantErr: true},
		"Error_and_rollback_when_db_update_fails": {dbReadOnly: true, createOldHome: true, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dbDir := t.TempDir()
			err := db.Z_ForTests_CreateDBFromYAML(filepath.Join("testdata", "db", "one_user_and_group.db.yaml"), dbDir)
			require.NoError(t, err, "Setup: could not create database from testdata")

			m := newManagerForTests(t, dbDir)

			username := "user1@example.com"
			if tc.nonExistentUser {
				username = "nonexistent@example.com"
			} else if tc.emptyUsername {
				username = ""
			}

			baseDir := t.TempDir()
			oldHome := filepath.Join(baseDir, "old")
			newHome := filepath.Join(baseDir, "new")
			if tc.relativeNewHome {
				newHome = "relative/new"
			}
			if tc.sameAsCurrentHome {
				newHome = oldHome
			}

			// For the "new home not accessible" test, create a parent directory
			// with no permissions so os.Lstat on the new home fails with EACCES.
			if tc.newHomeNotAccess {
				restrictedDir := filepath.Join(baseDir, "restricted")
				require.NoError(t, os.MkdirAll(restrictedDir, 0o000), "Setup: could not create restricted directory")
				newHome = filepath.Join(restrictedDir, "new")
				t.Cleanup(func() { _ = os.Chmod(restrictedDir, 0o700) }) //nolint:gosec // test-only cleanup
			}

			// For the "old home not accessible" test, point the user at a path
			// inside a restricted directory so os.Lstat fails with EACCES.
			if tc.oldHomeNotAccess {
				restrictedDir := filepath.Join(baseDir, "restricted")
				require.NoError(t, os.MkdirAll(restrictedDir, 0o000), "Setup: could not create restricted directory")
				oldHome = filepath.Join(restrictedDir, "old")
				t.Cleanup(func() { _ = os.Chmod(restrictedDir, 0o700) }) //nolint:gosec // test-only cleanup
			}

			// For the "rename fails" test, make the parent of the new home
			// read-only so os.Rename cannot create the new entry.
			if tc.renameFails {
				restrictedDir := filepath.Join(baseDir, "restricted")
				require.NoError(t, os.MkdirAll(restrictedDir, 0o500), "Setup: could not create restricted directory")
				newHome = filepath.Join(restrictedDir, "new")
				t.Cleanup(func() { _ = os.Chmod(restrictedDir, 0o700) }) //nolint:gosec // test-only cleanup
			}

			// Point the user at our controlled old home directory.
			if !tc.emptyUsername && !tc.nonExistentUser {
				err = m.DB().SetHomeDir(username, oldHome)
				require.NoError(t, err, "Setup: could not set initial home directory")
			}

			// For the busy-user test, set the user's UID to the current process
			// UID so proc.CheckUserBusy finds an active process.
			if tc.busyUser {
				err = m.DB().SetUserID(username, uint32(os.Getuid())) //nolint:gosec // G115 - UID is always a valid uint32 in tests
				require.NoError(t, err, "Setup: could not set user UID to current process UID")
			}

			if tc.createOldHome {
				require.NoError(t, os.MkdirAll(oldHome, 0o700), "Setup: could not create old home directory")
				require.NoError(t, os.WriteFile(filepath.Join(oldHome, "marker"), []byte("data"), 0o600), "Setup: could not create marker file")
			}
			if tc.precreateNewHome {
				require.NoError(t, os.MkdirAll(newHome, 0o700), "Setup: could not pre-create new home directory")
			}

			// For the DB-read-only test, make the database directory read-only
			// after setup so that SQLite cannot create the rollback journal
			// file and the UPDATE in db.SetHomeDir fails.  The SELECT
			// (UserByName) still succeeds because it is served from the
			// already-open connection's page cache and needs no journal.
			if tc.dbReadOnly {
				require.NoError(t, os.Chmod(dbDir, 0o500), "Setup: could not make database directory read-only") //nolint:gosec // test-only permission change
				t.Cleanup(func() { _ = os.Chmod(dbDir, 0o700) })                                                 //nolint:gosec // test-only cleanup
			}

			resp, err := m.SetHomeDir(username, newHome)
			if tc.wantErr {
				require.Error(t, err, "SetHomeDir should return an error")
				// On error, the database record must remain unchanged.
				if !tc.emptyUsername && !tc.nonExistentUser && !tc.dbReadOnly {
					u, lookupErr := m.UserByName(username)
					require.NoError(t, lookupErr, "User should still exist")
					require.Equal(t, oldHome, u.Dir, "Home directory in the database should be unchanged on error")
				}
				// For the dbReadOnly case, the directory was moved (rename succeeded)
				// but the DB update failed, so the rollback should have moved it back.
				if tc.dbReadOnly {
					require.DirExists(t, oldHome, "Old home directory should have been rolled back")
				}
				return
			}
			require.NoError(t, err, "SetHomeDir should not return an error")
			require.Equal(t, tc.wantChanged, resp.HomeDirChanged, "Unexpected HomeDirChanged value")
			require.Equal(t, tc.wantMoved, resp.HomeDirMoved, "Unexpected HomeDirMoved value")
			require.Len(t, resp.Warnings, tc.wantWarnings, "Unexpected number of warnings")

			// On success, the database record is always updated to the new path.
			u, err := m.UserByName(username)
			require.NoError(t, err, "User should exist")
			require.Equal(t, newHome, u.Dir, "Home directory in the database should be updated")

			if tc.wantMoved {
				require.NoDirExists(t, oldHome, "Old home directory should have been moved")
				require.FileExists(t, filepath.Join(newHome, "marker"), "Marker file should exist at the new location")
			} else {
				// The old home was missing, so the new directory must not be created.
				require.NoDirExists(t, newHome, "New home directory should not be created when the old one is missing")
			}
		})
	}
}

func requireErrorAssertions(t *testing.T, gotErr, wantErrType error, wantErr bool) {
	t.Helper()

	if wantErrType != nil {
		require.ErrorIs(t, gotErr, wantErrType, "Should return expected error")
		return
	}
	if wantErr {
		require.Error(t, gotErr, "Error should be returned")
		return
	}
	require.NoError(t, gotErr, "Error should not be returned")
}

var preAuthTestStores sync.Map

func newManagerForTests(t *testing.T, dbDir string, opts ...users.Option) *users.Manager {
	t.Helper()

	value, loaded := preAuthTestStores.LoadOrStore(dbDir, systemd.Z_ForTests_NewDescriptorStore(t))
	if !loaded {
		t.Cleanup(func() { preAuthTestStores.Delete(dbDir) })
	}
	store, ok := value.(*systemd.TestDescriptorStore)
	require.True(t, ok)
	opts = append([]users.Option{users.WithPreAuthStore(store)}, opts...)
	m, err := users.NewManager(users.DefaultConfig, dbDir, opts...)
	require.NoError(t, err, "NewManager should not return an error, but did")
	t.Cleanup(func() { _ = m.Stop() })

	return m
}

func TestMain(m *testing.M) {
	log.SetLevel(log.DebugLevel)

	if testutils.RunningInBubblewrap() {
		m.Run()
		return
	}

	userslocking.Z_ForTests_OverrideLocking()
	defer userslocking.Z_ForTests_RestoreLocking()

	m.Run()
}
