package users_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/canonical/authd/internal/users"
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/localentries"
	"github.com/canonical/authd/internal/users/proc"
	userstestutils "github.com/canonical/authd/internal/users/testutils"
	"github.com/canonical/authd/internal/users/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSetUserNameAcrossShortNameToggle(t *testing.T) {
	const short = "authd-rename-toggle"
	const full = short + "@example.com"
	const renamed = "authd-manual-rename"
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("initially_enabled=%t", enabled), func(t *testing.T) {
			oldName := full
			if enabled {
				oldName = short
			}
			groupPath := mockRenameGroupFile(t, "authd-rename-local:x:45678:another-user,"+oldName+"\n")
			dbDir := t.TempDir()
			m := newManagerForShortNameTests(t, dbDir, enabled)
			info := types.UserInfo{
				Name: full, ProviderUsername: full, BrokerID: "broker", ProviderID: "subject",
				Dir: filepath.Join(t.TempDir(), full), Groups: []types.GroupInfo{{Name: "authd-rename-local"}},
			}
			_, err := m.UpdateAuthenticatedUser(info, full)
			require.NoError(t, err)
			before, err := m.UserByLoginName(full)
			require.NoError(t, err)
			require.Equal(t, oldName, before.Name)
			aliasGroup, err := m.GroupByName(full)
			require.NoError(t, err)
			require.Equal(t, oldName, aliasGroup.Name)
			stale, err := m.ResolveAuthenticatedIdentity(oldName, info.BrokerID, info.ProviderID, full, full)
			require.NoError(t, err)

			resp, err := m.SetUserName(strings.ToUpper(full), strings.ToUpper(renamed))
			require.NoError(t, err)
			require.Equal(t, oldName, resp.OldName)
			require.Equal(t, renamed, resp.NewName)
			require.True(t, resp.PrivateGroupRenamed)
			require.Len(t, resp.Warnings, 1)
			require.Contains(t, resp.Warnings[0], before.Dir)
			groupFile, err := os.ReadFile(groupPath)
			require.NoError(t, err)
			require.Equal(t, "authd-rename-local:x:45678:another-user,"+renamed+"\n", string(groupFile))

			info.Name = stale.Name
			for _, retired := range []string{oldName, full} {
				_, err := m.UpdateAuthenticatedUser(info, retired)
				require.ErrorIs(t, err, users.ErrLocalNameRequired)
			}
			_, err = m.UserByLoginName(full)
			require.ErrorIs(t, err, users.NoDataFoundError{})
			_, err = m.LoginIdentityByName(full)
			require.ErrorIs(t, err, users.NoDataFoundError{})
			_, err = m.GroupByName(full)
			require.ErrorIs(t, err, users.NoDataFoundError{})
			_, err = m.RegisterUserPreAuth(full)
			require.ErrorIs(t, err, users.ErrLocalNameRequired)
			uid, err := m.RegisterUserPreAuth(renamed)
			require.NoError(t, err)
			require.Equal(t, before.UID, uid)

			require.NoError(t, m.Stop())
			m = newManagerForShortNameTests(t, dbDir, !enabled)
			// Only the broker can use the stored provider name to prove identity.
			identity, err := m.ResolveAuthenticatedIdentity(renamed, info.BrokerID, "", full, full)
			require.NoError(t, err)
			require.Equal(t, renamed, identity.Name)
			require.Equal(t, full, identity.ProviderUsername)
			info.Name = full
			info.Gecos = "Updated by broker"
			info.Dir = filepath.Join(t.TempDir(), "different-home")
			updated, err := m.UpdateAuthenticatedUser(info, strings.ToUpper(renamed))
			require.NoError(t, err)
			require.Equal(t, renamed, updated.Name)
			stored, err := m.UserByLoginName(renamed)
			require.NoError(t, err)
			before.Name, before.Gecos = renamed, info.Gecos
			require.Equal(t, before, stored, "rename and login must retain the UID, GID and home")
			primaryGroup, err := m.GroupByID(stored.GID)
			require.NoError(t, err)
			require.Equal(t, renamed, primaryGroup.Name)
			_, err = m.UserByLoginName(full)
			require.ErrorIs(t, err, users.NoDataFoundError{})

			// A later provider-side username change must keep the manual Unix name.
			info.Name = "new-provider-name@example.com"
			info.ProviderUsername = info.Name
			updated, err = m.UpdateAuthenticatedUser(info, renamed)
			require.NoError(t, err)
			require.Equal(t, renamed, updated.Name)

			_, err = m.SetUserName(renamed, info.ProviderUsername)
			require.NoError(t, err)
			_, err = m.UpdateAuthenticatedUser(info, info.ProviderUsername)
			require.NoError(t, err, "the provider spelling is valid when it is also the current Unix name")
		})
	}
}

func TestAuthenticatedUpdateRechecksRenamedLogin(t *testing.T) {
	for _, tc := range []struct {
		name        string
		phase       string
		changeGecos bool
	}{
		{name: "With_profile_change", phase: "User %q exists in database but needs update", changeGecos: true},
		{name: "Without_profile_change", phase: "User %q in database is up to date with current user info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const old = "authd-recheck-old"
			const renamed = "authd-recheck-renamed"
			mockRenameGroupFile(t, "")
			m := newManagerForTests(t, t.TempDir())
			info := types.UserInfo{
				Name: old, ProviderUsername: old, BrokerID: "broker", ProviderID: "subject",
				Gecos: "Before", Dir: filepath.Join(t.TempDir(), old),
			}
			require.NoError(t, m.UpdateUser(info))

			onUpdateDebugMessage(t, tc.phase, func() {
				_, err := m.SetUserName(old, renamed)
				require.NoError(t, err)
			})
			if tc.changeGecos {
				info.Gecos = "Must not be written"
			}
			_, err := m.UpdateAuthenticatedUser(info, old)
			require.ErrorIs(t, err, users.ErrLocalNameRequired)
			require.ErrorContains(t, err, renamed)
			stored, err := m.UserByName(renamed)
			require.NoError(t, err)
			require.Equal(t, "Before", stored.Gecos)
		})
	}
}

func TestSetUserNameRejectsSubordinateIDEntries(t *testing.T) {
	const oldName = "authd-subid-old"
	const newName = "authd-subid-new"
	const providerAlias = "provider-alias@example.com"
	for _, tc := range []struct {
		name      string
		subuid    string
		subgid    string
		wantInGID bool
		wantName  string
	}{
		{name: "old_name_in_subuid", subuid: oldName + ":100000:65536\n", wantName: oldName},
		{name: "old_name_in_subgid", subgid: oldName + ":200000:65536\n", wantInGID: true, wantName: oldName},
		{name: "new_name_in_subuid", subuid: newName + ":300000:65536\n", wantName: newName},
		{name: "provider_alias_in_subuid", subuid: providerAlias + ":100000:65536\n", wantName: providerAlias},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockRenameGroupFile(t, "")
			subuid := filepath.Join(t.TempDir(), "subuid")
			subgid := filepath.Join(t.TempDir(), "subgid")
			require.NoError(t, os.WriteFile(subuid, []byte(tc.subuid), 0600))
			require.NoError(t, os.WriteFile(subgid, []byte(tc.subgid), 0600))

			m := newManagerForTests(t, t.TempDir(), users.WithSubordinateIDFiles(subuid, subgid))
			seedRenameUser(t, userstestutils.DBManager(m), oldName, providerAlias, "subject", 48201, 48202, oldName, oldName)

			_, err := m.SetUserName(oldName, newName)
			wantFile := subuid
			if tc.wantInGID {
				wantFile = subgid
			}
			require.ErrorContains(t, err, wantFile)
			require.ErrorContains(t, err, tc.wantName)
			stored, err := m.UserByName(oldName)
			require.NoError(t, err)
			require.Equal(t, oldName, stored.Name)
		})
	}
}

func TestSetUserNameAllowsRepeatRenameWithAliasSubidEntry(t *testing.T) {
	const oldName = "authd-repeat-old"
	const providerUsername = "repeat-provider@example.com"
	const firstName = "authd-repeat-first"
	const secondName = "authd-repeat-second"
	mockRenameGroupFile(t, "")
	subuid := filepath.Join(t.TempDir(), "subuid")
	subgid := filepath.Join(t.TempDir(), "subgid")
	require.NoError(t, os.WriteFile(subuid, nil, 0600))
	require.NoError(t, os.WriteFile(subgid, nil, 0600))

	m := newManagerForTests(t, t.TempDir(), users.WithSubordinateIDFiles(subuid, subgid))
	seedRenameUser(t, userstestutils.DBManager(m), oldName, providerUsername, "subject", 48251, 48252, oldName, oldName)

	// The first rename retires the provider alias.
	_, err := m.SetUserName(oldName, firstName)
	require.NoError(t, err)

	// Unrelated users and retired aliases do not belong to the second rename.
	require.NoError(t, os.WriteFile(subuid, []byte("another-user:400000:65536\n"+providerUsername+":100000:65536\n"), 0600))
	require.NoError(t, os.WriteFile(subgid, []byte("another-group:500000:65536\n"), 0600))
	_, err = m.SetUserName(firstName, secondName)
	require.NoError(t, err)
	stored, err := m.UserByName(secondName)
	require.NoError(t, err)
	require.Equal(t, secondName, stored.Name)
}

func TestSetUserNameTransfersOnlyVisibleAliasMemberships(t *testing.T) {
	const old = "authd-rename-alias"
	const alias = old + "@example.com"
	const renamed = "authd-rename-first"
	const final = "authd-rename-second"
	groupPath := mockRenameGroupFile(t, "team:x:45678:"+alias+"\n")
	gshadowPath := filepath.Join(t.TempDir(), "gshadow")
	require.NoError(t, os.WriteFile(gshadowPath, []byte("team:!:"+alias+":"+old+","+alias+"\n"), 0600))
	localentries.Z_ForTests_SetGshadowPath(gshadowPath, gshadowPath)
	m := newManagerForTests(t, t.TempDir())
	seedRenameUser(t, userstestutils.DBManager(m), old, alias, "subject", 48261, 48262, old, old)

	_, err := m.SetUserName(old, renamed)
	require.NoError(t, err)
	group, err := os.ReadFile(groupPath)
	require.NoError(t, err)
	require.Equal(t, "team:x:45678:"+renamed+"\n", string(group))
	shadow, err := os.ReadFile(gshadowPath)
	require.NoError(t, err)
	require.Equal(t, "team:!:"+renamed+":"+renamed+"\n", string(shadow))

	// Once retired, the old alias no longer belongs to the renamed user.
	require.NoError(t, os.WriteFile(groupPath, []byte("team:x:45678:"+renamed+","+alias+"\n"), 0600))
	_, err = m.SetUserName(renamed, final)
	require.NoError(t, err)
	group, err = os.ReadFile(groupPath)
	require.NoError(t, err)
	require.Equal(t, "team:x:45678:"+final+","+alias+"\n", string(group))
}

func TestSetUserNameLeavesLocalUsersMembershipsAlone(t *testing.T) {
	t.Run("nss_user", func(t *testing.T) {
		const old = "authd-shadowed-provider"
		const renamed = "authd-shadowed-renamed"
		groupPath := mockRenameGroupFile(t, "team:x:45678:root,"+old+"\n")
		m := newManagerForTests(t, t.TempDir())
		seedRenameUser(t, userstestutils.DBManager(m), old, "root", "subject", 48271, 48272, old, old)

		_, err := m.SetUserName(old, renamed)
		require.NoError(t, err)
		group, err := os.ReadFile(groupPath)
		require.NoError(t, err)
		require.Equal(t, "team:x:45678:root,"+renamed+"\n", string(group))
	})

	t.Run("local_passwd_user_not_in_nss", func(t *testing.T) {
		const old = "authd-shadowed-local-old"
		const alias = "local-shadowed-alias@example.com"
		const renamed = "authd-shadowed-local-renamed"
		dir := t.TempDir()
		groupPath := filepath.Join(dir, "group")
		gshadowPath := filepath.Join(dir, "gshadow")
		passwdPath := filepath.Join(dir, "passwd")
		require.NoError(t, os.WriteFile(groupPath, []byte("team:x:45678:"+alias+","+old+"\n"), 0600))
		require.NoError(t, os.WriteFile(gshadowPath, []byte("team:!:"+alias+":"+alias+","+old+"\n"), 0600))
		require.NoError(t, os.WriteFile(passwdPath, []byte(alias+":x:48599:48599::/home/local-shadowed:/bin/bash\n"), 0600))
		localentries.Z_ForTests_SetGroupPath(groupPath, groupPath)
		localentries.Z_ForTests_SetGshadowPath(gshadowPath, gshadowPath)
		localentries.Z_ForTests_SetPasswdPath(passwdPath)
		t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)

		m := newManagerForTests(t, t.TempDir())
		seedRenameUser(t, userstestutils.DBManager(m), old, alias, "subject", 48273, 48274, old, old)

		_, err := m.SetUserName(old, renamed)
		require.NoError(t, err)

		group, err := os.ReadFile(groupPath)
		require.NoError(t, err)
		require.Equal(t, "team:x:45678:"+alias+","+renamed+"\n", string(group))

		gshadow, err := os.ReadFile(gshadowPath)
		require.NoError(t, err)
		require.Equal(t, "team:!:"+alias+":"+alias+","+renamed+"\n", string(gshadow))
	})

	t.Run("local_passwd_user_with_original_name", func(t *testing.T) {
		const old = "authd-shadowed-old-name"
		const alias = old + "@example.com"
		const renamed = "authd-shadowed-new-name"
		dir := t.TempDir()
		groupPath := filepath.Join(dir, "group")
		gshadowPath := filepath.Join(dir, "gshadow")
		passwdPath := filepath.Join(dir, "passwd")
		require.NoError(t, os.WriteFile(groupPath,
			[]byte("sudo:x:27:"+old+"\nteam:x:45679:"+alias+"\n"), 0600))
		require.NoError(t, os.WriteFile(gshadowPath,
			[]byte("sudo:!::"+old+"\nteam:!::"+alias+"\n"), 0600))
		require.NoError(t, os.WriteFile(passwdPath,
			[]byte(old+":x:48598:48598::/home/local-old:/bin/bash\n"), 0600))
		localentries.Z_ForTests_SetGroupPath(groupPath, groupPath)
		localentries.Z_ForTests_SetGshadowPath(gshadowPath, gshadowPath)
		localentries.Z_ForTests_SetPasswdPath(passwdPath)
		t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)

		m := newManagerForTests(t, t.TempDir())
		seedRenameUser(t, userstestutils.DBManager(m), old, alias, "subject", 48275, 48276, old, old)

		_, err := m.SetUserName(old, renamed)
		require.NoError(t, err)

		group, err := os.ReadFile(groupPath)
		require.NoError(t, err)
		require.Equal(t, "sudo:x:27:"+old+"\nteam:x:45679:"+renamed+"\n", string(group))

		gshadow, err := os.ReadFile(gshadowPath)
		require.NoError(t, err)
		require.Equal(t, "sudo:!::"+old+"\nteam:!::"+renamed+"\n", string(gshadow))

		stored, err := m.UserByName(renamed)
		require.NoError(t, err)
		require.Equal(t, uint32(48275), stored.UID)
	})
}

func TestSetUserNameRollsBackGroupWrite(t *testing.T) {
	for _, previouslyRenamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("previously_renamed=%t", previouslyRenamed), func(t *testing.T) {
			const old = "authd-rollback-old"
			const provider = old + "@example.com"
			const destination = "authd-rollback-destination"
			groupPath := mockRenameGroupFile(t, "authd-rollback-local:x:45678:"+old+"\n")
			m := newManagerForTests(t, t.TempDir())
			database := userstestutils.DBManager(m)
			oldName := old
			seedRenameUser(t, database, oldName, provider, "subject", 48101, 48102, oldName, oldName)
			if previouslyRenamed {
				oldName = "authd-rollback-intermediate"
				_, err := m.SetUserName(old, oldName)
				require.NoError(t, err)
			}
			before, err := database.UserByName(oldName)
			require.NoError(t, err)
			beforeGroup, err := database.GroupByID(before.GID)
			require.NoError(t, err)
			beforeFile, err := os.ReadFile(groupPath)
			require.NoError(t, err)

			localentries.Z_ForTests_SetGroupPath(groupPath, filepath.Join(t.TempDir(), "missing-dir", "group"))
			resp, err := m.SetUserName(oldName, destination)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.False(t, resp.PrivateGroupRenamed)
			after, err := database.UserByName(oldName)
			require.NoError(t, err)
			require.Equal(t, before, after, "the database must restore the original override and identity")
			afterGroup, err := database.GroupByID(before.GID)
			require.NoError(t, err)
			require.Equal(t, beforeGroup, afterGroup)
			afterFile, err := os.ReadFile(groupPath)
			require.NoError(t, err)
			require.Equal(t, beforeFile, afterFile)
			_, err = m.UserByLoginName(destination)
			require.ErrorIs(t, err, users.NoDataFoundError{})
			_, err = m.UserByLoginName(provider)
			if previouslyRenamed {
				require.ErrorIs(t, err, users.NoDataFoundError{})
			} else {
				require.NoError(t, err, "a failed first rename must not retire the provider alias")
			}
		})
	}

	// Regression test: renaming to a name matching a shared primary group
	// (same name and UGID) is rejected so a second rename cannot reclassify
	// and rename that shared group as private.
	t.Run("shared_primary_group_matching_destination_name", func(t *testing.T) {
		const old = "authd-shared-dest-old"
		const destination = "authd-shared-dest-team"
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)
		seedRenameUser(t, database, old, old+"@example.com", "subject", 48111, 48112, destination, destination)

		beforeGroup, err := database.GroupByID(48112)
		require.NoError(t, err)

		_, err = m.SetUserName(old, destination)
		require.ErrorContains(t, err, "non-private primary group")

		afterGroup, err := database.GroupByID(48112)
		require.NoError(t, err)
		require.Equal(t, beforeGroup, afterGroup)
	})
}

func TestSetUserNameRestoresLocalFilesAfterReplaceFailure(t *testing.T) {
	const old = "authd-replace-old"
	const provider = old + "@example.com"
	const destination = "authd-replace-destination"
	const groupInput = "authd-rename-local:x:45678:" + old + "\n"
	const gshadowInput = "authd-rename-local:!::" + old + "\n"

	for _, tc := range []struct {
		name   string
		target func(groupPath, gshadowPath string) string
	}{
		{name: "group_replacement", target: func(groupPath, _ string) string { return groupPath }},
		{name: "gshadow_replacement", target: func(_, gshadowPath string) string { return gshadowPath }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			groupPath := filepath.Join(dir, "group")
			gshadowPath := filepath.Join(dir, "gshadow")
			require.NoError(t, os.WriteFile(groupPath, []byte(groupInput), 0600))
			require.NoError(t, os.WriteFile(gshadowPath, []byte(gshadowInput), 0600))
			//nolint:gosec // G302 /etc/gshadow uses mode 0640 (root:shadow).
			require.NoError(t, os.Chmod(gshadowPath, 0640))
			localentries.Z_ForTests_SetGroupPath(groupPath, groupPath)
			localentries.Z_ForTests_SetGshadowPath(gshadowPath, gshadowPath)
			t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
			targetPath := tc.target(groupPath, gshadowPath)
			failed := false
			localentries.Z_ForTests_SetAfterFileReplaceHook(func(path string) error {
				if !failed && path == targetPath {
					failed = true
					return errors.New("injected replacement failure")
				}
				return nil
			})

			m := newManagerForTests(t, t.TempDir())
			database := userstestutils.DBManager(m)
			seedRenameUser(t, database, old, provider, "subject", 48101, 48101, old, old)
			beforeUser, err := database.UserByName(old)
			require.NoError(t, err)
			beforeGroup, err := database.GroupByID(beforeUser.GID)
			require.NoError(t, err)
			require.Equal(t, old, beforeGroup.Name)

			resp, err := m.SetUserName(old, destination)
			require.ErrorContains(t, err, "injected replacement failure")
			require.False(t, resp.PrivateGroupRenamed)

			afterUser, err := database.UserByName(old)
			require.NoError(t, err)
			require.Equal(t, beforeUser, afterUser)
			_, err = database.UserByName(destination)
			require.ErrorIs(t, err, db.NoDataFoundError{})
			afterGroup, err := database.GroupByID(beforeGroup.GID)
			require.NoError(t, err)
			require.Equal(t, beforeGroup, afterGroup)

			gotGroup, err := os.ReadFile(groupPath)
			require.NoError(t, err)
			require.Equal(t, groupInput, string(gotGroup))
			gotGshadow, err := os.ReadFile(gshadowPath)
			require.NoError(t, err)
			require.Equal(t, gshadowInput, string(gotGshadow))
			info, err := os.Stat(gshadowPath)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0640), info.Mode().Perm())

			stored, err := m.UserByLoginName(old)
			require.NoError(t, err)
			require.Equal(t, old, stored.Name)
			_, err = m.UserByLoginName(destination)
			require.ErrorIs(t, err, users.NoDataFoundError{})
			group, err := m.GroupByName(old)
			require.NoError(t, err)
			require.Equal(t, old, group.Name)
			_, err = m.GroupByName(destination)
			require.ErrorIs(t, err, users.NoDataFoundError{})

			entries, unlock, err := localentries.WithUserDBLock()
			require.NoError(t, err)
			gotEntries, err := entries.GetLocalGroupEntries()
			require.NoError(t, err)
			require.True(t, slices.ContainsFunc(gotEntries, func(g types.GroupEntry) bool {
				return g.Name == "authd-rename-local" && slices.Contains(g.Users, old)
			}))
			require.NoError(t, unlock())
		})
	}
}

func TestSetUserNameKeepsSharedPrimaryGroup(t *testing.T) {
	const old = "authd-shared-original"
	const renamed = "authd-shared-renamed"
	const group = "authd-shared-group"
	const gid = 48101
	for _, tc := range []struct {
		name, storedUGID, brokerUGID string
	}{
		{name: "With_UGID", storedUGID: "shared-id"},
		{name: "Legacy_without_UGID"},
		{name: "Legacy_with_UGID_from_broker", brokerUGID: "shared-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockRenameGroupFile(t, "")
			m := newManagerForTests(t, t.TempDir())
			database := userstestutils.DBManager(m)
			// A synthetic private group with GID = UID could not replace this group.
			seedRenameUser(t, database, old, old, "subject", gid, gid, group, tc.storedUGID)
			resp, err := m.SetUserName(old, renamed)
			require.NoError(t, err)
			require.False(t, resp.PrivateGroupRenamed)

			profile := types.UserInfo{
				Name: old, ProviderUsername: old, BrokerID: "broker", ProviderID: "subject", Gecos: "Updated by broker",
			}
			wantUGID := tc.storedUGID
			if tc.brokerUGID != "" {
				profile.Groups = []types.GroupInfo{{Name: group, UGID: tc.brokerUGID}}
				wantUGID = tc.brokerUGID
			}
			for range 2 {
				_, err = m.UpdateAuthenticatedUser(profile, renamed)
				require.NoError(t, err)
			}
			stored, err := m.UserByName(renamed)
			require.NoError(t, err)
			require.Equal(t, uint32(gid), stored.GID)
			primary, err := m.GroupByID(stored.GID)
			require.NoError(t, err)
			require.Equal(t, group, primary.Name)
			require.Contains(t, primary.Users, renamed)
			row, err := database.GroupByID(stored.GID)
			require.NoError(t, err)
			require.Equal(t, wantUGID, row.UGID)
		})
	}
}

func TestSetUserNameKeepsPrimaryGroupSharedWithOtherUser(t *testing.T) {
	const old = "authd-shared-primary-old"
	const renamed = "authd-shared-primary-new"
	const sharedGID = 48201
	for _, tc := range []struct {
		name  string
		share func(t *testing.T, database *db.Manager, bob db.UserRow)
	}{
		{
			name: "another_user_has_primary_gid",
			share: func(t *testing.T, database *db.Manager, bob db.UserRow) {
				t.Helper()
				bob.GID = sharedGID
				require.NoError(t, database.UpdateUserEntry(bob,
					[]db.GroupRow{db.NewGroupRow(bob.Name, 48204, bob.Name)}, nil))
			},
		},
		{
			name: "another_user_is_group_member",
			share: func(t *testing.T, database *db.Manager, bob db.UserRow) {
				t.Helper()
				require.NoError(t, database.UpdateUserEntry(bob,
					[]db.GroupRow{db.NewGroupRow(bob.Name, bob.GID, bob.Name), db.NewGroupRow(old, sharedGID, old)}, nil))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockRenameGroupFile(t, "")
			m := newManagerForTests(t, t.TempDir())
			database := userstestutils.DBManager(m)
			seedRenameUser(t, database, old, old+"@example.com", "subject-old", 48202, sharedGID, old, old)
			bob := db.NewUserRow("authd-shared-primary-bob", 48203, 48204, "",
				filepath.Join(t.TempDir(), "bob"), "", "broker", "subject-bob", "bob@example.com")
			tc.share(t, database, bob)

			resp, err := m.SetUserName(old, renamed)
			require.NoError(t, err)
			require.False(t, resp.PrivateGroupRenamed)

			stored, err := database.UserByName(renamed)
			require.NoError(t, err)
			require.Equal(t, uint32(sharedGID), stored.GID)
			require.True(t, stored.NameIsLocalOverride)
			group, err := database.GroupByID(sharedGID)
			require.NoError(t, err)
			require.Equal(t, db.NewGroupRow(old, sharedGID, old), group)
		})
	}
}

func TestSetUserNameAllowsLoginWithoutDBPrimaryGroup(t *testing.T) {
	const old = "authd-noprimary-old"
	const renamed = "authd-noprimary-renamed"
	const uid = 48151
	const systemGID = 100
	mockRenameGroupFile(t, "")
	m := newManagerForTests(t, t.TempDir())
	database := userstestutils.DBManager(m)

	// Store an account whose primary GID is a system group (no row in groups)
	// and a single remote group that the broker later stops returning.
	homeDir := filepath.Join(t.TempDir(), old)
	require.NoError(t, os.MkdirAll(homeDir, 0700))
	row := db.NewUserRow(old, uid, systemGID, "", homeDir, "", "broker", "subject", old)
	require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow("remote-only", 48152, "remote-ugid")}, nil))

	resp, err := m.SetUserName(old, renamed)
	require.NoError(t, err)
	require.False(t, resp.PrivateGroupRenamed)

	profile := types.UserInfo{
		Name: old, ProviderUsername: old, BrokerID: "broker", ProviderID: "subject", Gecos: "Updated",
	}
	for range 2 {
		updated, err := m.UpdateAuthenticatedUser(profile, renamed)
		require.NoError(t, err, "a renamed user without a database primary group must remain able to log in")
		require.Equal(t, renamed, updated.Name)
	}
	stored, err := m.UserByName(renamed)
	require.NoError(t, err)
	require.Equal(t, uint32(systemGID), stored.GID)

	// Deleting the account must not fail when its system primary GID has no row in groups.
	deleted, err := m.DeleteUser(renamed, true)
	require.NoError(t, err)
	require.Equal(t, renamed, deleted.Name)
	require.NoDirExists(t, homeDir)
}

func TestShortNameRenameProtectsHomeDirectory(t *testing.T) {
	const short = "authd-home-alice"
	const renamed = "authd-home-avery"
	mockRenameGroupFile(t, "")
	m := newManagerForShortNameTests(t, t.TempDir(), true)
	homeBase := t.TempDir()

	// 1. Enroll authd-home-alice@one.example with short names enabled -> short, /home/<short>.
	first, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: short + "@one.example", Dir: filepath.Join(homeBase, short+"@one.example"),
		BrokerID: "broker", ProviderID: "subject-one",
	})
	require.NoError(t, err)
	require.Equal(t, short, first.Name)
	averyHome := filepath.Join(homeBase, short)
	require.Equal(t, averyHome, first.Dir)
	require.NoError(t, os.MkdirAll(averyHome, 0700))
	marker := filepath.Join(averyHome, "avery-data.txt")
	require.NoError(t, os.WriteFile(marker, []byte("keep me"), 0600))

	// 2. Rename short to renamed (home path remains /home/<short>).
	_, err = m.SetUserName(short, renamed)
	require.NoError(t, err)

	// 3. Enroll authd-home-alice@two.example -> must fall back to full name & distinct home.
	second, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: short + "@two.example", Dir: filepath.Join(homeBase, short+"@two.example"),
		BrokerID: "broker", ProviderID: "subject-two",
	})
	require.NoError(t, err)
	require.Equal(t, short+"@two.example", second.Name)
	require.Equal(t, filepath.Join(homeBase, short+"@two.example"), second.Dir)
	require.NoError(t, os.MkdirAll(second.Dir, 0700))

	// 4. Delete second account with --remove-home -> renamed user's home and file stay intact.
	_, err = m.DeleteUser(second.Name, true)
	require.NoError(t, err)
	require.NoDirExists(t, second.Dir)
	gotMarker, err := os.ReadFile(marker)
	require.NoError(t, err)
	require.Equal(t, "keep me", string(gotMarker))
}

func TestDeleteUserRefusesRemoveHomeWhenShared(t *testing.T) {
	const u1 = "authd-shared-owner1"
	const u2 = "authd-shared-owner2"

	t.Run("exact_shared_path", func(t *testing.T) {
		const groupLine = "sharedlocal:x:45680:" + u1 + "," + u2 + "\n"
		groupPath := mockRenameGroupFile(t, groupLine)
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		sharedHome := filepath.Join(t.TempDir(), "shared")
		require.NoError(t, os.MkdirAll(sharedHome, 0700))
		marker := filepath.Join(sharedHome, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("important"), 0600))

		row1 := db.NewUserRow(u1, 48301, 48301, "", sharedHome, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48302, 48302, "", sharedHome+"/", "", "broker", "sub2", u2+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row1, []db.GroupRow{db.NewGroupRow(u1, 48301, u1)}, []string{"sharedlocal"}))
		require.NoError(t, database.UpdateUserEntry(row2, []db.GroupRow{db.NewGroupRow(u2, 48302, u2)}, []string{"sharedlocal"}))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)

		// Refusal must happen before any destructive change: both accounts, local
		// group memberships, and the shared home remain untouched.
		_, err = m.UserByName(u1)
		require.NoError(t, err)
		_, err = m.UserByName(u2)
		require.NoError(t, err)
		gotGroup, err := os.ReadFile(groupPath)
		require.NoError(t, err)
		require.Equal(t, groupLine, string(gotGroup))
		require.FileExists(t, marker)

		// Deleting without --remove-home still works and leaves the shared directory intact.
		_, err = m.DeleteUser(u1, false)
		require.NoError(t, err)
		require.FileExists(t, marker)
	})

	t.Run("symlinked_parent_path", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		root := t.TempDir()
		realParent := filepath.Join(root, "srv-home")
		linkParent := filepath.Join(root, "home")
		realHome := filepath.Join(realParent, u1)
		require.NoError(t, os.MkdirAll(realHome, 0700))
		require.NoError(t, os.Symlink(realParent, linkParent))
		marker := filepath.Join(realHome, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("symlinked"), 0600))

		row1 := db.NewUserRow(u1, 48311, 48311, "", filepath.Join(linkParent, u1), "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48312, 48312, "", realHome, "", "broker", "sub2", u2+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row1, []db.GroupRow{db.NewGroupRow(u1, 48311, u1)}, nil))
		require.NoError(t, database.UpdateUserEntry(row2, []db.GroupRow{db.NewGroupRow(u2, 48312, u2)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
	})

	t.Run("nested_home_directory", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		parentHome := filepath.Join(t.TempDir(), "parent")
		nestedHome := filepath.Join(parentHome, "nested")
		require.NoError(t, os.MkdirAll(nestedHome, 0700))
		marker := filepath.Join(nestedHome, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("nested"), 0600))

		row1 := db.NewUserRow(u1, 48321, 48321, "", parentHome, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48322, 48322, "", nestedHome, "", "broker", "sub2", u2+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row1, []db.GroupRow{db.NewGroupRow(u1, 48321, u1)}, nil))
		require.NoError(t, database.UpdateUserEntry(row2, []db.GroupRow{db.NewGroupRow(u2, 48322, u2)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
	})

	t.Run("sibling_prefix_is_allowed", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		base := t.TempDir()
		home1 := filepath.Join(base, "authd-user")
		home2 := filepath.Join(base, "authd-user2")
		require.NoError(t, os.MkdirAll(home1, 0700))
		require.NoError(t, os.MkdirAll(home2, 0700))
		marker := filepath.Join(home2, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("sibling"), 0600))

		row1 := db.NewUserRow(u1, 48331, 48331, "", home1, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48332, 48332, "", home2, "", "broker", "sub2", u2+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row1, []db.GroupRow{db.NewGroupRow(u1, 48331, u1)}, nil))
		require.NoError(t, database.UpdateUserEntry(row2, []db.GroupRow{db.NewGroupRow(u2, 48332, u2)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.NoError(t, err)
		require.NoDirExists(t, home1)
		require.FileExists(t, marker)
	})

	t.Run("symlink_parent_traversal_path", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		root := t.TempDir()
		branch := filepath.Join(root, "data", "branch")
		victim := filepath.Join(root, "data", "victim")
		link := filepath.Join(root, "srv", "link")
		require.NoError(t, os.MkdirAll(branch, 0700))
		require.NoError(t, os.MkdirAll(victim, 0700))
		require.NoError(t, os.MkdirAll(filepath.Dir(link), 0700))
		require.NoError(t, os.Symlink(branch, link))
		marker := filepath.Join(victim, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("victim"), 0600))

		// Lexical Clean(link + "/../victim") would check root/srv/victim instead of root/data/victim.
		rawTraversal := link + "/../victim"
		row1 := db.NewUserRow(u1, 48341, 48341, "", rawTraversal, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48342, 48342, "", victim, "", "broker", "sub2", u2+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row1, []db.GroupRow{db.NewGroupRow(u1, 48341, u1)}, nil))
		require.NoError(t, database.UpdateUserEntry(row2, []db.GroupRow{db.NewGroupRow(u2, 48342, u2)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
	})

	t.Run("relative_dot_home_is_refused", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		row := db.NewUserRow(u1, 48345, 48345, "", ".", "", "broker", "sub1", u1+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(u1, 48345, u1)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, "relative home directory")
	})

	t.Run("bind_mount_ancestor_path", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		root := t.TempDir()
		srvTeam := filepath.Join(root, "srv", "team")
		mntTeam := filepath.Join(root, "mnt", "team")
		bobHome := filepath.Join(mntTeam, "bob")
		unrelatedHome := filepath.Join(root, "unrelated")
		require.NoError(t, os.MkdirAll(filepath.Join(srvTeam, "bob"), 0700))
		require.NoError(t, os.MkdirAll(mntTeam, 0700))
		require.NoError(t, os.MkdirAll(unrelatedHome, 0700))
		marker := filepath.Join(srvTeam, "bob", "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("bind-mounted home"), 0600))
		unrelatedMarker := filepath.Join(unrelatedHome, "remove-me.txt")
		require.NoError(t, os.WriteFile(unrelatedMarker, []byte("unrelated"), 0600))

		if err := unix.Mount(srvTeam, mntTeam, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntTeam, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntTeam, err)
			}
		})

		row1 := db.NewUserRow(u1, 48361, 48361, "", srvTeam, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48362, 48362, "", bobHome, "", "broker", "sub2", u2+"@example.com")
		row3 := db.NewUserRow("authd-unrelated", 48363, 48363, "", unrelatedHome, "", "broker", "sub3", "unrelated@example.com")
		for _, row := range []db.UserRow{row1, row2, row3} {
			require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(row.Name, row.GID, row.Name)}, nil))
		}

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
		require.FileExists(t, filepath.Join(mntTeam, "bob", "keep.txt"))
		_, err = m.UserByName(u2)
		require.NoError(t, err)

		_, err = m.DeleteUser("authd-unrelated", true)
		require.NoError(t, err)
		require.NoDirExists(t, unrelatedHome)
	})

	t.Run("bind_mount_with_symlinked_home", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		root := t.TempDir()
		srvTeam := filepath.Join(root, "srv", "team")
		mntTeam := filepath.Join(root, "mnt", "team")
		bobHome := filepath.Join(root, "home", "bob")
		require.NoError(t, os.MkdirAll(filepath.Join(srvTeam, "bob"), 0700))
		require.NoError(t, os.MkdirAll(mntTeam, 0700))
		require.NoError(t, os.MkdirAll(filepath.Dir(bobHome), 0700))
		require.NoError(t, os.Symlink(filepath.Join(mntTeam, "bob"), bobHome))
		marker := filepath.Join(srvTeam, "bob", "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("symlinked bind-mounted home"), 0600))

		if err := unix.Mount(srvTeam, mntTeam, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntTeam, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntTeam, err)
			}
		})

		row1 := db.NewUserRow(u1, 48364, 48364, "", srvTeam, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48365, 48365, "", bobHome, "", "broker", "sub2", u2+"@example.com")
		for _, row := range []db.UserRow{row1, row2} {
			require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(row.Name, row.GID, row.Name)}, nil))
		}

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
		require.FileExists(t, filepath.Join(mntTeam, "bob", "keep.txt"))
	})

	t.Run("bind_mount_descendant_source", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)

		root := t.TempDir()
		srvAlice := filepath.Join(root, "srv", "alice")
		srvBob := filepath.Join(srvAlice, "bob")
		mntBob := filepath.Join(root, "mnt", "bob")
		require.NoError(t, os.MkdirAll(srvBob, 0700))
		require.NoError(t, os.MkdirAll(mntBob, 0700))
		marker := filepath.Join(srvBob, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("bind-mounted descendant"), 0600))
		if err := unix.Mount(srvBob, mntBob, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntBob, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntBob, err)
			}
		})

		row1 := db.NewUserRow(u1, 48371, 48371, "", srvAlice, "", "broker", "sub1", u1+"@example.com")
		row2 := db.NewUserRow(u2, 48372, 48372, "", mntBob, "", "broker", "sub2", u2+"@example.com")
		for _, row := range []db.UserRow{row1, row2} {
			require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(row.Name, row.GID, row.Name)}, nil))
		}

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, u2)
		require.FileExists(t, marker)
		require.DirExists(t, srvAlice)
	})

	t.Run("local_passwd_account_sharing_uid", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		sharedHome := filepath.Join(t.TempDir(), "shared-uid-home")
		require.NoError(t, os.MkdirAll(sharedHome, 0700))
		marker := filepath.Join(sharedHome, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("local"), 0600))

		const sharedUID = 48351
		passwdPath := filepath.Join(t.TempDir(), "passwd")
		require.NoError(t, os.WriteFile(passwdPath, fmt.Appendf(nil, "localtwin:x:%d:%d::%s:/bin/bash\n", sharedUID, sharedUID, sharedHome), 0600))
		localentries.Z_ForTests_SetPasswdPath(passwdPath)
		t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)

		m := newManagerForTests(t, t.TempDir())
		database := userstestutils.DBManager(m)
		row := db.NewUserRow(u1, sharedUID, sharedUID, "", sharedHome, "", "broker", "sub1", u1+"@example.com")
		require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(u1, sharedUID, u1)}, nil))

		_, err := m.DeleteUser(u1, true)
		require.ErrorContains(t, err, "localtwin")
		require.FileExists(t, marker)
	})
}

func TestSetUserNameRejectsConflicts(t *testing.T) {
	const old = "authd-conflict-original"
	const target = "authd-conflict-destination"
	for _, tc := range []struct{ kind, destination, message string }{
		{kind: "same name", destination: strings.ToUpper(old), message: "old and new usernames are the same"},
		// 127 * U+023A (2 bytes) + "a" = 255 bytes before lowercasing, 382 bytes after (U+2C65 is 3 bytes).
		{kind: "unicode lowercase expansion past NAME_MAX", destination: strings.Repeat("\u023a", 127) + "a", message: "cannot be longer than 255 bytes"},
		{kind: "system user", destination: "root", message: `username "root" already exists in the system`},
		{kind: "system group", message: "already exists in the system"},
		{kind: "database user", message: "already in use by user"},
		{kind: "retired alias", message: "already in use by user"},
		{kind: "database group name", message: "already in use in the database"},
		{kind: "database group UGID", message: "already in use in the database"},
		{kind: "reserved target", message: "held by a pre-authentication connection"},
		{kind: "no stable provider ID", message: "has no stable provider ID"},
		{kind: "active processes"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			localGroup := ""
			if tc.kind == "system group" {
				localGroup = target + ":x:45678:\n"
			}
			mockRenameGroupFile(t, localGroup)
			m := newManagerForTests(t, t.TempDir())
			database := userstestutils.DBManager(m)
			var uid uint32 = 48101
			const gid = 48102
			subject := "subject"
			switch tc.kind {
			case "active processes":
				uid = uint32(os.Getuid()) //nolint:gosec // G115 UIDs are never negative.
			case "no stable provider ID":
				subject = ""
			case "database user":
				seedRenameUser(t, database, target, target, "another-subject", 48103, 48104, target, target)
			case "retired alias":
				seedRenameUser(t, database, target, target, "another-subject", 48103, 48104, target, target)
				_, err := m.SetUserName(target, "authd-other-renamed")
				require.NoError(t, err)
			case "database group name":
				seedRenameUser(t, database, "authd-other", "authd-other", "another-subject", 48103, 48104, target, "other-group-id")
			case "database group UGID":
				seedRenameUser(t, database, "authd-other", "authd-other", "another-subject", 48103, 48104, "other-group", target)
			case "reserved target":
				temporaryUID, err := m.RegisterUserPreAuth(target)
				require.NoError(t, err)
				t.Cleanup(func() {
					temporary, err := m.UserByID(temporaryUID)
					require.NoError(t, err)
					require.Equal(t, target, temporary.Gecos)
				})
			}
			seedRenameUser(t, database, old, old, subject, uid, gid, old, old)
			if tc.destination == "" {
				tc.destination = target
			}
			_, err := m.SetUserName(old, tc.destination)
			if tc.kind == "active processes" {
				require.ErrorIs(t, err, proc.ErrUserBusy)
			} else {
				require.ErrorContains(t, err, tc.message)
			}
			stored, err := m.UserByName(old)
			require.NoError(t, err, "a rejected rename must keep the original user")
			require.Equal(t, uid, stored.UID)
			primary, err := m.GroupByID(gid)
			require.NoError(t, err)
			require.Equal(t, old, primary.Name)
		})
	}
}

func TestRetainedHomeReuse(t *testing.T) {
	t.Run("distinct provider identity cannot reuse retained home", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		homeBase := t.TempDir()
		m := newManagerForShortNameTests(t, t.TempDir(), false)
		const alice = "alice@one.example"
		first, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: alice, ProviderUsername: alice, Dir: filepath.Join(homeBase, alice),
			BrokerID: "broker", ProviderID: "subject-one",
		})
		require.NoError(t, err)
		_, err = m.SetUserName(alice, "avery")
		require.NoError(t, err)
		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "avery@one.example", ProviderUsername: "avery@one.example",
			Dir:      filepath.Join(homeBase, "avery@one.example"),
			BrokerID: "broker", ProviderID: "subject-one",
		}, "avery")
		require.NoError(t, err)
		require.Equal(t, "avery", updated.Name)
		require.Equal(t, "avery@one.example", updated.ProviderUsername)
		require.Equal(t, first.Dir, updated.Dir)
		stored, err := userstestutils.DBManager(m).UserByName("avery")
		require.NoError(t, err)
		require.Equal(t, first.UID, stored.UID)
		require.Equal(t, first.Dir, stored.Dir)
		require.Equal(t, "avery@one.example", stored.ProviderUsername)

		_, err = m.UpdateAuthenticatedUser(types.UserInfo{
			Name: alice, ProviderUsername: alice, Dir: filepath.Join(homeBase, alice),
			BrokerID: "broker", ProviderID: "subject-two",
		})
		require.ErrorContains(t, err, "home directory")
		require.ErrorContains(t, err, "avery")
		_, err = m.UserByName(alice)
		require.ErrorIs(t, err, users.NoDataFoundError{})
		_, err = userstestutils.DBManager(m).UserByProviderID("broker", "subject-two")
		require.ErrorIs(t, err, db.NoDataFoundError{})
	})

	t.Run("short names fall back to a distinct full-name home", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		homeBase := t.TempDir()
		m := newManagerForShortNameTests(t, t.TempDir(), true)
		const alice = "alice@one.example"
		first, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: alice, ProviderUsername: alice, Dir: filepath.Join(homeBase, alice),
			BrokerID: "broker", ProviderID: "subject-one",
		})
		require.NoError(t, err)
		require.Equal(t, "alice", first.Name)
		require.Equal(t, filepath.Join(homeBase, "alice"), first.Dir)
		_, err = m.SetUserName("alice", "avery")
		require.NoError(t, err)
		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "avery@one.example", ProviderUsername: "avery@one.example",
			Dir:      filepath.Join(homeBase, "avery@one.example"),
			BrokerID: "broker", ProviderID: "subject-one",
		}, "avery")
		require.NoError(t, err)
		require.Equal(t, first.Dir, updated.Dir)

		second, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: alice, ProviderUsername: alice, Dir: filepath.Join(homeBase, alice),
			BrokerID: "broker", ProviderID: "subject-two",
		})
		require.NoError(t, err)
		require.Equal(t, alice, second.Name)
		require.Equal(t, filepath.Join(homeBase, alice), second.Dir)
		require.NotEqual(t, first.UID, second.UID)
		renamed, err := userstestutils.DBManager(m).UserByName("avery")
		require.NoError(t, err)
		require.Equal(t, filepath.Join(homeBase, "alice"), renamed.Dir)
	})

	t.Run("local account with uncreated home is rejected", func(t *testing.T) {
		requireLocalHomeConflict(t, "localmissinghome", "newuser@example.com")
	})

	t.Run("bind-mounted assigned home is rejected", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		root := t.TempDir()
		teamHome := filepath.Join(root, "team")
		mountedTeam := filepath.Join(root, "mounted-team")
		require.NoError(t, os.MkdirAll(teamHome, 0700))
		require.NoError(t, os.MkdirAll(mountedTeam, 0700))
		if err := unix.Mount(teamHome, mountedTeam, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mountedTeam, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mountedTeam, err)
			}
		})

		m := newManagerForShortNameTests(t, t.TempDir(), false)
		const owner = "home-owner@example.com"
		_, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: owner, ProviderUsername: owner, Dir: teamHome,
			BrokerID: "broker", ProviderID: "subject-owner",
		}, owner)
		require.NoError(t, err)
		_, err = m.SetUserName(owner, "renamed-home-owner")
		require.NoError(t, err)

		const second = "home-second@example.com"
		_, err = m.UpdateAuthenticatedUser(types.UserInfo{
			Name: second, ProviderUsername: second, Dir: mountedTeam,
			BrokerID: "broker", ProviderID: "subject-second",
		}, second)
		require.ErrorContains(t, err, "home directory")
		require.ErrorContains(t, err, "renamed-home-owner")
		_, err = m.UserByName(second)
		require.ErrorIs(t, err, users.NoDataFoundError{})
	})

	t.Run("case variant local account protects its home", func(t *testing.T) {
		requireLocalHomeConflict(t, "AuthdCaseHome", "authdcasehome")
	})

	t.Run("uncreated homes under bind-mounted parents are rejected", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		root := t.TempDir()
		srvHomes := filepath.Join(root, "srv", "homes")
		mntHomes := filepath.Join(root, "mnt", "homes")
		require.NoError(t, os.MkdirAll(srvHomes, 0700))
		require.NoError(t, os.MkdirAll(mntHomes, 0700))
		if err := unix.Mount(srvHomes, mntHomes, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntHomes, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntHomes, err)
			}
		})

		m := newManagerForShortNameTests(t, t.TempDir(), false)
		const owner = "alice@example.com"
		_, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: owner, ProviderUsername: owner, Dir: filepath.Join(srvHomes, "alice"),
			BrokerID: "broker", ProviderID: "subject-owner",
		}, owner)
		require.NoError(t, err)
		_, err = m.SetUserName(owner, "avery")
		require.NoError(t, err)

		const second = "bob@example.com"
		_, err = m.UpdateAuthenticatedUser(types.UserInfo{
			Name: second, ProviderUsername: second, Dir: filepath.Join(mntHomes, "alice"),
			BrokerID: "broker", ProviderID: "subject-second",
		}, second)
		require.ErrorContains(t, err, "home directory")
		require.ErrorContains(t, err, "avery")
		_, err = m.UserByName(second)
		require.ErrorIs(t, err, users.NoDataFoundError{})
	})

	t.Run("short name protects uncreated bind-mounted home", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		root := t.TempDir()
		srvHomes := filepath.Join(root, "srv", "homes")
		mntHomes := filepath.Join(root, "mnt", "homes")
		require.NoError(t, os.MkdirAll(srvHomes, 0700))
		require.NoError(t, os.MkdirAll(mntHomes, 0700))
		if err := unix.Mount(srvHomes, mntHomes, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntHomes, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntHomes, err)
			}
		})

		m := newManagerForShortNameTests(t, t.TempDir(), true)
		database := userstestutils.DBManager(m)
		row := db.NewUserRow("renamed-owner", 48602, 48602, "", filepath.Join(srvHomes, "alice"), "",
			"broker", "subject-owner", "owner@example.com")
		require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(row.Name, row.GID, row.Name)}, nil))

		const login = "alice@example.com"
		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: login, ProviderUsername: login, Dir: filepath.Join(mntHomes, login),
			BrokerID: "broker", ProviderID: "subject-alice",
		}, login)
		require.NoError(t, err)
		require.Equal(t, login, updated.Name)
		require.Equal(t, filepath.Join(mntHomes, login), updated.Dir)
	})

	t.Run("bind-mounted ancestor and descendant homes overlap", func(t *testing.T) {
		root := t.TempDir()
		srvTeam := filepath.Join(root, "srv", "team")
		mntTeam := filepath.Join(root, "mnt", "team")
		existingChild := filepath.Join(srvTeam, "existing-child")
		require.NoError(t, os.MkdirAll(existingChild, 0700))
		require.NoError(t, os.MkdirAll(mntTeam, 0700))

		// Verify the root-directory guard even when bind mounts are unavailable.
		require.False(t, users.SameHomeDir("/", filepath.Join(root, "does-not-exist")))
		require.False(t, users.SameHomeDir(filepath.Join(root, "does-not-exist"), "/"))

		if err := unix.Mount(srvTeam, mntTeam, "", uintptr(unix.MS_BIND), ""); err != nil {
			t.Skipf("bind mounts are unavailable: %v", err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(mntTeam, unix.MNT_DETACH); err != nil {
				t.Errorf("cleanup: could not unmount %q: %v", mntTeam, err)
			}
		})

		uncreatedChild := filepath.Join(srvTeam, "alice")
		require.True(t, users.SameHomeDir(mntTeam, uncreatedChild))
		require.True(t, users.SameHomeDir(uncreatedChild, mntTeam))
		require.True(t, users.SameHomeDir(mntTeam, existingChild))
		require.True(t, users.SameHomeDir(existingChild, mntTeam))
	})

	t.Run("pre-provisioned full-name home is allowed", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		homeBase := t.TempDir()
		const fullName = "newuser@example.com"
		home := filepath.Join(homeBase, fullName)
		require.NoError(t, os.MkdirAll(home, 0700))
		marker := filepath.Join(home, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("provisioned"), 0600))
		m := newManagerForShortNameTests(t, t.TempDir(), false)
		updated, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: fullName, ProviderUsername: fullName, Dir: home,
			BrokerID: "broker", ProviderID: "subject-pre",
		})
		require.NoError(t, err)
		require.Equal(t, fullName, updated.Name)
		require.Equal(t, home, updated.Dir)
		require.FileExists(t, marker)
	})

	t.Run("shared home for non-renamed accounts is allowed", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		sharedHome := filepath.Join(t.TempDir(), "shared")
		require.NoError(t, os.MkdirAll(sharedHome, 0700))
		marker := filepath.Join(sharedHome, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("shared"), 0600))
		m := newManagerForShortNameTests(t, t.TempDir(), false)
		for i, login := range []string{"shared-one@example.com", "shared-two@example.com"} {
			_, err := m.UpdateAuthenticatedUser(types.UserInfo{
				Name: login, ProviderUsername: login, Dir: sharedHome,
				BrokerID: "broker", ProviderID: fmt.Sprintf("subject-shared-%d", i),
			}, login)
			require.NoError(t, err)
		}

		_, err := m.DeleteUser("shared-one@example.com", true)
		require.ErrorContains(t, err, "shared-two@example.com")
		require.FileExists(t, marker)
	})

	t.Run("shared placeholder homes are allowed", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		m := newManagerForShortNameTests(t, t.TempDir(), false)
		for i, home := range []string{"/nonexistent", "/var/empty", "/", "/dev/null"} {
			for j := range 2 {
				login := fmt.Sprintf("placeholder-%d-%d@example.com", i, j)
				_, err := m.UpdateAuthenticatedUser(types.UserInfo{
					Name: login, ProviderUsername: login, Dir: home,
					BrokerID: "broker", ProviderID: fmt.Sprintf("subject-placeholder-%d-%d", i, j),
				}, login)
				require.NoError(t, err)
			}
		}
	})

	t.Run("SetHomeDir rejects uncreated home assigned to another account", func(t *testing.T) {
		mockRenameGroupFile(t, "")
		homeBase := t.TempDir()
		m := newManagerForShortNameTests(t, t.TempDir(), false)
		aliceHome := filepath.Join(homeBase, "alice-uncreated")
		bobHome := filepath.Join(homeBase, "bob-uncreated")
		_, err := m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "alice@example.com", ProviderUsername: "alice@example.com", Dir: aliceHome,
			BrokerID: "broker", ProviderID: "subject-alice",
		})
		require.NoError(t, err)
		_, err = m.UpdateAuthenticatedUser(types.UserInfo{
			Name: "bob@example.com", ProviderUsername: "bob@example.com", Dir: bobHome,
			BrokerID: "broker", ProviderID: "subject-bob",
		})
		require.NoError(t, err)

		_, err = m.SetHomeDir("bob@example.com", aliceHome)
		require.ErrorContains(t, err, "already assigned")
		require.ErrorContains(t, err, "alice@example.com")
		stored, err := m.UserByName("bob@example.com")
		require.NoError(t, err)
		require.Equal(t, bobHome, stored.Dir)
	})
}

func seedRenameUser(t *testing.T, database *db.Manager, name, provider, subject string, uid, gid uint32, group, ugid string) {
	t.Helper()
	row := db.NewUserRow(name, uid, gid, "", filepath.Join(t.TempDir(), name), "", "broker", subject, provider)
	require.NoError(t, database.UpdateUserEntry(row, []db.GroupRow{db.NewGroupRow(group, gid, ugid)}, nil))
}

func requireLocalHomeConflict(t *testing.T, localName, login string) {
	t.Helper()

	mockRenameGroupFile(t, "")
	passwdPath := filepath.Join(t.TempDir(), "passwd")
	assignedHome := filepath.Join(t.TempDir(), "assigned")
	require.NoError(t, os.WriteFile(passwdPath,
		fmt.Appendf(nil, "%s:x:48501:48501::%s:/bin/bash\n", localName, assignedHome), 0600))
	localentries.Z_ForTests_SetPasswdPath(passwdPath)
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)

	m := newManagerForShortNameTests(t, t.TempDir(), false)
	_, err := m.UpdateAuthenticatedUser(types.UserInfo{
		Name: login, ProviderUsername: login, Dir: assignedHome,
		BrokerID: "broker", ProviderID: "subject-local-conflict",
	}, login)
	require.ErrorContains(t, err, "home directory")
	require.ErrorContains(t, err, localName)
	_, err = m.UserByName(login)
	require.ErrorIs(t, err, users.NoDataFoundError{})
}

// Tests using a mocked group file must not run in parallel.
func mockRenameGroupFile(t *testing.T, contents string) string {
	t.Helper()
	groupPath := filepath.Join(t.TempDir(), "group")
	require.NoError(t, os.WriteFile(groupPath, []byte(contents), 0600))
	localentries.Z_ForTests_SetGroupPath(groupPath, groupPath)
	t.Cleanup(localentries.Z_ForTests_RestoreDefaultOptions)
	return groupPath
}

func TestMountInfoBindMountConflict(t *testing.T) {
	const mountInfo = `100 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
101 100 8:1 /srv/team /mnt/team rw,relatime - ext4 /dev/sda1 rw
102 100 8:1 /srv/alice/bob /mnt/bob rw,relatime - ext4 /dev/sda1 rw
103 100 8:2 / /data rw,relatime - ext4 /dev/sdb1 rw
104 100 8:2 /alice/bob /mnt/bob-on-data rw,relatime - ext4 /dev/sdb1 rw
105 100 8:1 /srv/my\040team /mnt/escaped rw,relatime - ext4 /dev/sda1 rw
`
	for _, tc := range []struct {
		name, target, other string
		want                bool
	}{
		{name: "bind mount descendant source", target: "/srv/alice", other: "/mnt/bob", want: true},
		{name: "bind mount ancestor source", target: "/srv/team", other: "/mnt/team/bob", want: true},
		{name: "bind mount on separate filesystem", target: "/data/alice", other: "/mnt/bob-on-data", want: true},
		{name: "escaped space in source path", target: "/srv/my team", other: "/mnt/escaped/sub", want: true},
		{name: "unrelated path", target: "/srv/alice", other: "/srv/carol", want: false},
		{name: "sibling prefix", target: "/srv/alice", other: "/srv/alice2", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, users.MountInfoBindMountConflict(mountInfo, tc.target, tc.other))
		})
	}
}
