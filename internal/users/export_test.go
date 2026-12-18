package users

import (
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/types"
)

func (m *Manager) DB() *db.Manager {
	return m.db
}

func (m *Manager) RealIDGenerator() *IDGenerator {
	//nolint:forcetypeassert  // We really want to panic if it's not true.
	return m.idGenerator.(*IDGenerator)
}

func (m *Manager) GetOldUserInfoFromDB(name string) (*types.UserInfo, error) {
	_, info, err := m.getOldUserInfoFromDB(name)
	return info, err
}

func ResolvePathForComparison(path string) string {
	return resolvePathForComparison(path)
}

func CompareNewUserInfoWithUserInfoFromDB(newUserInfo, dbUserInfo types.UserInfo) bool {
	return len(diffNormalizedUserInfo(newUserInfo, dbUserInfo)) == 0
}

func DiffNewUserInfoWithUserInfoFromDB(newUserInfo, dbUserInfo types.UserInfo) []string {
	return diffNormalizedUserInfo(newUserInfo, dbUserInfo)
}

func (m *Manager) UsersWithPrimaryGroup(gid uint32) ([]string, error) {
	return m.usersWithPrimaryGroup(gid)
}

func MountInfoBindMountConflict(mountInfo, target, other string) bool {
	return bindMountConflict(parseMountInfo(mountInfo), target, other)
}

func SameHomeDir(a, b string) bool {
	return sameHomeDir(a, b)
}

func (m *Manager) HoldUserManagementLock() (release func()) {
	m.userManagementMu.Lock()
	return m.userManagementMu.Unlock
}

const (
	SystemdDynamicUIDMin = systemdDynamicUIDMin
	SystemdDynamicUIDMax = systemdDynamicUIDMax
)
