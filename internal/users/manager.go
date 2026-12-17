// Package users support all common action on the system for user handling.
package users

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/canonical/authd/internal/decorate"
	"github.com/canonical/authd/internal/fileutils"
	"github.com/canonical/authd/internal/systemd"
	"github.com/canonical/authd/internal/users/db"
	"github.com/canonical/authd/internal/users/localentries"
	userslocking "github.com/canonical/authd/internal/users/locking"
	"github.com/canonical/authd/internal/users/proc"
	"github.com/canonical/authd/internal/users/tempentries"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
)

// Config is the configuration for the user manager.
type Config struct {
	UIDMin            uint32 `mapstructure:"uid_min" yaml:"uid_min"`
	UIDMax            uint32 `mapstructure:"uid_max" yaml:"uid_max"`
	GIDMin            uint32 `mapstructure:"gid_min" yaml:"gid_min"`
	GIDMax            uint32 `mapstructure:"gid_max" yaml:"gid_max"`
	UseShortUsernames bool   `mapstructure:"use_short_usernames" yaml:"use_short_usernames"`
}

// DefaultConfig is the default configuration for the user manager.
var DefaultConfig = Config{
	UIDMin: 10000,
	UIDMax: 60000,
	GIDMin: 10000,
	GIDMax: 60000,
}

// Manager is the manager for any user related operation.
type Manager struct {
	// userManagementMu protects user registration and updates, as well as lock
	// state changes that must be serialized with authenticated updates.
	userManagementMu sync.Mutex

	db                 *db.Manager
	config             Config
	preAuthRecords     *tempentries.PreAuthUserRecords
	idGenerator        IDGeneratorIface
	subordinateIDFiles []string
	// renameMu serializes SetUserName's DB update with unchanged authenticated
	// logins without blocking those logins behind slow operations like SetUserID
	// chown or DeleteUser home removal. Lock order: userManagementMu -> renameMu.
	renameMu sync.RWMutex
}

// ErrUserLocked is returned when an authenticated update targets a locked user.
var ErrUserLocked = errors.New("user is locked")

// ErrLocalNameRequired is returned when a login does not use the locally set username.
var ErrLocalNameRequired = errors.New("login requires the locally set username")

type options struct {
	idGenerator        IDGeneratorIface
	preAuthStore       systemd.DescriptorStore
	subordinateIDFiles []string
}

// WithPreAuthStore supplies a descriptor store. This option is useful in tests.
func WithPreAuthStore(store systemd.DescriptorStore) Option {
	return func(o *options) {
		o.preAuthStore = store
	}
}

// WithSubordinateIDFiles overrides the /etc/subuid and /etc/subgid paths.
// This option is useful in tests.
func WithSubordinateIDFiles(files ...string) Option {
	return func(o *options) {
		o.subordinateIDFiles = files
	}
}

// Option is a function that allows changing some of the default behaviors of the manager.
type Option func(*options)

// WithIDGenerator makes the manager use a specific ID generator.
// This option is only useful in tests.
func WithIDGenerator(g IDGeneratorIface) Option {
	return func(o *options) {
		o.idGenerator = g
	}
}

// NewManager creates a new user manager.
func NewManager(config Config, dbDir string, args ...Option) (m *Manager, err error) {
	log.Debugf(context.Background(), "Creating user manager with config: %+v", config)

	opts := &options{}
	for _, arg := range args {
		arg(opts)
	}
	if opts.subordinateIDFiles == nil {
		opts.subordinateIDFiles = []string{"/etc/subuid", "/etc/subgid"}
	}

	if opts.idGenerator == nil {
		// Check that the ID ranges are valid.
		if config.UIDMin >= config.UIDMax {
			return nil, fmt.Errorf("UID_MIN (%d) must be less than UID_MAX (%d)", config.UIDMin, config.UIDMax)
		}
		if config.GIDMin >= config.GIDMax {
			return nil, fmt.Errorf("GID_MIN (%d) must be less than GID_MAX (%d)", config.GIDMin, config.GIDMax)
		}
		// UIDs/GIDs larger than a signed int32 are known to cause issues in various programs,
		// so they should be avoided (see https://systemd.io/UIDS-GIDS/)
		if config.UIDMax > math.MaxInt32 {
			return nil, fmt.Errorf("UID_MAX (%d) must be less than or equal to %d", config.UIDMax, math.MaxInt32)
		}
		if config.GIDMax > math.MaxInt32 {
			return nil, fmt.Errorf("GID_MAX (%d) must be less than or equal to %d", config.GIDMax, math.MaxInt32)
		}

		// Check that the ID ranges are not overlapping with systemd dynamic service users.
		rangesOverlap := func(min1, max1, min2, max2 uint32) bool {
			return (min1 <= max2 && max1 >= min2) || (min2 <= max1 && max2 >= min1)
		}

		if rangesOverlap(config.UIDMin, config.UIDMax, systemdDynamicUIDMin, systemdDynamicUIDMax) {
			return nil, fmt.Errorf("UID range (%d-%d) overlaps with systemd dynamic service users range (%d-%d)", config.UIDMin, config.UIDMax, systemdDynamicUIDMin, systemdDynamicUIDMax)
		}
		if rangesOverlap(config.GIDMin, config.GIDMax, systemdDynamicUIDMin, systemdDynamicUIDMax) {
			return nil, fmt.Errorf("GID range (%d-%d) overlaps with systemd dynamic service users range (%d-%d)", config.GIDMin, config.GIDMax, systemdDynamicUIDMin, systemdDynamicUIDMax)
		}

		// Check that the number of possible UIDs is at least twice the number of possible pre-auth users.
		numUIDs := config.UIDMax - config.UIDMin + 1
		minNumUIDs := uint32(tempentries.MaxPreAuthUsers * 2)
		if numUIDs < minNumUIDs {
			return nil, fmt.Errorf("UID range configured via UID_MIN and UID_MAX is too small (%d), must be at least %d", numUIDs, minNumUIDs)
		}

		opts.idGenerator = &IDGenerator{
			UIDMin: config.UIDMin,
			UIDMax: config.UIDMax,
			GIDMin: config.GIDMin,
			GIDMax: config.GIDMax,
		}
	}

	m = &Manager{
		config:             config,
		idGenerator:        opts.idGenerator,
		subordinateIDFiles: opts.subordinateIDFiles,
	}

	m.db, err = db.New(dbDir)
	if err != nil {
		return nil, err
	}
	if opts.preAuthStore != nil {
		m.preAuthRecords, err = tempentries.NewStoredPreAuthUserRecords(opts.preAuthStore)
	} else {
		m.preAuthRecords, err = tempentries.NewPersistentPreAuthUserRecords()
	}
	if err != nil {
		m.db.Close()
		return nil, fmt.Errorf("failed to restore pre-auth users: %w", err)
	}
	for uid, loginName := range m.preAuthRecords.ReservedUsers() {
		if user, err := m.db.UserByID(uid); err == nil {
			if preAuthMatchesUser(loginName, uid, user) {
				if err := m.preAuthRecords.MarkCompleted(uid); err != nil {
					_ = m.Stop()
					return nil, err
				}
			} else {
				log.Warningf(context.Background(),
					"Pre-auth reservation for %q (UID and GID %d) does not match stored user %q (GID %d); keeping reservation pinned",
					loginName, uid, user.Name, user.GID)
			}
		} else if !errors.Is(err, db.NoDataFoundError{}) {
			_ = m.Stop()
			return nil, err
		}
	}

	return m, nil
}

// ShortUsernameAllowed reports whether new accounts can use short Unix names.
func (m *Manager) ShortUsernameAllowed() bool {
	return m.config.UseShortUsernames
}

// Stop closes the underlying db.
func (m *Manager) Stop() error {
	return errors.Join(m.preAuthRecords.Close(), m.db.Close())
}

// UpdateUser updates the user information in the db.
// It permits updates to locked accounts. Use UpdateAuthenticatedUser after authentication.
func (m *Manager) UpdateUser(u types.UserInfo) error {
	return m.updateUser(&u, false, "")
}

// UpdateAuthenticatedUser updates and returns the selected account. It rejects
// locked accounts and requires the original login to use any locally set name.
func (m *Manager) UpdateAuthenticatedUser(u types.UserInfo, loginNames ...string) (types.UserInfo, error) {
	loginName := u.Name
	if len(loginNames) != 0 {
		loginName = loginNames[0]
	}
	if err := m.updateUser(&u, true, strings.ToLower(loginName)); err != nil {
		return types.UserInfo{}, err
	}
	return u, nil
}

func (m *Manager) updateUser(u *types.UserInfo, authenticated bool, loginName string) (err error) {
	defer decorate.OnError(&err, "failed to update user %q", u.Name)

	log.Debugf(context.TODO(), "Updating user %q", u.Name)

	if u.Name == "" {
		return errors.New("empty username")
	}
	request := *u
	request.Name = strings.ToLower(request.Name)
	request.ProviderUsername = strings.ToLower(request.ProviderUsername)
	if request.ProviderID != "" && request.BrokerID == "" {
		return fmt.Errorf("provider ID for user %q is not scoped by a broker ID", request.Name)
	}

	var oldUserInfo *types.UserInfo
	var oldRow db.UserRow
	var hasLocalName, legacyPrimaryGroup bool
	var primaryGID uint32
	var pendingDiffs []string
	var conflictingProviderUsernameOwner string
	reportProviderUsernameConflict := func() {
		if conflictingProviderUsernameOwner == "" {
			return
		}
		log.Warningf(context.Background(),
			"Not updating provider username for user %q to %q because it is already used by user %q; keeping %q",
			u.Name, request.ProviderUsername, conflictingProviderUsernameOwner, u.ProviderUsername)
	}
	checkUserNeedsUpdate := func(underLock bool) (bool, error) {
		*u = request
		pendingDiffs = nil

		selected, conflictingOwner, err := m.resolveIdentity(
			request.Name, request.BrokerID, request.ProviderID, request.ProviderUsername, request.Name)
		if err != nil {
			return false, err
		}
		conflictingProviderUsernameOwner = conflictingOwner
		if selected.Name != "" {
			u.Name = selected.Name
		}

		log.Debugf(context.TODO(), "Loading profile for selected user %q", u.Name)
		var row db.UserRow
		row, oldUserInfo, err = m.getOldUserInfoFromDB(u.Name)
		oldRow = row
		if err != nil {
			return false, err
		}
		// The unlocked selection may have raced with an update. Only a row
		// with the same identity and lock state can justify skipping the write.
		if loginIdentityFromUserRow(row) != selected {
			if underLock {
				return false, fmt.Errorf("identity of user %q changed while loading their profile", u.Name)
			}
			return true, nil
		}
		hasLocalName = row.NameIsLocalOverride
		if authenticated && hasLocalName && loginName != row.Name {
			return false, fmt.Errorf("user %q was renamed to %q: %w", loginName, row.Name, ErrLocalNameRequired)
		}

		if authenticated && row.Locked {
			return false, fmt.Errorf("user %q is locked: %w", row.Name, ErrUserLocked)
		}

		primaryGroup := types.GroupInfo{Name: u.Name, UGID: u.Name}
		if hasLocalName {
			// A renamed user may have a shared primary group or a system GID.
			// Keep it rather than creating a new private group and changing the GID.
			primaryGID = row.GID
			primaryGroup = types.GroupInfo{}
			for _, g := range oldUserInfo.Groups {
				if g.GID == nil || *g.GID != primaryGID {
					continue
				}
				if !slices.ContainsFunc(request.Groups, func(other types.GroupInfo) bool {
					return other.UGID != "" && (other.UGID == g.UGID || (g.UGID == "" && other.Name == g.Name))
				}) {
					primaryGroup = g
				}
				break
			}
		}
		legacyPrimaryGroup = primaryGroup.Name != "" && primaryGroup.UGID == ""
		if primaryGroup.Name == "" {
			u.Groups = slices.Clone(request.Groups)
		} else {
			u.Groups = append([]types.GroupInfo{primaryGroup}, request.Groups...)
		}
		if oldUserInfo == nil {
			if u.ProviderUsername == "" {
				u.ProviderUsername = request.Name
			}
			if u.BrokerID != "" && u.RequireStableProviderIDForNewUsers && u.ProviderID == "" {
				return false, fmt.Errorf("broker %q did not provide a provider ID for new user %q; the broker may need to be updated to a version that identifies users by a stable provider ID", u.BrokerID, u.Name)
			}
			return true, nil
		}
		u.UID = row.UID
		if u.ProviderUsername == "" {
			u.ProviderUsername = oldUserInfo.ProviderUsername
			if u.ProviderUsername == "" {
				u.ProviderUsername = oldUserInfo.Name
			}
		}
		if conflictingProviderUsernameOwner != "" {
			u.ProviderUsername = oldUserInfo.ProviderUsername
			if u.ProviderUsername == "" {
				u.ProviderUsername = oldUserInfo.Name
			}
		}
		// An older daemon can create an exact Unix name that shadows another
		// account's alias. Keep both identities without trying to claim it.
		if u.ProviderUsername == u.Name {
			conflict, err := m.db.UserLoginNameConflict(u.Name, u.UID)
			if err != nil {
				return false, err
			}
			if conflict != "" {
				u.ProviderUsername = oldUserInfo.ProviderUsername
			}
		}
		// Keep stored bindings, home directory, and shell (matching
		// db.UpdateUserEntry) so repeat logins for shortened or customized
		// accounts do not trigger unnecessary writes or stale path checks.
		if u.BrokerID == "" {
			u.BrokerID = row.BrokerID
		}
		if u.ProviderID == "" {
			u.ProviderID = row.ProviderID
		}
		if oldUserInfo.Dir != "" {
			u.Dir = oldUserInfo.Dir
		}
		if oldUserInfo.Shell != "" {
			u.Shell = oldUserInfo.Shell
		}
		pendingDiffs = diffNormalizedUserInfo(*u, *oldUserInfo)
		if u.BrokerID != row.BrokerID || u.ProviderID != row.ProviderID {
			pendingDiffs = append(pendingDiffs, "broker binding changed")
		}
		if len(pendingDiffs) == 0 {
			log.Debugf(context.TODO(), "User %q in database is up to date with current user info", u.Name)
			return false, nil
		}
		log.Debugf(context.TODO(), "User %q exists in database but needs update", u.Name)
		return true, nil
	}

	// Avoid waiting on slow management operations (such as SetUserID chown or
	// DeleteUser home removal) when nothing changed. Authenticated logins still
	// recheck under renameMu.RLock so a concurrent SetUserName cannot slip past.
	needsUpdate, err := checkUserNeedsUpdate(false)
	if err != nil {
		return err
	}
	if !needsUpdate {
		if !authenticated {
			reportProviderUsernameConflict()
			return nil
		}
		m.renameMu.RLock()
		needsUpdate, err = checkUserNeedsUpdate(true)
		m.renameMu.RUnlock()
		if err != nil {
			return err
		}
		if !needsUpdate {
			reportProviderUsernameConflict()
			return nil
		}
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	// Recheck the identity and lock state under the mutex before any write.
	needsUpdate, err = checkUserNeedsUpdate(true)
	if err != nil {
		return err
	}
	reportProviderUsernameConflict()
	if !needsUpdate {
		return nil
	}

	if oldUserInfo == nil {
		log.Debugf(context.TODO(), "User %q needs update: new user", u.Name)
	} else {
		log.Debugf(context.TODO(), "User %q needs update: %s", u.Name, strings.Join(pendingDiffs, ", "))
	}

	lockedEntries, unlockEntries, err := localentries.WithUserDBLock()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlockEntries()) }()

	// Pick a short name only after selecting the identity, and only for a new
	// account. A collision must not redirect the login to the name's owner.
	if oldUserInfo == nil {
		homeChecked, err := m.maybeShortenUsername(lockedEntries, u)
		if err != nil {
			return err
		}
		if !homeChecked {
			if err := m.checkHomeDirForNewUser(lockedEntries, u.Dir); err != nil {
				return err
			}
		}
	}

	// Keep the UID and private-group GID reserved through group allocation.
	var savedUser db.UserRow
	var canonicalPreAuthUID, providerPreAuthUID uint32
	for i, name := range [...]string{u.Name, u.ProviderUsername} {
		if i == 1 && (name == "" || name == u.Name) {
			continue
		}
		uid, release, complete, holdErr := m.preAuthRecords.HoldUser(name)
		if errors.Is(holdErr, tempentries.NoDataFoundError{}) {
			continue
		}
		if holdErr != nil {
			return holdErr
		}
		defer func() {
			if preAuthMatchesUser(name, uid, savedUser) {
				err = errors.Join(err, complete())
			}
			release()
		}()
		if oldUserInfo != nil {
			// Existing users keep their stored UID.
			continue
		}
		if existing, err := m.db.UserByID(uid); err == nil && existing.Name != u.Name {
			return fmt.Errorf("pre-auth UID %d for %q is already assigned to %q", uid, name, existing.Name)
		} else if err != nil && !errors.Is(err, db.NoDataFoundError{}) {
			return err
		}
		if i == 0 {
			canonicalPreAuthUID = uid
		} else {
			providerPreAuthUID = uid
		}
	}

	if oldUserInfo == nil {
		if canonicalPreAuthUID != 0 {
			u.UID = canonicalPreAuthUID
		} else {
			unique, err := lockedEntries.IsUniqueUserName(u.Name)
			if err != nil {
				return err
			}
			if !unique {
				log.Warningf(context.Background(), "User %q already exists", u.Name)
				return fmt.Errorf("another system user exists with %q name", u.Name)
			}

			if providerPreAuthUID != 0 {
				u.UID = providerPreAuthUID
				log.Debugf(context.Background(), "Using pre-auth UID %d for user %q", u.UID, u.Name)
			} else {
				var cleanupUID func()
				u.UID, cleanupUID, err = m.idGenerator.GenerateUID(lockedEntries, m)
				if err != nil {
					return err
				}
				defer cleanupUID()
				log.Debugf(context.Background(), "Using new UID %d for user %q", u.UID, u.Name)
			}
		}
	}

	var loginNames []string
	if oldUserInfo == nil {
		loginNames = append(loginNames, u.Name)
	}
	loginNames = append(loginNames, u.ProviderUsername)
	for _, name := range loginNames {
		// A downgraded daemon may create a Unix name that shadows an existing alias.
		if name == "" || (oldUserInfo != nil && name == oldUserInfo.ProviderUsername) {
			continue
		}
		conflict, err := m.db.UserLoginNameConflict(name, u.UID)
		if err != nil {
			return fmt.Errorf("failed to check login name %q: %w", name, err)
		}
		if conflict != "" {
			return fmt.Errorf("login name %q is already in use by user %q", name, conflict)
		}
	}
	if u.ProviderUsername != "" && u.ProviderUsername != u.Name &&
		(oldUserInfo == nil || oldUserInfo.ProviderUsername != u.ProviderUsername) {
		unique, err := lockedEntries.IsUniqueUserName(u.ProviderUsername)
		if err != nil {
			return err
		}
		if !unique {
			if oldUserInfo == nil {
				return fmt.Errorf("provider username %q is already used by a system user", u.ProviderUsername)
			}
			keptUsername := oldUserInfo.ProviderUsername
			if keptUsername == "" {
				// A downgraded daemon may have used the old Unix name as
				// another account's alias; keep the empty alias instead.
				conflict, err := m.db.UserLoginNameConflict(oldUserInfo.Name, u.UID)
				if err != nil {
					return err
				}
				if conflict == "" {
					keptUsername = oldUserInfo.Name
				}
			}
			log.Warningf(context.Background(),
				"Not updating provider username for user %q to %q because it is already used by a system user; keeping %q",
				u.Name, u.ProviderUsername, keptUsername)
			u.ProviderUsername = keptUsername
			// Recompute pending diffs: if only the rejected alias differed, skip writing.
			if len(diffNormalizedUserInfo(*u, *oldUserInfo)) == 0 &&
				u.BrokerID == oldRow.BrokerID && u.ProviderID == oldRow.ProviderID {
				return nil
			}
		}
	}

	var groupRows []db.GroupRow
	var localGroups []string
	var newGroups []types.GroupInfo
	var userPrivateGroup *types.GroupInfo
	if !hasLocalName {
		userPrivateGroup = &u.Groups[0]
	}
	for i := range u.Groups {
		g := &u.Groups[i]
		if g.Name == "" {
			return fmt.Errorf("empty group name for user %q", u.Name)
		}

		// The legacy primary group came from the database, not from the broker.
		if i == 0 && legacyPrimaryGroup {
			groupRows = append(groupRows, db.NewGroupRow(g.Name, primaryGID, ""))
			continue
		}
		if g.UGID == "" {
			// An empty UGID means that the group is local, i.e. it's not stored in the database but expected to be
			// already present in /etc/group.
			localGroups = append(localGroups, g.Name)
			continue
		}

		// It's not a local group, so before storing it in the database, check if a group with the same name already
		// exists.
		if err := m.checkGroupNameConflict(g.Name, g.UGID); err != nil {
			return err
		}

		// Check if the group already exists in the database
		oldGroup, err := m.findGroup(*g)
		if err != nil && !errors.Is(err, db.NoDataFoundError{}) {
			// Unexpected error
			return err
		}
		if !errors.Is(err, db.NoDataFoundError{}) {
			// The group already exists in the database, use the existing GID to avoid permission issues.
			g.GID = &oldGroup.GID
		}

		if g.GID == nil {
			// The group does not exist in the database.
			if g == userPrivateGroup {
				// On first login the user private group doesn't exist yet, so we default to GID = UID.
				// Subsequent logins will find the existing group above and preserve any custom GID.
				g.GID = &u.UID
			} else {
				// Else, we add it to the list of new groups to create, since we need to generate a GID for it.
				newGroups = append(newGroups, *g)
				continue
			}
		}

		groupRows = append(groupRows, db.NewGroupRow(g.Name, *g.GID, g.UGID))
	}

	if len(newGroups) > 0 {
		for _, g := range newGroups {
			unique, err := lockedEntries.IsUniqueGroupName(g.Name)
			if err != nil {
				return err
			}
			// If a system group with that name already exists, we log a warning and skip the creation of this group.
			if !unique {
				log.Warningf(context.Background(), "Group '%[1]s' already exists on the system, skipping creation. To have the user added to this local group, add them to the IdP group 'linux-%[1]s'.", g.Name)
				continue
			}

			gid, cleanupGID, err := m.idGenerator.GenerateGID(lockedEntries, m)
			if err != nil {
				return err
			}
			defer cleanupGID()

			g.GID = &gid
			groupRows = append(groupRows, db.NewGroupRow(g.Name, *g.GID, g.UGID))
			log.Debugf(context.Background(), "Using new GID %d for group %q", gid, u.Name)
		}
	}

	var oldLocalGroups []string
	if oldUserInfo != nil {
		for _, g := range oldUserInfo.Groups {
			if g.GID != nil {
				// Legacy authd groups may not have a UGID.
				continue
			}
			oldLocalGroups = append(oldLocalGroups, g.Name)
		}
	}

	if userPrivateGroup != nil {
		primaryGID = *userPrivateGroup.GID
	}
	userRow := db.NewUserRow(u.Name, u.UID, primaryGID, u.Gecos, u.Dir, u.Shell, u.BrokerID, u.ProviderID, u.ProviderUsername)

	if err = m.db.UpdateUserEntry(userRow, groupRows, localGroups); err != nil {
		return err
	}
	savedUser = userRow

	// Update local groups.
	if err := localentries.UpdateGroups(lockedEntries, u.Name, localGroups, oldLocalGroups); err != nil {
		return err
	}

	if err = checkHomeDirOwner(userRow.Dir, userRow.UID, userRow.GID); err != nil {
		log.Warningf(context.Background(), "Failed to check home directory ownership: %v", err)
	}

	return nil
}

var shortUsernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*\$?$`)

// maybeShortenUsername is called for new accounts with both account locks held.
// It reports whether the resulting u.Dir was already checked for conflicts.
func (m *Manager) maybeShortenUsername(lockedEntries *localentries.UserDBLocked, u *types.UserInfo) (bool, error) {
	if !m.ShortUsernameAllowed() || u.Name != u.ProviderUsername {
		return false, nil
	}
	shortName, domain, _ := strings.Cut(u.Name, "@")
	if domain == "" || len(shortName) > types.MaxUserNameLength || !shortUsernamePattern.MatchString(shortName) {
		return false, nil
	}

	shortDir := ""
	parent, base := filepath.Split(strings.TrimRight(u.Dir, string(os.PathSeparator)))
	if strings.EqualFold(base, u.Name) {
		shortDir = parent + shortName
	}

	available, err := m.shortUsernameAvailable(lockedEntries, shortName, shortDir, u.Groups[1:])
	if err != nil || !available {
		return false, err
	}

	if shortDir != "" {
		u.Dir = shortDir
	}
	u.Name = shortName
	u.Groups[0] = types.GroupInfo{Name: shortName, UGID: shortName}
	return shortDir != "", nil
}

// homeDirOwner returns the name of another account assigned to dir, or "".
// When excludeUID is non-zero, the matching authd account is ignored.
func (m *Manager) homeDirOwner(lockedEntries *localentries.UserDBLocked, dir, excludeName string, excludeUID uint32) (string, error) {
	if dir == "" || isSharedPlaceholderHome(dir) {
		return "", nil
	}

	dbUsers, err := m.db.AllUsers()
	if err != nil {
		return "", err
	}
	for _, u := range dbUsers {
		if (excludeUID != 0 && u.UID == excludeUID) || isSharedPlaceholderHome(u.Dir) {
			continue
		}
		if sameHomeDir(dir, u.Dir) {
			return u.Name, nil
		}
	}
	localUsers, err := lockedEntries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, u := range localUsers {
		if isSharedPlaceholderHome(u.Dir) {
			continue
		}
		if sameHomeDir(dir, u.Dir) {
			return u.Name, nil
		}
	}
	nssUsers, err := lockedEntries.GetUserEntries()
	if err != nil {
		return "", err
	}
	for _, u := range nssUsers {
		if (excludeUID != 0 && u.UID == excludeUID && u.Name == excludeName) || isSharedPlaceholderHome(u.Dir) {
			continue
		}
		if sameHomeDir(dir, u.Dir) {
			return u.Name, nil
		}
	}
	return "", nil
}

func (m *Manager) checkHomeDirAssignedToAnotherUser(lockedEntries *localentries.UserDBLocked, dir, excludeName string, excludeUID uint32) error {
	owner, err := m.homeDirOwner(lockedEntries, dir, excludeName, excludeUID)
	if err != nil {
		return err
	}
	if owner != "" {
		return fmt.Errorf("home directory %q is already assigned to user %q", dir, owner)
	}
	return nil
}

// checkHomeDirForNewUser rejects a new account whose home collides with a
// renamed authd account's retained home or a local /etc/passwd account.
// Non-renamed remote accounts may intentionally share a home directory.
func (m *Manager) checkHomeDirForNewUser(lockedEntries *localentries.UserDBLocked, dir string) error {
	if dir == "" || isSharedPlaceholderHome(dir) {
		return nil
	}
	dbUsers, err := m.db.AllUsers()
	if err != nil {
		return err
	}
	for _, u := range dbUsers {
		if !u.NameIsLocalOverride || isSharedPlaceholderHome(u.Dir) {
			continue
		}
		if sameHomeDir(dir, u.Dir) {
			return fmt.Errorf("home directory %q is already assigned to user %q", dir, u.Name)
		}
	}
	localUsers, err := lockedEntries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, u := range localUsers {
		if isSharedPlaceholderHome(u.Dir) {
			continue
		}
		if sameHomeDir(dir, u.Dir) {
			return fmt.Errorf("home directory %q is already assigned to user %q", dir, u.Name)
		}
	}
	return nil
}

func (m *Manager) shortUsernameAvailable(lockedEntries *localentries.UserDBLocked, name, shortDir string, groups []types.GroupInfo) (bool, error) {
	if slices.ContainsFunc(groups, func(g types.GroupInfo) bool { return g.Name == name || g.UGID == name }) {
		return false, nil
	}
	if _, err := m.db.UserByNameOrProviderUsername(name); !errors.Is(err, db.NoDataFoundError{}) {
		return false, err
	}
	if _, err := m.findGroup(types.GroupInfo{Name: name, UGID: name}); !errors.Is(err, db.NoDataFoundError{}) {
		return false, err
	}
	// A live pre-auth record for the short name belongs to a different login.
	if _, reserved := m.preAuthRecords.ReservationUID(name); reserved {
		return false, nil
	}

	// Check local files even when NSS does not return their entries.
	users, err := lockedEntries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if slices.ContainsFunc(users, func(u types.UserEntry) bool { return u.Name == name }) {
		return false, nil
	}
	if shortDir != "" {
		// Even a dangling symlink occupies the proposed home.
		if _, err := os.Lstat(shortDir); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		owner, err := m.homeDirOwner(lockedEntries, shortDir, "", 0)
		if err != nil || owner != "" {
			return false, err
		}
	}
	localGroups, err := lockedEntries.GetLocalGroupEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if slices.ContainsFunc(localGroups, func(g types.GroupEntry) bool { return g.Name == name }) {
		return false, nil
	}

	unique, err := lockedEntries.IsUniqueUserName(name)
	if err != nil || !unique {
		return false, err
	}
	return lockedEntries.IsUniqueGroupName(name)
}

// pathsOverlap reports whether a and b are the same path or one is an ancestor
// of the other. The filesystem root is never treated as a user's home.
func pathsOverlap(a, b string) bool {
	if a == string(os.PathSeparator) || b == string(os.PathSeparator) {
		return false
	}
	return pathIsSameOrDescendant(a, b) || pathIsSameOrDescendant(b, a)
}

// sameHomeDir reports whether two home paths overlap (same directory, ancestor,
// or descendant), even when the final components do not exist yet and an
// existing ancestor is accessed through a bind mount or symlink.
func sameHomeDir(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	cleanA := filepath.Clean(a)
	cleanB := filepath.Clean(b)
	if pathsOverlap(cleanA, cleanB) {
		return true
	}
	resolvedA := resolvePathForComparison(a)
	resolvedB := resolvePathForComparison(b)
	if resolvedA == string(os.PathSeparator) || resolvedB == string(os.PathSeparator) {
		return false
	}
	if pathsOverlap(resolvedA, resolvedB) {
		return true
	}
	infoA, suffixA, okA := existingHomeAncestor(resolvedA)
	if !okA {
		return false
	}
	infoB, suffixB, okB := existingHomeAncestor(resolvedB)
	if !okB {
		return false
	}
	if os.SameFile(infoA, infoB) {
		return suffixA == "" || suffixB == "" ||
			pathsOverlap(filepath.Join(string(os.PathSeparator), suffixA), filepath.Join(string(os.PathSeparator), suffixB))
	}
	if suffixA == "" && hasSameFileAncestor(infoA, resolvedB) {
		return true
	}
	return suffixB == "" && hasSameFileAncestor(infoB, resolvedA)
}

func existingHomeAncestor(path string) (os.FileInfo, string, bool) {
	path = filepath.Clean(path)
	for current := path; ; {
		if info, err := os.Stat(current); err == nil {
			suffix, err := filepath.Rel(current, path)
			if err != nil {
				return nil, "", false
			}
			if suffix == "." {
				suffix = ""
			}
			return info, suffix, true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil, "", false
		}
		current = parent
	}
}

// resolvePathForComparison resolves symlinks (including dangling targets and
// symlinks before "..") without losing the suffix of an uncreated path.
func resolvePathForComparison(path string) string {
	const maxSymlinks = 40
	pending := strings.Split(path, string(os.PathSeparator))
	resolved := ""
	if filepath.IsAbs(path) {
		resolved = string(os.PathSeparator)
	}
	symlinks := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if resolved == "" || resolved == "." {
				resolved = ".."
			} else {
				resolved = filepath.Dir(resolved)
			}
			continue
		}
		candidate := filepath.Join(resolved, part)
		info, err := os.Lstat(candidate)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			resolved = candidate
			continue
		}
		if symlinks >= maxSymlinks {
			return filepath.Join(append([]string{candidate}, pending...)...)
		}
		symlinks++
		target, err := os.Readlink(candidate)
		if err != nil {
			resolved = candidate
			continue
		}
		targetParts := strings.Split(target, string(os.PathSeparator))
		if filepath.IsAbs(target) {
			resolved = string(os.PathSeparator)
		}
		pending = append(targetParts, pending...)
	}
	if resolved == "" {
		return "."
	}
	return resolved
}

func (m *Manager) getOldUserInfoFromDB(name string) (db.UserRow, *types.UserInfo, error) {
	oldUser, oldGroups, oldLocalGroups, err := m.db.UserWithGroups(name)
	if errors.Is(err, db.NoDataFoundError{}) {
		return db.UserRow{}, nil, nil
	}
	if err != nil {
		return db.UserRow{}, nil, err
	}

	return oldUser, userInfoFromUserAndGroupRows(oldUser, oldGroups, oldLocalGroups), nil
}

// diffNormalizedUserInfo normalizes newUserInfo for comparison against dbUserInfo
// (overriding UID and group GIDs to match existing DB values, since those are
// assigned by authd and not by the broker) and returns the diff between the two.
// An empty slice means the users are equal.
func diffNormalizedUserInfo(newUserInfo, dbUserInfo types.UserInfo) []string {
	// The new user UID may be set or unset, but we're going to use the one we
	// saved, so normalize it before comparing.
	newUserInfo.UID = dbUserInfo.UID

	// Normalize group GIDs: the broker may send different or absent GIDs, so
	// match each new group to its existing DB counterpart (by UGID, falling
	// back to name for legacy records where UGID was not stored).
	for idx, g := range newUserInfo.Groups {
		oldGroupIdx := slices.IndexFunc(dbUserInfo.Groups, func(dg types.GroupInfo) bool {
			if dg.UGID == "" {
				// Do not compare through UGID if the one of the existing group is
				// empty, because we didn't store the UGID in 0.3.7 and earlier.
				return dg.Name == g.Name
			}
			return dg.UGID == g.UGID
		})
		if oldGroupIdx < 0 {
			continue
		}
		newUserInfo.Groups[idx].GID = dbUserInfo.Groups[oldGroupIdx].GID
	}

	return dbUserInfo.Diff(newUserInfo)
}

// SetUserIDResp is the response type of SetUserID.
type SetUserIDResp struct {
	IDChanged           bool
	HomeDirOwnerChanged bool
	Warnings            []string
}

// SetUserID sets the UID of the user matching the Unix or provider login name.
func (m *Manager) SetUserID(name string, uid uint32) (resp *SetUserIDResp, err error) {
	resp = &SetUserIDResp{}

	if name == "" {
		return nil, errors.New("empty username")
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	oldUser, err := m.db.UserByLoginName(strings.ToLower(name))
	if err != nil {
		return nil, err
	}
	name = oldUser.Name
	log.Debugf(context.TODO(), "Updating UID for user %q to %d", name, uid)

	if uid > math.MaxInt32 {
		return nil, fmt.Errorf("UID %d is too large to convert to int32", uid)
	}

	// Call lckpwdf to avoid race conditions with other processes which add UIDs
	err = userslocking.WriteLock()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, userslocking.WriteUnlock()) }()

	// Check if the user already has the given UID
	if oldUser.UID == uid {
		warning := fmt.Sprintf("User '%s' already has UID %d.", name, uid)
		log.Info(context.Background(), warning)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	}
	if err := m.preAuthRecords.CheckNotReserved(uid); err != nil {
		return nil, err
	}

	// Check if another user already has the given UID
	_, err = user.LookupId(strconv.FormatUint(uint64(uid), 10))
	var userErr user.UnknownUserIdError
	if err != nil && !errors.As(err, &userErr) {
		// Unexpected error
		return nil, err
	}
	if err == nil {
		return nil, fmt.Errorf("UID %d already exists", uid)
	}

	// Check if the user has active processes
	err = proc.CheckUserBusy(name, oldUser.UID)
	if err != nil {
		return nil, err
	}

	err = m.db.SetUserID(name, uid)
	if err != nil {
		return nil, err
	}
	resp.IDChanged = true

	// Check if the home directory is currently owned by the user.
	homeUID, _, err := getHomeDirOwner(oldUser.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		warning := fmt.Sprintf("Warning: Could not get owner of home directory '%s', not updating ownership.", oldUser.Dir)
		log.Warningf(context.Background(), "%s: %v", warning, err)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		// The home directory does not exist, so we don't need to change the owner.
		log.Debugf(context.Background(), "Home directory %q for user %q does not exist, skipping ownership change", oldUser.Dir, name)
		return resp, nil
	}

	if homeUID != oldUser.UID {
		warning := fmt.Sprintf("Warning: Not updating ownership of home directory '%s' because it is not owned by UID %d (current owner: %d).", oldUser.Dir, oldUser.UID, homeUID)
		log.Warning(context.Background(), warning)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	}

	// Change the ownership of all files in the home directory from the old UID to the new UID.
	log.Debugf(context.Background(), "Changing ownership of home directory %q from UID %d to UID %d", oldUser.Dir, oldUser.UID, uid)
	err = fileutils.ChownRecursiveFrom(
		oldUser.Dir,
		&fileutils.ChownUIDArgs{FromUID: oldUser.UID, ToUID: uid},
		nil,
	)
	if err != nil {
		return resp, err
	}
	resp.HomeDirOwnerChanged = true

	return resp, nil
}

// SetGroupIDResp is the response type of SetGroupID.
type SetGroupIDResp struct {
	IDChanged           bool
	HomeDirOwnerChanged bool
	Warnings            []string
}

// SetGroupID updates the GID of the group with the given name to the specified GID.
func (m *Manager) SetGroupID(name string, gid uint32) (resp *SetGroupIDResp, err error) {
	name = strings.ToLower(name)
	log.Debugf(context.TODO(), "Updating GID for group %q to %d", name, gid)
	resp = &SetGroupIDResp{}

	if name == "" {
		return nil, errors.New("empty group name")
	}

	if gid > math.MaxInt32 {
		return nil, fmt.Errorf("GID %d is too large to convert to int32", gid)
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	// Call lckpwdf to avoid race conditions with other processes which add GIDs
	err = userslocking.WriteLock()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, userslocking.WriteUnlock()) }()

	// Check if the group already has the given GID
	oldGroup, err := m.db.GroupByLoginName(name)
	if err != nil {
		return nil, err
	}
	name = oldGroup.Name
	if oldGroup.GID == gid {
		warning := fmt.Sprintf("Group '%s' already has GID %d.", name, gid)
		log.Info(context.Background(), warning)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	}
	if err := m.preAuthRecords.CheckNotReserved(gid); err != nil {
		return nil, err
	}

	// Check if another group already has the given GID
	_, err = user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
	var userErr user.UnknownGroupIdError
	if err != nil && !errors.As(err, &userErr) {
		// Unexpected error
		return nil, err
	}
	if err == nil {
		return nil, fmt.Errorf("GID %d already exists", gid)
	}

	userRows, err := m.db.SetGroupID(name, gid)
	if err != nil {
		return nil, err
	}
	resp.IDChanged = true

	for _, userRow := range userRows {
		changed, warning, updateErr := m.updateUserHomeDirOwnership(userRow, oldGroup.GID, gid)
		if updateErr != nil {
			err = errors.Join(err, updateErr)
		}
		if warning != "" {
			resp.Warnings = append(resp.Warnings, warning)
		}
		resp.HomeDirOwnerChanged = changed
	}

	return resp, err
}

func (m *Manager) updateUserHomeDirOwnership(userRow db.UserRow, oldGID uint32, newGID uint32) (changed bool, warning string, err error) {
	// Check if the home directory is currently owned by the group
	_, homeGID, err := getHomeDirOwner(userRow.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		warning := fmt.Sprintf("Warning: Could not get owner of home directory '%s', not updating ownership.", userRow.Dir)
		log.Warningf(context.Background(), "%s: %v", warning, err)
		return false, warning, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		// The home directory does not exist, so we don't need to change the owner.
		log.Debugf(context.Background(), "Not updating ownership of home directory %q for user %q because it does not exist", userRow.Dir, userRow.Name)
		return false, "", nil
	}

	if homeGID != oldGID {
		warning := fmt.Sprintf("Warning: Not updating ownership of home directory '%s' because it is not owned by GID %d (current owner: %d).", userRow.Dir, oldGID, homeGID)
		log.Warning(context.Background(), warning)
		return false, warning, nil
	}

	// Change the ownership of all files in the home directory from the old GID to the new GID.
	log.Debugf(context.Background(), "Changing ownership of home directory %q from GID %d to GID %d", userRow.Dir, oldGID, newGID)
	err = fileutils.ChownRecursiveFrom(
		userRow.Dir,
		nil,
		&fileutils.ChownGIDArgs{FromGID: oldGID, ToGID: newGID},
	)
	if err != nil {
		return false, "", err
	}

	return true, "", nil
}

// checkGroupNameConflict checks if a group with the given name already exists.
// If it does, it checks if it has the same UGID.
func (m *Manager) checkGroupNameConflict(name string, ugid string) error {
	// First check in our database.
	existingGroup, err := m.db.GroupByName(name)
	if err != nil && !errors.Is(err, db.NoDataFoundError{}) {
		// Unexpected error
		return err
	}

	if errors.Is(err, db.NoDataFoundError{}) {
		// The group does not exist in the database, the check in the system
		// can be delayed to the registration point.
		return nil
	}

	// A group with that name already exists in the database, check if it has the same UGID.
	// Ignore it if the UGID of the existing group is empty, because we didn't store the UGID in 0.3.7 and earlier.
	if existingGroup.UGID == "" {
		return nil
	}
	if existingGroup.UGID != ugid {
		log.Errorf(context.Background(), "Group %q already exists in the database with UGID %q (expected %q)", name, existingGroup.UGID, ugid)
		return errors.New("found a different group with the same name in the database")
	}

	// The group exists in the database and has the same UGID, so we can proceed.
	return nil
}

func (m *Manager) findGroup(group types.GroupInfo) (oldGroup db.GroupRow, err error) {
	// Search by UGID first to support renaming groups
	oldGroup, err = m.db.GroupByUGID(group.UGID)
	if err == nil {
		return oldGroup, nil
	}
	if !errors.Is(err, db.NoDataFoundError{}) {
		// Unexpected error
		return oldGroup, err
	}

	// The group was not found by UGID. Search by name, because we didn't store the UGID in 0.3.7 and earlier.
	return m.db.GroupByName(group.Name)
}

func getHomeDirOwner(home string) (uid uint32, gid uint32, err error) {
	fileInfo, err := os.Stat(home)
	if err != nil {
		return 0, 0, err
	}

	sys, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("failed to get file info")
	}

	return sys.Uid, sys.Gid, nil
}

// checkHomeDirOwner checks if the home directory of the user is owned by the user and the user's group.
// If not, it logs a warning.
func checkHomeDirOwner(home string, uid, gid uint32) error {
	oldUID, oldGID, err := getHomeDirOwner(home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		// The home directory does not exist, so we don't need to check the owner.
		return nil
	}

	// Check if the home directory is owned by the user.
	if oldUID != uid && oldGID != gid {
		log.Warningf(context.Background(), "Home directory %q is not owned by UID %d and GID %d. To fix this, run `sudo chown -R %d:%d %q`.", home, uid, gid, uid, gid, home)
		return nil
	}
	if oldUID != uid {
		log.Warningf(context.Background(), "Home directory %q is not owned by UID %d. To fix this, run `sudo chown -R --from=%d %d %q`.", home, oldUID, oldUID, uid, home)
	}
	if oldGID != gid {
		log.Warningf(context.Background(), "Home directory %q is not owned by GID %d. To fix this, run `sudo chown -R --from=:%d :%d %q`.", home, oldGID, oldGID, gid, home)
	}

	return nil
}

// SetShell sets the shell of the user matching the Unix or provider login name.
func (m *Manager) SetShell(username, shell string) (warnings []string, err error) {
	if username == "" {
		return nil, errors.New("empty username")
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	userRow, err := m.db.UserByLoginName(strings.ToLower(username))
	if err != nil {
		return nil, err
	}

	err = checkValidPasswdPath(shell)
	if err != nil {
		return nil, fmt.Errorf("invalid shell: %w", err)
	}

	err = checkValidShell(shell)
	if err != nil {
		// We allow root to set an invalid shell but print a warning
		warnings = append(warnings, fmt.Sprintf("Warning: %s", err.Error()))
	}

	if err = m.db.SetShell(userRow.Name, shell); err != nil {
		return warnings, err
	}

	return warnings, nil
}

// SetHomeDirResp is the response type of SetHomeDir.
type SetHomeDirResp struct {
	HomeDirChanged bool
	HomeDirMoved   bool
	Warnings       []string
}

// SetHomeDir sets the home directory of the user matching the Unix or provider
// login name. If the current directory exists, rename(2) moves it to the new
// location, which must be on the same filesystem.
func (m *Manager) SetHomeDir(name, home string) (resp *SetHomeDirResp, err error) {
	resp = &SetHomeDirResp{}

	if name == "" {
		return nil, errors.New("empty username")
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	oldUser, err := m.db.UserByLoginName(strings.ToLower(name))
	if err != nil {
		return nil, err
	}
	name = oldUser.Name
	log.Debugf(context.TODO(), "Updating home directory for user %q to %q", name, home)

	if err = checkValidPasswdPath(home); err != nil {
		return nil, fmt.Errorf("invalid homedir: %w", err)
	}

	// Check if the user already has the given home directory.
	if oldUser.Dir == home {
		warning := fmt.Sprintf("User '%s' already has home directory '%s'.", name, home)
		log.Info(context.Background(), warning)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	}

	// Check if the user has active processes.
	if err = proc.CheckUserBusy(name, oldUser.UID); err != nil {
		return nil, err
	}

	lockedEntries, unlockEntries, err := localentries.WithUserDBLock()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unlockEntries()) }()

	// Refuse to overwrite an existing path at the destination.
	if _, err = os.Lstat(home); err == nil {
		return nil, fmt.Errorf("new home directory '%s' already exists", home)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("could not check new home directory '%s': %w", home, err)
	}
	if err = m.checkHomeDirAssignedToAnotherUser(lockedEntries, home, name, oldUser.UID); err != nil {
		return nil, err
	}

	// If the current home directory does not exist, only update the database
	// record without creating the new directory (this mirrors `usermod -m`).
	if _, err = os.Lstat(oldUser.Dir); errors.Is(err, os.ErrNotExist) {
		log.Debugf(context.Background(), "Home directory %q for user %q does not exist, only updating the database record", oldUser.Dir, name)
		if err = m.db.SetHomeDir(name, home); err != nil {
			return nil, err
		}
		resp.HomeDirChanged = true
		warning := fmt.Sprintf("Warning: Current home directory '%s' does not exist, not creating the new one.", oldUser.Dir)
		log.Warning(context.Background(), warning)
		resp.Warnings = append(resp.Warnings, warning)
		return resp, nil
	} else if err != nil {
		return nil, fmt.Errorf("could not check current home directory '%s': %w", oldUser.Dir, err)
	}

	// Move the home directory to the new location. Do this before updating the
	// database so that a failure leaves the user record untouched.
	log.Debugf(context.Background(), "Moving home directory of user %q from %q to %q", name, oldUser.Dir, home)
	if err = fileutils.Lrename(oldUser.Dir, home); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			return nil, fmt.Errorf("cannot move home directory across filesystems (EXDEV); move %q manually (e.g. via a temporary path), then re-run this command to update the database to %q (which must not already exist)", oldUser.Dir, home)
		}
		return nil, fmt.Errorf("failed to move home directory from '%s' to '%s': %w", oldUser.Dir, home, err)
	}

	if err = m.db.SetHomeDir(name, home); err != nil {
		// Best-effort rollback of the move to keep the database and the
		// filesystem consistent.
		log.Warningf(context.Background(), "Could not update record for user %q in the database. Rolling back the home directory to its original location %q.", name, oldUser.Dir)
		if rerr := fileutils.Lrename(home, oldUser.Dir); rerr != nil {
			log.Warningf(context.Background(), "Failed to move home directory back to %q: %v. Try moving it manually.", oldUser.Dir, rerr)
		}
		return nil, err
	}
	resp.HomeDirChanged = true
	resp.HomeDirMoved = true

	return resp, nil
}

// SetUserNameResp reports the canonical names and any other effects of the rename.
type SetUserNameResp struct {
	OldName, NewName    string
	PrivateGroupRenamed bool
	Warnings            []string
}

// SetUserName sets the Unix name of the account matching oldName. It keeps the
// account's provider identity and does not move its home directory.
func (m *Manager) SetUserName(oldName, newName string) (resp SetUserNameResp, err error) {
	if oldName == "" {
		return resp, errors.New("empty old username")
	}
	// Lowercase before validating because some Unicode characters expand in
	// UTF-8 byte length when lowercased (for example U+023A -> U+2C65).
	newName = strings.ToLower(newName)
	if err := types.ValidateUserName(newName); err != nil {
		return resp, err
	}

	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	oldUser, err := m.db.UserByLoginName(strings.ToLower(oldName))
	if err != nil {
		return resp, err
	}
	oldName = oldUser.Name
	if newName == oldName {
		return resp, errors.New("old and new usernames are the same")
	}
	if oldUser.ProviderID == "" || oldUser.BrokerID == "" {
		return resp, fmt.Errorf("cannot rename user %q because it has no stable provider ID", oldName)
	}
	if oldUser.ProviderUsername == "" {
		return resp, fmt.Errorf("cannot rename user %q because it has no stored provider username; log in again before renaming it", oldName)
	}
	if owner, err := m.db.UserLoginNameConflict(newName, oldUser.UID); err != nil {
		return resp, err
	} else if owner != "" {
		return resp, fmt.Errorf("username %q already in use by user %q", newName, owner)
	}
	// A downgraded daemon may have created an exact name that shadows an
	// alias. A rollback would not be able to restore that conflicting name.
	if owner, err := m.db.UserLoginNameConflict(oldName, oldUser.UID); err != nil {
		return resp, err
	} else if owner != "" {
		return resp, fmt.Errorf("cannot rename user %q while its name is also used by user %q", oldName, owner)
	}
	if _, reserved := m.preAuthRecords.ReservationUID(newName); reserved {
		return resp, fmt.Errorf("username %q is held by a pre-authentication connection", newName)
	}

	lockedEntries, unlockEntries, err := localentries.WithUserDBLock()
	if err != nil {
		return resp, err
	}
	defer func() { err = errors.Join(err, unlockEntries()) }()

	ownAlias := newName == oldUser.ProviderUsername && !oldUser.NameIsLocalOverride
	unique, err := renameUserNameAvailable(lockedEntries, newName, oldUser, ownAlias)
	if err != nil {
		return resp, err
	}
	if !unique {
		return resp, fmt.Errorf("username %q already exists in the system", newName)
	}
	if err := proc.CheckUserBusy(oldName, oldUser.UID); err != nil {
		return resp, err
	}

	groupOldName := oldName
	if owned, err := isOwnedInSystem(lockedEntries, oldName, oldUser.UID); err != nil {
		return resp, err
	} else if !owned {
		// A local /etc/passwd account or another NSS source shadows oldName;
		// its group memberships must stay untouched.
		groupOldName = ""
	}

	providerAlias := ""
	if !oldUser.NameIsLocalOverride && oldUser.ProviderUsername != oldName {
		// An exact Unix name, a local /etc/passwd account, or another NSS
		// source can shadow the alias.
		owner, err := m.db.UserByLoginName(oldUser.ProviderUsername)
		if err != nil {
			return resp, err
		}
		if owner.UID == oldUser.UID {
			owned, err := isOwnedInSystem(lockedEntries, oldUser.ProviderUsername, oldUser.UID)
			if err != nil {
				return resp, err
			}
			if owned {
				providerAlias = oldUser.ProviderUsername
			}
		}
	}

	if err := m.checkSubordinateIDRename(oldName, providerAlias, newName); err != nil {
		return resp, err
	}

	primaryGroup, err := m.db.GroupByID(oldUser.GID)
	if err != nil && !errors.Is(err, db.NoDataFoundError{}) {
		return resp, err
	}
	renamePrivateGroup := db.IsPrivateGroupForUser(primaryGroup, oldUser)
	if renamePrivateGroup {
		primaryUsers, err := m.usersWithPrimaryGroup(primaryGroup.GID)
		if err != nil {
			return resp, err
		}
		groupWithMembers, err := m.db.GroupWithMembersByID(primaryGroup.GID)
		if err != nil {
			return resp, err
		}
		if slices.ContainsFunc(primaryUsers, func(name string) bool { return name != oldName }) ||
			slices.ContainsFunc(groupWithMembers.Users, func(name string) bool { return name != oldName }) {
			// Another user shares this group, so it is not private.
			renamePrivateGroup = false
		}
	}
	if renamePrivateGroup {
		if _, err := m.findGroup(types.GroupInfo{Name: newName, UGID: newName}); err == nil {
			return resp, fmt.Errorf("group name %q already in use in the database", newName)
		} else if !errors.Is(err, db.NoDataFoundError{}) {
			return resp, err
		}
		unique, err := renameGroupNameAvailable(lockedEntries, newName, primaryGroup, ownAlias)
		if err != nil {
			return resp, err
		}
		if !unique {
			return resp, fmt.Errorf("group name %q already exists in the system", newName)
		}
	} else if primaryGroup.GID == oldUser.GID &&
		db.IsPrivateGroupForUser(primaryGroup, db.UserRow{Name: newName, GID: oldUser.GID}) {
		// Prevent turning a shared primary group into a name/UGID match that a
		// later rename would misclassify as private and rename.
		return resp, fmt.Errorf("cannot rename user %q to %q because it matches non-private primary group %q",
			oldName, newName, primaryGroup.Name)
	}

	m.renameMu.Lock()
	err = m.db.SetUserName(oldName, newName, true, renamePrivateGroup)
	if err == nil {
		// A failed group-file write leaves that file untouched. Undo the database
		// rename, including the previous override flag and private-group decision,
		// before returning the error.
		if err = lockedEntries.RenameUserInGroups(groupOldName, providerAlias, newName); err != nil {
			if rollbackErr := m.db.SetUserName(newName, oldName, oldUser.NameIsLocalOverride, renamePrivateGroup); rollbackErr != nil {
				err = errors.Join(err, fmt.Errorf("could not restore username %q in the database (still named %q): %w",
					oldName, newName, rollbackErr))
			}
		}
	}
	m.renameMu.Unlock()
	if err != nil {
		return SetUserNameResp{}, err
	}
	resp = SetUserNameResp{OldName: oldName, NewName: newName, PrivateGroupRenamed: renamePrivateGroup}

	if slices.Contains(strings.Split(filepath.Clean(oldUser.Dir), string(os.PathSeparator)), oldName) {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf(
			"Warning: the home directory %q still refers to the old username. It was not renamed to avoid data loss.", oldUser.Dir))
	}
	return resp, nil
}

// isOwnedInSystem reports whether name belongs to uid in the system user
// database. A local /etc/passwd account or another NSS account with the same
// name shadows the authd account.
func isOwnedInSystem(lockedEntries *localentries.UserDBLocked, name string, uid uint32) (bool, error) {
	localUsers, err := lockedEntries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if slices.ContainsFunc(localUsers, func(u types.UserEntry) bool { return u.Name == name }) {
		return false, nil
	}
	u, err := user.Lookup(name)
	var unknown user.UnknownUserError
	switch {
	case errors.As(err, &unknown):
		return true, nil
	case err != nil:
		return false, err
	case u.Uid == strconv.FormatUint(uint64(uid), 10):
		return true, nil
	default:
		return false, nil
	}
}

func renameUserNameAvailable(entries *localentries.UserDBLocked, name string, oldUser db.UserRow, ownAlias bool) (bool, error) {
	localUsers, err := entries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if slices.ContainsFunc(localUsers, func(u types.UserEntry) bool { return u.Name == name }) {
		return false, nil
	}

	unique, err := entries.IsUniqueUserName(name)
	if err != nil || unique || !ownAlias {
		return unique, err
	}
	// NSS may have returned the account's own provider alias.
	u, err := user.Lookup(name)
	return err == nil && u.Username == oldUser.Name && u.Uid == strconv.FormatUint(uint64(oldUser.UID), 10), nil
}

func renameGroupNameAvailable(entries *localentries.UserDBLocked, name string, oldGroup db.GroupRow, ownAlias bool) (bool, error) {
	localGroups, err := entries.GetLocalGroupEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if slices.ContainsFunc(localGroups, func(g types.GroupEntry) bool { return g.Name == name }) {
		return false, nil
	}

	unique, err := entries.IsUniqueGroupName(name)
	if err != nil || unique || !ownAlias {
		return unique, err
	}
	g, err := user.LookupGroup(name)
	return err == nil && g.Name == oldGroup.Name && g.Gid == strconv.FormatUint(uint64(oldGroup.GID), 10), nil
}

// LockUser sets the "locked" field to true for the given user.
func (m *Manager) LockUser(username string) error {
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	identity, err := m.LoginIdentityByName(username)
	if err != nil {
		return err
	}
	if err := m.db.UpdateLockedFieldForUser(identity.Name, true); err != nil {
		return err
	}

	return nil
}

// UnlockUser sets the "locked" field to false for the given user.
func (m *Manager) UnlockUser(username string) error {
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	identity, err := m.LoginIdentityByName(username)
	if err != nil {
		return err
	}
	if err := m.db.UpdateLockedFieldForUser(identity.Name, false); err != nil {
		return err
	}

	return nil
}

// DeleteUser removes the user matching the login name and returns its identity.
// If removeHome is true, the user's home directory is also removed.
func (m *Manager) DeleteUser(username string, removeHome bool) (_ types.LoginIdentity, err error) {
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	userRow, err := m.db.UserByLoginName(strings.ToLower(username))
	if err != nil {
		return types.LoginIdentity{}, err
	}
	lockedEntries, unlockEntries, err := localentries.WithUserDBLock()
	if err != nil {
		return types.LoginIdentity{}, err
	}
	defer func() { err = errors.Join(err, unlockEntries()) }()

	// Check for shared or nested home directories (including across symlinked
	// parents) before mutating any state so a refusal leaves both accounts,
	// their local group memberships, and files untouched.
	if removeHome && userRow.Dir != "" {
		if err := m.checkHomeDirSafeToRemove(lockedEntries, userRow.Dir, userRow.Name, userRow.UID); err != nil {
			return types.LoginIdentity{}, fmt.Errorf("cannot remove home directory %q for user %q: %w", userRow.Dir, userRow.Name, err)
		}
	}

	// Remove the user from any local groups they are a member of.
	_, _, localGroups, err := m.db.UserWithGroups(userRow.Name)
	if err != nil {
		return types.LoginIdentity{}, err
	}
	if err := localentries.UpdateGroups(lockedEntries, userRow.Name, nil, localGroups); err != nil {
		return types.LoginIdentity{}, err
	}

	if err := m.db.DeleteUser(userRow.UID); err != nil {
		return types.LoginIdentity{}, err
	}

	// Delete the user's primary group only if authd manages it and no remaining user has it as primary.
	primaryUserNames, err := m.usersWithPrimaryGroup(userRow.GID)
	if err != nil {
		return types.LoginIdentity{}, fmt.Errorf("failed to check for users with primary group for user %q: %w", userRow.Name, err)
	}
	if len(primaryUserNames) == 0 {
		if err := m.db.DeleteGroup(userRow.GID); err != nil && !errors.Is(err, db.NoDataFoundError{}) {
			return types.LoginIdentity{}, fmt.Errorf("failed to delete primary group for user %q: %w", userRow.Name, err)
		}
	}

	if removeHome && userRow.Dir != "" {
		if err := os.RemoveAll(userRow.Dir); err != nil {
			return types.LoginIdentity{}, fmt.Errorf("failed to remove home directory %q for user %q: %w", userRow.Dir, userRow.Name, err)
		}
	}

	return loginIdentityFromUserRow(userRow), nil
}

// checkHomeDirSafeToRemove rejects recursive removal of dir when it is not an
// absolute normalized path, resolves to "/", or matches or contains another
// authd, local /etc/passwd, or NSS account's home.
// Resolved paths are used for comparison only; callers remove the original dir.
func (m *Manager) checkHomeDirSafeToRemove(lockedEntries *localentries.UserDBLocked, dir, excludeName string, excludeUID uint32) error {
	if !filepath.IsAbs(dir) {
		return errors.New("refusing to remove relative home directory")
	}
	targetClean := filepath.Clean(dir)
	if targetClean == string(os.PathSeparator) {
		return errors.New("refusing to remove root directory")
	}
	// Resolve symlinks on the raw path before cleaning so "symlink/../other"
	// matches what os.RemoveAll actually traverses.
	targetResolved := resolvePathForComparison(dir)
	if targetResolved == string(os.PathSeparator) {
		return errors.New("refusing to remove root directory")
	}
	targetInfo, targetStatErr := os.Stat(dir)
	mountEntries, mountErr := readMountInfo()

	conflicts := func(otherDir string) bool {
		if otherDir == "" {
			return false
		}
		otherClean := filepath.Clean(otherDir)
		if pathIsSameOrDescendant(otherClean, targetClean) {
			return true
		}
		otherResolved := resolvePathForComparison(otherDir)
		if pathIsSameOrDescendant(otherResolved, targetResolved) {
			return true
		}
		if targetStatErr == nil &&
			(hasSameFileAncestor(targetInfo, otherDir) ||
				(otherResolved != otherClean && hasSameFileAncestor(targetInfo, otherResolved))) {
			return true
		}
		if mountErr == nil &&
			(bindMountConflict(mountEntries, targetResolved, otherResolved) ||
				bindMountConflict(mountEntries, targetClean, otherClean)) {
			return true
		}
		return false
	}

	dbUsers, err := m.db.AllUsers()
	if err != nil {
		return err
	}
	for _, u := range dbUsers {
		if u.UID == excludeUID {
			continue
		}
		if conflicts(u.Dir) {
			return fmt.Errorf("path is used by or contains home directory of user %q", u.Name)
		}
	}

	// Local /etc/passwd entries survive authd DeleteUser even if they share a UID.
	localUsers, err := lockedEntries.GetLocalUserEntries()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, u := range localUsers {
		if conflicts(u.Dir) {
			return fmt.Errorf("path is used by or contains home directory of user %q", u.Name)
		}
	}

	nssUsers, err := lockedEntries.GetUserEntries()
	if err != nil {
		return err
	}
	for _, u := range nssUsers {
		if u.Name == excludeName && u.UID == excludeUID {
			continue
		}
		if conflicts(u.Dir) {
			return fmt.Errorf("path is used by or contains home directory of user %q", u.Name)
		}
	}
	return nil
}

// isSharedPlaceholderHome reports homes that system and temporary accounts
// intentionally share.
func isSharedPlaceholderHome(dir string) bool {
	switch filepath.Clean(dir) {
	case "/nonexistent", "/var/empty", "/", "/dev/null":
		return true
	default:
		return false
	}
}

// mountInfoEntry is the subset of a /proc/self/mountinfo line needed to map a
// path to its location on the underlying filesystem.
type mountInfoEntry struct {
	majorMinor string
	root       string
	mountPoint string
}

func readMountInfo() ([]mountInfoEntry, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMountInfo(string(data)), nil
}

func parseMountInfo(content string) []mountInfoEntry {
	var entries []mountInfoEntry
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		entries = append(entries, mountInfoEntry{
			majorMinor: fields[2],
			root:       unescapeMountInfoPath(fields[3]),
			mountPoint: filepath.Clean(unescapeMountInfoPath(fields[4])),
		})
	}
	return entries
}

func unescapeMountInfoPath(path string) string {
	if !strings.Contains(path, `\`) {
		return path
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '\\' && i+3 < len(path) &&
			path[i+1] >= '0' && path[i+1] <= '3' &&
			path[i+2] >= '0' && path[i+2] <= '7' &&
			path[i+3] >= '0' && path[i+3] <= '7' {
			b.WriteByte((path[i+1]-'0')<<6 | (path[i+2]-'0')<<3 | (path[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

func mountInfoFor(entries []mountInfoEntry, path string) (mountInfoEntry, bool) {
	var best mountInfoEntry
	found := false
	for _, entry := range entries {
		if !pathIsSameOrDescendant(path, entry.mountPoint) {
			continue
		}
		if !found || len(entry.mountPoint) >= len(best.mountPoint) {
			best = entry
			found = true
		}
	}
	return best, found
}

// superblockPath maps an absolute path to its location on the underlying
// filesystem so paths reached through a bind mount become comparable.
func superblockPath(entries []mountInfoEntry, path string) (majorMinor, superPath string, ok bool) {
	entry, ok := mountInfoFor(entries, path)
	if !ok {
		return "", "", false
	}
	rel, err := filepath.Rel(entry.mountPoint, path)
	if err != nil {
		return "", "", false
	}
	return entry.majorMinor, filepath.Join(entry.root, rel), true
}

func bindMountConflict(entries []mountInfoEntry, target, other string) bool {
	targetDev, targetPath, ok := superblockPath(entries, filepath.Clean(target))
	if !ok {
		return false
	}
	otherDev, otherPath, ok := superblockPath(entries, filepath.Clean(other))
	if !ok || otherDev != targetDev {
		return false
	}
	return pathIsSameOrDescendant(otherPath, targetPath)
}

// hasSameFileAncestor reports whether path or one of its existing ancestors
// refers to the same directory as info. This catches bind mounts where two
// paths have different names but share a directory inode.
func hasSameFileAncestor(info os.FileInfo, path string) bool {
	for current := filepath.Clean(path); ; {
		if currentInfo, err := os.Stat(current); err == nil && os.SameFile(info, currentInfo) {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

func pathIsSameOrDescendant(candidate, base string) bool {
	if candidate == base {
		return true
	}
	if base == string(os.PathSeparator) {
		return strings.HasPrefix(candidate, base)
	}
	return strings.HasPrefix(candidate, base+string(os.PathSeparator))
}

// usersWithPrimaryGroup returns the names of users for which the given GID is
// their primary group. It returns an empty slice when no such users exist.
func (m *Manager) usersWithPrimaryGroup(gid uint32) ([]string, error) {
	primaryUsers, err := m.db.UsersWithPrimaryGroup(gid)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(primaryUsers))
	for _, u := range primaryUsers {
		names = append(names, u.Name)
	}
	return names, nil
}

// DeleteGroup removes the group with the given name from the database.
func (m *Manager) DeleteGroup(groupname string) error {
	groupname = strings.ToLower(groupname)
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	groupRow, err := m.db.GroupByLoginName(groupname)
	if err != nil {
		return err
	}

	primaryUserNames, err := m.usersWithPrimaryGroup(groupRow.GID)
	if err != nil {
		return fmt.Errorf("failed to check for users with primary group %q: %w", groupRow.Name, err)
	}
	if len(primaryUserNames) > 0 {
		return GroupIsPrimaryError{GroupName: groupRow.Name, Users: primaryUserNames}
	}

	return m.db.DeleteGroup(groupRow.GID)
}

// UserByName returns the user information for the given user name.
func (m *Manager) UserByName(username string) (types.UserEntry, error) {
	usr, err := m.db.UserByName(username)
	if err != nil {
		return types.UserEntry{}, err
	}
	return userEntryFromUserRow(usr), nil
}

// UserByLoginName matches the Unix name or a provider alias that has not been
// hidden by a local rename. The returned entry always uses the Unix name.
func (m *Manager) UserByLoginName(username string) (types.UserEntry, error) {
	usr, err := m.db.UserByLoginName(strings.ToLower(username))
	if err != nil {
		return types.UserEntry{}, err
	}
	return userEntryFromUserRow(usr), nil
}

// LoginIdentityByName returns the identity for a Unix name or a visible provider alias.
func (m *Manager) LoginIdentityByName(username string) (types.LoginIdentity, error) {
	usr, err := m.db.UserByLoginName(strings.ToLower(username))
	if err != nil {
		return types.LoginIdentity{}, err
	}
	return loginIdentityFromUserRow(usr), nil
}

// ResolveAuthenticatedIdentity chooses the stored account that a broker has
// authenticated. Stable provider identity takes precedence; the session
// account and provider username support legacy users without a provider ID.
// newUnixName is used only when no existing account matches.
func (m *Manager) ResolveAuthenticatedIdentity(sessionUsername, brokerID, providerID, providerUsername, newUnixName string) (types.LoginIdentity, error) {
	if providerUsername == "" {
		return types.LoginIdentity{}, errors.New("empty provider username")
	}
	identity, _, err := m.resolveIdentity(sessionUsername, brokerID, providerID, providerUsername, newUnixName)
	if err == nil && identity.Name == "" {
		identity = types.LoginIdentity{
			Name:             strings.ToLower(newUnixName),
			ProviderUsername: strings.ToLower(providerUsername),
			BrokerID:         brokerID,
			ProviderID:       providerID,
		}
	}
	return identity, err
}

// resolveIdentity returns the selected stored identity, or an empty identity
// for a new account. It also reports alias collisions that a bound session can
// tolerate by keeping its stored provider username.
func (m *Manager) resolveIdentity(sessionUsername, brokerID, providerID, providerUsername, newUnixName string) (types.LoginIdentity, string, error) {
	sessionUsername = strings.ToLower(sessionUsername)
	providerUsername = strings.ToLower(providerUsername)
	newUnixName = strings.ToLower(newUnixName)

	var byProviderID, bySession, byProviderUsername, byProviderLoginName types.LoginIdentity
	var hasProviderID, hasSession, hasProviderUsername, hasProviderLoginName bool

	if brokerID != "" && providerID != "" {
		row, err := m.db.UserByProviderID(brokerID, providerID)
		switch {
		case err == nil:
			byProviderID, hasProviderID = loginIdentityFromUserRow(row), true
		case errors.Is(err, db.NoDataFoundError{}):
		default:
			return types.LoginIdentity{}, "", fmt.Errorf("failed to resolve user by provider ID: %w", err)
		}
	}

	if sessionUsername != "" {
		row, err := m.db.UserByName(sessionUsername)
		switch {
		case err == nil:
			bySession, hasSession = loginIdentityFromUserRow(row), true
		case errors.Is(err, db.NoDataFoundError{}):
		default:
			return types.LoginIdentity{}, "", fmt.Errorf("failed to resolve session user: %w", err)
		}
	}

	if providerUsername != "" {
		// Look up by provider_username first so an exact Unix name created by an
		// older daemon does not hide the alias owner when no provider ID is stored.
		row, err := m.db.UserByProviderUsername(providerUsername)
		switch {
		case err == nil:
			byProviderUsername, hasProviderUsername = loginIdentityFromUserRow(row), true
		case errors.Is(err, db.NoDataFoundError{}):
		default:
			return types.LoginIdentity{}, "", fmt.Errorf("failed to resolve provider username: %w", err)
		}

		row, err = m.db.UserByNameOrProviderUsername(providerUsername)
		switch {
		case err == nil:
			byProviderLoginName, hasProviderLoginName = loginIdentityFromUserRow(row), true
			if !hasProviderUsername {
				byProviderUsername, hasProviderUsername = byProviderLoginName, true
			}
		case errors.Is(err, db.NoDataFoundError{}):
		default:
			return types.LoginIdentity{}, "", fmt.Errorf("failed to resolve provider login name: %w", err)
		}
	}

	var selected types.LoginIdentity
	hasSelected := false
	providerIDMatchesSession := hasProviderID && hasSession && byProviderID.UID == bySession.UID
	for _, candidate := range []struct {
		identity types.LoginIdentity
		found    bool
	}{
		{byProviderID, hasProviderID},
		{bySession, hasSession},
		// A stable provider ID and matching session account identify the user
		// even if the new provider username now belongs to another account.
		{byProviderUsername, hasProviderUsername && !providerIDMatchesSession},
	} {
		if !candidate.found {
			continue
		}
		if hasSelected && selected.UID != candidate.identity.UID {
			return types.LoginIdentity{}, "", fmt.Errorf("authenticated provider username %q conflicts with the selected account", providerUsername)
		}
		if !hasSelected {
			selected, hasSelected = candidate.identity, true
		}
	}

	if !hasSelected {
		_, err := m.db.UserByNameOrProviderUsername(newUnixName)
		switch {
		case err == nil:
			return types.LoginIdentity{}, "", fmt.Errorf("unix name %q is already used by an existing account", newUnixName)
		case errors.Is(err, db.NoDataFoundError{}):
		default:
			return types.LoginIdentity{}, "", fmt.Errorf("failed to check new Unix name %q: %w", newUnixName, err)
		}
		return types.LoginIdentity{}, "", nil
	}
	if selected.BrokerID != "" && brokerID != "" && selected.BrokerID != brokerID {
		return types.LoginIdentity{}, "", fmt.Errorf("user %q is already bound to broker %q and cannot authenticate with broker %q",
			selected.Name, selected.BrokerID, brokerID)
	}
	if selected.ProviderID != "" && providerID != "" && selected.ProviderID != providerID {
		return types.LoginIdentity{}, "", fmt.Errorf("authenticated provider ID conflicts with the stored identity for user %q", selected.Name)
	}
	storedProviderUsername := selected.ProviderUsername
	if storedProviderUsername == "" {
		storedProviderUsername = selected.Name
	}
	if (selected.ProviderID == "" || providerID == "") && providerUsername != "" && storedProviderUsername != providerUsername {
		return types.LoginIdentity{}, "", fmt.Errorf("authenticated provider username %q conflicts with the stored identity for user %q",
			providerUsername, selected.Name)
	}

	conflictingOwner := ""
	if providerIDMatchesSession {
		if hasProviderLoginName && byProviderLoginName.UID != selected.UID {
			conflictingOwner = byProviderLoginName.Name
		} else if hasProviderUsername && byProviderUsername.UID != selected.UID {
			conflictingOwner = byProviderUsername.Name
		}
	}

	return selected, conflictingOwner, nil
}

// UserByID returns the user information for the given user ID.
func (m *Manager) UserByID(uid uint32) (types.UserEntry, error) {
	usr, err := m.db.UserByID(uid)
	if errors.Is(err, db.NoDataFoundError{}) {
		// Check if the user is a temporary user.
		return m.preAuthRecords.UserByID(uid)
	}
	if err != nil {
		return types.UserEntry{}, err
	}
	return userEntryFromUserRow(usr), nil
}

// AllUsers returns all users.
func (m *Manager) AllUsers() ([]types.UserEntry, error) {
	// We don't return temporary users here, because they are not interesting to the user and would clutter the output
	// of `getent passwd`. Other tools should check `getpwnam`/`getpwuid` to check for conflicts, like `useradd` does.
	usrs, err := m.db.AllUsers()
	if err != nil {
		return nil, err
	}

	var usrEntries []types.UserEntry
	for _, usr := range usrs {
		usrEntries = append(usrEntries, userEntryFromUserRow(usr))
	}
	return usrEntries, err
}

// UsedUIDs returns all user IDs, including the UIDs of temporary pre-auth users.
func (m *Manager) UsedUIDs() ([]uint32, error) {
	var uids []uint32

	usrEntries, err := m.AllUsers()
	if err != nil {
		return nil, err
	}
	for _, usr := range usrEntries {
		uids = append(uids, usr.UID)
	}

	// Include IDs still held by connections after successful authentication.
	reserved, err := m.preAuthRecords.ReservedIDs()
	if err != nil {
		return nil, fmt.Errorf("failed to get temporary users: %w", err)
	}
	return append(uids, reserved...), nil
}

// GroupByName matches the exact group name or its owner's visible provider alias.
func (m *Manager) GroupByName(groupname string) (types.GroupEntry, error) {
	grp, err := m.db.GroupWithMembersByName(strings.ToLower(groupname))
	if err != nil {
		return types.GroupEntry{}, err
	}
	return groupEntryFromGroupWithMembers(grp), nil
}

// GroupByID returns the group information for the given group ID.
func (m *Manager) GroupByID(gid uint32) (types.GroupEntry, error) {
	grp, err := m.db.GroupWithMembersByID(gid)
	if errors.Is(err, db.NoDataFoundError{}) {
		// Check if the ID will be the private-group of a temporary user.
		return m.preAuthRecords.GroupByID(gid)
	}
	if err != nil {
		return types.GroupEntry{}, err
	}
	return groupEntryFromGroupWithMembers(grp), nil
}

// AllGroups returns all groups.
func (m *Manager) AllGroups() ([]types.GroupEntry, error) {
	// Same as in AllUsers, we don't return temporary groups here.
	grps, err := m.db.AllGroupsWithMembers()
	if err != nil {
		return nil, err
	}

	var grpEntries []types.GroupEntry
	for _, grp := range grps {
		grpEntries = append(grpEntries, groupEntryFromGroupWithMembers(grp))
	}
	return grpEntries, nil
}

// UsedGIDs returns all group IDs, including the GIDs of temporary pre-auth users.
func (m *Manager) UsedGIDs() ([]uint32, error) {
	var gids []uint32

	grpEntries, err := m.AllGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range grpEntries {
		gids = append(gids, g.GID)
	}

	allUsers, err := m.AllUsers()
	if err != nil {
		return nil, err
	}
	for _, u := range allUsers {
		gids = append(gids, u.GID)
	}

	reserved, err := m.preAuthRecords.ReservedIDs()
	if err != nil {
		return nil, fmt.Errorf("failed to get temporary groups: %w", err)
	}
	return append(gids, reserved...), nil
}

// ShadowByName returns the shadow information for the given user name.
func (m *Manager) ShadowByName(username string) (types.ShadowEntry, error) {
	usr, err := m.db.UserByName(username)
	if err != nil {
		return types.ShadowEntry{}, err
	}
	return shadowEntryFromUserRow(usr), nil
}

// AllShadows returns all shadow entries.
func (m *Manager) AllShadows() ([]types.ShadowEntry, error) {
	usrs, err := m.db.AllUsers()
	if err != nil {
		return nil, err
	}

	var shadowEntries []types.ShadowEntry
	for _, usr := range usrs {
		shadowEntries = append(shadowEntries, shadowEntryFromUserRow(usr))
	}
	return shadowEntries, err
}

// RegisterUserPreAuth reserves a unique UID for NSS until authentication completes.
// Reservations survive daemon restarts until the account is saved or all owners exit.
//
// The temporary user record is completed when an account is saved with a
// matching login name, UID and primary GID.
func (m *Manager) RegisterUserPreAuth(name string, owners ...*proc.Process) (uint32, error) {
	entry, err := m.RegisterUserPreAuthEntry(name, types.UserEntry{Name: name}, owners...)
	return entry.UID, err
}

// RegisterUserPreAuthEntry returns the stored account if the requested login
// name now exists. Otherwise it gives the broker's pre-check entry a temporary UID.
func (m *Manager) RegisterUserPreAuthEntry(loginName string, entry types.UserEntry, owners ...*proc.Process) (_ types.UserEntry, err error) {
	defer decorate.OnError(&err, "failed to register pre-auth user %q", loginName)

	loginName = strings.ToLower(loginName)
	if stored, err := m.db.UserByLoginName(loginName); err == nil && !stored.NameIsLocalOverride {
		return userEntryFromUserRow(stored), nil
	} else if err != nil && !errors.Is(err, db.NoDataFoundError{}) {
		return types.UserEntry{}, err
	}

	// Recheck under the lock in case an account was just saved or renamed.
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	if stored, err := m.db.UserByNameOrProviderUsername(loginName); err == nil {
		if stored.NameIsLocalOverride && stored.Name != loginName {
			return types.UserEntry{}, fmt.Errorf("user %q: %w", loginName, ErrLocalNameRequired)
		}
		return userEntryFromUserRow(stored), nil
	} else if !errors.Is(err, db.NoDataFoundError{}) {
		return types.UserEntry{}, err
	}

	name := strings.ToLower(entry.Name)
	if name != loginName {
		return types.UserEntry{}, fmt.Errorf("broker pre-check name %q does not match requested login name %q", entry.Name, loginName)
	}
	entry.Name = name

	var owner *proc.Process
	switch len(owners) {
	case 0:
		owner, err = proc.OpenProcess(os.Getpid())
		if err != nil {
			return types.UserEntry{}, err
		}
		defer owner.Close()
	case 1:
		owner = owners[0]
	default:
		return types.UserEntry{}, errors.New("expected one pre-auth process owner")
	}

	uid, err := m.preAuthRecords.AddOwner(name, owner)
	if err == nil {
		log.Debugf(context.Background(), "user %q already pre-authenticated", name)
		entry.UID, entry.GID = uid, uid
		return entry, nil
	}
	if !errors.Is(err, tempentries.NoDataFoundError{}) {
		return types.UserEntry{}, err
	}

	lockedEntries, unlockEntries, err := localentries.WithUserDBLock()
	if err != nil {
		return types.UserEntry{}, err
	}
	defer func() { err = errors.Join(err, unlockEntries()) }()

	unique, err := lockedEntries.IsUniqueUserName(name)
	if err != nil {
		return types.UserEntry{}, err
	}
	if !unique {
		return types.UserEntry{}, fmt.Errorf("another system user exists with %q name", name)
	}

	uid, cleanupUID, err := m.idGenerator.GenerateUID(lockedEntries, m)
	if err != nil {
		return types.UserEntry{}, err
	}
	defer cleanupUID()

	if err := m.preAuthRecords.RegisterPreAuthUser(name, uid, owner); err != nil {
		return types.UserEntry{}, err
	}

	log.Debugf(context.Background(), "Using new UID %d for temporary user %q", uid, name)
	entry.UID, entry.GID = uid, uid
	return entry, nil
}

// ShortNameNeedsNewConnection reports that an SSH pre-check may still hold the original
// full-name profile, even though the account has now been saved under a short name.
func (m *Manager) ShortNameNeedsNewConnection(loginName, unixName string, uid uint32) bool {
	loginName = strings.ToLower(loginName)
	if !isShortVersionOfLoginName(loginName, unixName) {
		return false
	}
	reservedUID, reserved := m.preAuthRecords.ReservationUID(loginName)
	return reserved && reservedUID == uid
}

func isShortVersionOfLoginName(loginName, unixName string) bool {
	short, _, hasDomain := strings.Cut(loginName, "@")
	return hasDomain && short == unixName
}

func preAuthMatchesUser(loginName string, uid uint32, user db.UserRow) bool {
	// sshd keeps the pre-auth profile, not just its IDs. Keep the record until
	// the SSH owners exit if the Unix name and default home changed on creation.
	return uid == user.UID && uid == user.GID && (loginName == user.Name ||
		(loginName == user.ProviderUsername && !isShortVersionOfLoginName(loginName, user.Name)))
}
