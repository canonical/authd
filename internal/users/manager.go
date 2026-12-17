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

	db             *db.Manager
	config         Config
	preAuthRecords *tempentries.PreAuthUserRecords
	idGenerator    IDGeneratorIface
}

// ErrUserLocked is returned when an authenticated update targets a locked user.
var ErrUserLocked = errors.New("user is locked")

type options struct {
	idGenerator  IDGeneratorIface
	preAuthStore systemd.DescriptorStore
}

// WithPreAuthStore supplies a descriptor store. This option is useful in tests.
func WithPreAuthStore(store systemd.DescriptorStore) Option {
	return func(o *options) {
		o.preAuthStore = store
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
		config:      config,
		idGenerator: opts.idGenerator,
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
	return m.updateUser(&u, false)
}

// UpdateAuthenticatedUser updates user information after authentication and
// verifies that the account is not locked. Before writing, it rechecks the
// identity and lock state while holding the user-management lock.
// It returns the selected account.
func (m *Manager) UpdateAuthenticatedUser(u types.UserInfo) (types.UserInfo, error) {
	if err := m.updateUser(&u, true); err != nil {
		return types.UserInfo{}, err
	}
	return u, nil
}

func (m *Manager) updateUser(u *types.UserInfo, rejectLocked bool) (err error) {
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
		if rejectLocked && row.Locked {
			return false, fmt.Errorf("user %q is locked: %w", row.Name, ErrUserLocked)
		}

		u.Groups = append([]types.GroupInfo{{Name: u.Name, UGID: u.Name}}, request.Groups...)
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

	// Avoid waiting on registration when nothing changed.
	needsUpdate, err := checkUserNeedsUpdate(false)
	if err != nil {
		return err
	}
	if !needsUpdate {
		reportProviderUsernameConflict()
		return nil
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
		if err := m.maybeShortenUsername(lockedEntries, u); err != nil {
			return err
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
	userPrivateGroup := &u.Groups[0]
	for i := range u.Groups {
		g := &u.Groups[i]
		if g.Name == "" {
			return fmt.Errorf("empty group name for user %q", u.Name)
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
			if g.UGID != "" {
				// A non-empty UGID means that it's an authd group
				continue
			}
			oldLocalGroups = append(oldLocalGroups, g.Name)
		}
	}

	userRow := db.NewUserRow(u.Name, u.UID, *userPrivateGroup.GID, u.Gecos, u.Dir, u.Shell, u.BrokerID, u.ProviderID, u.ProviderUsername)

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

// maxShortUsernameLength matches Linux NAME_MAX (255 bytes) so shortened names
// remain valid single path components for /home/<name>.
const maxShortUsernameLength = 255

var shortUsernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*\$?$`)

// maybeShortenUsername is called for new accounts with both account locks held.
func (m *Manager) maybeShortenUsername(lockedEntries *localentries.UserDBLocked, u *types.UserInfo) error {
	if !m.ShortUsernameAllowed() || u.Name != u.ProviderUsername {
		return nil
	}
	shortName, domain, _ := strings.Cut(u.Name, "@")
	if domain == "" || len(shortName) > maxShortUsernameLength || !shortUsernamePattern.MatchString(shortName) {
		return nil
	}

	shortDir := ""
	parent, base := filepath.Split(strings.TrimRight(u.Dir, string(os.PathSeparator)))
	if strings.EqualFold(base, u.Name) {
		shortDir = parent + shortName
	}

	available, err := m.shortUsernameAvailable(lockedEntries, shortName, shortDir, u.Groups[1:])
	if err != nil || !available {
		return err
	}

	if shortDir != "" {
		u.Dir = shortDir
	}
	u.Name = shortName
	u.Groups[0] = types.GroupInfo{Name: shortName, UGID: shortName}
	return nil
}

func (m *Manager) shortUsernameAvailable(lockedEntries *localentries.UserDBLocked, name, shortDir string, groups []types.GroupInfo) (bool, error) {
	if slices.ContainsFunc(groups, func(g types.GroupInfo) bool { return g.Name == name || g.UGID == name }) {
		return false, nil
	}
	if _, err := m.db.UserByLoginName(name); !errors.Is(err, db.NoDataFoundError{}) {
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
		dbUsers, err := m.db.AllUsers()
		if err != nil {
			return false, err
		}
		nssUsers, err := lockedEntries.GetUserEntries()
		if err != nil {
			return false, err
		}
		target := resolvePathForComparison(shortDir)
		overlapsHome := func(dir string) bool {
			return dir != "" && pathsOverlap(target, resolvePathForComparison(dir))
		}
		if slices.ContainsFunc(users, func(u types.UserEntry) bool { return overlapsHome(u.Dir) }) ||
			slices.ContainsFunc(nssUsers, func(u types.UserEntry) bool { return overlapsHome(u.Dir) }) ||
			slices.ContainsFunc(dbUsers, func(u db.UserRow) bool { return overlapsHome(u.Dir) }) {
			return false, nil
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

func pathIsSameOrDescendant(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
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

	// Refuse to overwrite an existing path at the destination.
	if _, err = os.Lstat(home); err == nil {
		return nil, fmt.Errorf("new home directory '%s' already exists", home)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("could not check new home directory '%s': %w", home, err)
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

	// Delete the user's primary group only if no remaining user has it as primary.
	primaryUserNames, err := m.usersWithPrimaryGroup(userRow.GID)
	if err != nil {
		return types.LoginIdentity{}, fmt.Errorf("failed to check for users with primary group for user %q: %w", userRow.Name, err)
	}
	if len(primaryUserNames) == 0 {
		if err := m.db.DeleteGroup(userRow.GID); err != nil {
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

// UserByLoginName returns an authd user matching either their Unix name
// or provider username. The returned entry always uses the Unix name.
func (m *Manager) UserByLoginName(username string) (types.UserEntry, error) {
	usr, err := m.db.UserByLoginName(strings.ToLower(username))
	if err != nil {
		return types.UserEntry{}, err
	}
	return userEntryFromUserRow(usr), nil
}

// LoginIdentityByName returns the identity for a login name, whether it is the
// Unix name or the provider username.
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

		identity, err := m.LoginIdentityByName(providerUsername)
		switch {
		case err == nil:
			byProviderLoginName, hasProviderLoginName = identity, true
			if !hasProviderUsername {
				byProviderUsername, hasProviderUsername = identity, true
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
		_, err := m.LoginIdentityByName(newUnixName)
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

// GroupByName returns the group matching its exact name or its owner's provider username.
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

	if stored, err := m.UserByLoginName(loginName); !errors.Is(err, db.NoDataFoundError{}) {
		return stored, err
	}

	// Recheck under the lock in case the account was saved in the meantime.
	m.userManagementMu.Lock()
	defer m.userManagementMu.Unlock()

	if stored, err := m.UserByLoginName(loginName); err == nil {
		return stored, nil
	} else if !errors.Is(err, db.NoDataFoundError{}) {
		return types.UserEntry{}, err
	}

	name := strings.ToLower(entry.Name)
	if name != strings.ToLower(loginName) {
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
	reservedUID, ok := m.preAuthRecords.ReservationUID(loginName)
	return isShortVersionOfLoginName(loginName, unixName) && ok && reservedUID == uid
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
