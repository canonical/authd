package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/canonical/authd/log"
	"github.com/mattn/go-sqlite3"
)

// UpdateUserEntry inserts or updates user and group records from the user information.
func (m *Manager) UpdateUserEntry(user UserRow, authdGroups []GroupRow, localGroups []string) (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Start a transaction
	tx, err := m.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to start transaction: %w", err)
	}

	// Ensure the transaction is committed or rolled back
	defer func() {
		err = commitOrRollBackTransaction(err, tx)
	}()

	/* 1. Handle user update */
	if err := handleUserUpdate(tx, user); err != nil {
		return err
	}

	/* 2. Handle groups update */
	if err := handleGroupsUpdate(tx, authdGroups); err != nil {
		return err
	}

	/* 3. Update the users to groups table  */
	if err := handleUsersToGroupsUpdate(tx, user.UID, authdGroups); err != nil {
		return err
	}

	/* 4. Update user to local groups table */
	if err := handleUsersToLocalGroupsUpdate(tx, user.UID, localGroups); err != nil {
		return err
	}

	return nil
}

// handleUserUpdate updates the user record in the database.
func handleUserUpdate(db queryable, u UserRow) error {
	log.Debugf(context.Background(), "Updating entry of user %q (UID: %d)", u.Name, u.UID)

	existingUser, err := userByID(db, u.UID)
	if err != nil && !errors.Is(err, NoDataFoundError{}) {
		return err
	}

	if existingUser.ProviderID != "" && u.ProviderID != "" && existingUser.ProviderID != u.ProviderID {
		return fmt.Errorf("user %q is already bound to a different provider ID", existingUser.Name)
	}

	// If a user with the same UID exists, we need to ensure that it's the same user or that the
	// name change was authorised (i.e. the provider ID matched during UpdateUser).
	if existingUser.Name != "" && existingUser.Name != u.Name {
		if u.ProviderID == "" || existingUser.ProviderID != u.ProviderID || existingUser.BrokerID != u.BrokerID {
			log.Errorf(context.TODO(), "UID %d for user %q already in use by user %q",
				u.UID, u.Name, existingUser.Name)
			return fmt.Errorf("UID for user %q already in use by a different user %q",
				u.Name, existingUser.Name)
		}

		// Make sure that the new username is not already taken by another user.
		userWithNewName, err := userByName(db, u.Name)
		if err != nil && !errors.Is(err, NoDataFoundError{}) {
			return err
		}
		if err == nil && userWithNewName.UID != u.UID {
			log.Errorf(context.TODO(), "Username %q already in use by a different user", u.Name)
			return fmt.Errorf("username %q already in use by a different user", u.Name)
		}

		log.Infof(context.TODO(), "Username changed for UID %d from %q to %q (broker-scoped provider-ID matched)",
			u.UID, existingUser.Name, u.Name)
	}

	// Ensure that we use the same homedir as the one we have in the database.
	if existingUser.Dir != "" && existingUser.Dir != u.Dir {
		log.Warningf(context.TODO(), "User %q already has a homedir. The existing %q one will be kept instead of %q", u.Name, existingUser.Dir, u.Dir)
		u.Dir = existingUser.Dir
	}

	// Ensure that we use the same shell as the one we have in the database.
	if existingUser.Shell != "" && existingUser.Shell != u.Shell {
		log.Debugf(context.TODO(), "Not updating shell to %q because it's already set to %q", u.Shell, existingUser.Shell)
		u.Shell = existingUser.Shell
	}

	// Preserve the locked state. It is managed exclusively via LockUser/UnlockUser and is never
	// carried in the broker-provided UserInfo, so a regular update (including a provider-ID rename)
	// must not reset it. Without this, an IdP-side username change would silently re-enable a
	// disabled account.
	u.Locked = existingUser.Locked
	u.NameIsLocalOverride = existingUser.NameIsLocalOverride
	if u.NameIsLocalOverride && u.ProviderUsername == "" {
		u.ProviderUsername = existingUser.ProviderUsername
	}

	return insertOrUpdateUserByID(db, u)
}

// updateGroupByID updates the group records in the database.
func handleGroupsUpdate(db queryable, groups []GroupRow) error {
	for _, group := range groups {
		existingGroup, err := groupByID(db, group.GID)
		if err != nil && !errors.Is(err, NoDataFoundError{}) {
			return err
		}
		groupExists := !errors.Is(err, NoDataFoundError{})

		// If a group with the same GID exists, we need to ensure that it's the same group or fail the update otherwise.
		// Ignore the case that the UGID of the existing group is empty, which means that the group was stored without a
		// UGID, which was the case before https://github.com/canonical/authd/pull/647.
		// Also allow a UGID rename when the existing group is a private-group-style record (UGID == Name):
		// those are keyed by username, so an IdP-side username change legitimately changes both.
		if groupExists && existingGroup.UGID != "" && existingGroup.UGID != group.UGID {
			if existingGroup.UGID == existingGroup.Name {
				log.Infof(context.TODO(), "Renaming private group %q: UGID changing from %q to %q", existingGroup.Name, existingGroup.UGID, group.UGID)
			} else {
				log.Errorf(context.TODO(), "GID %d for group with UGID %q already in use by a group with UGID %q", group.GID, group.UGID, existingGroup.UGID)
				return fmt.Errorf("GID for group %q already in use by a different group %q",
					group.Name, existingGroup.Name)
			}
		}

		log.Debugf(context.Background(), "Updating entry of group %q (%+v)", group.Name, group)
		if err := insertOrUpdateGroupByID(db, group); err != nil {
			return err
		}
	}

	return nil
}

// handleUsersToGroupsUpdate updates the users_to_groups table. It adds the user to the groups they're a member of and
// removes it from all other groups.
func handleUsersToGroupsUpdate(db queryable, uid uint32, groups []GroupRow) error {
	// Remove the user from all groups
	err := removeUserFromAllGroups(db, uid)
	if err != nil && !errors.Is(err, NoDataFoundError{}) {
		return fmt.Errorf("failed to remove user from groups: %w", err)
	}

	// Add the user to the groups they're a member of
	for _, group := range groups {
		if err := addUserToGroup(db, uid, group.GID); err != nil {
			var sqliteErr sqlite3.Error
			if errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintForeignKey {
				// A FOREIGN KEY constraint failed. The SQLite error does not tell us which column caused the constraint
				// to fail, so to make the error message more useful, we check if a user and group with the given UID and
				// GID exist.
				_, userErr := userByID(db, uid)
				if errors.Is(userErr, NoDataFoundError{}) {
					err = fmt.Errorf("%w (%w)", err, userErr)
				} else if userErr != nil {
					err = errors.Join(err, fmt.Errorf("failed to check if user with UID %d exists: %w", uid, userErr))
				}
				_, groupErr := groupByID(db, group.GID)
				if errors.Is(groupErr, NoDataFoundError{}) {
					err = fmt.Errorf("%w (%w)", err, groupErr)
				} else if groupErr != nil {
					err = errors.Join(err, fmt.Errorf("failed to check if group with GID %d exists: %w", group.GID, groupErr))
				}
			}
			return fmt.Errorf("failed to add user to group: %w", err)
		}
	}

	return nil
}

// handleUsersToLocalGroupsUpdate updates the users_to_local_groups table.
func handleUsersToLocalGroupsUpdate(db queryable, uid uint32, localGroups []string) error {
	// Remove the user from all local groups
	if err := removeUserFromAllLocalGroups(db, uid); err != nil {
		return fmt.Errorf("failed to remove user from local groups: %w", err)
	}

	// Add the user to the local groups
	for _, group := range localGroups {
		if err := addUserToLocalGroup(db, uid, group); err != nil {
			return fmt.Errorf("failed to add user to local group: %w", err)
		}
	}

	return nil
}

// UpdateLockedFieldForUser sets the "locked" field of a user record.
func (m *Manager) UpdateLockedFieldForUser(username string, locked bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	query := `UPDATE users SET locked = ? WHERE name = ?`
	res, err := m.db.Exec(query, locked, username)
	if err != nil {
		return fmt.Errorf("failed to update locked field for user: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return NewUserNotFoundError(username)
	}

	return nil
}

// SetUserID updates the UID of a user.
func (m *Manager) SetUserID(username string, newUID uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Temporarily disable foreign key constraints to allow updating the UID without violating constraints.
	// SQLite does not allow disabling foreign key constraints in a transaction,
	// so we do it before starting the transaction. See https://www.sqlite.org/foreignkeys.html#fk_enable
	if _, err := m.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() {
		// Re-enable foreign key constraints after the operation
		if _, err := m.db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
			log.Errorf(context.TODO(), "Failed to re-enable foreign keys: %v", err)
		}
	}()

	// Start a transaction
	tx, err := m.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to start transaction: %w", err)
	}

	// Ensure the transaction is committed or rolled back
	defer func() {
		err = commitOrRollBackTransaction(err, tx)
	}()

	// Check if the new UID is already in use
	existingUser, err := userByID(tx, newUID)
	if err != nil && !errors.Is(err, NoDataFoundError{}) {
		return fmt.Errorf("failed to check if new UID is already in use: %w", err)
	}
	if existingUser.Name != "" && existingUser.Name != username {
		log.Errorf(context.TODO(), "UID %d already in use by user %q", newUID, existingUser.Name)
		return fmt.Errorf("UID %d already in use by a different user", newUID)
	}
	if existingUser.Name == username {
		log.Debugf(context.TODO(), "User %q already has UID %d, no update needed", username, newUID)
		return nil
	}

	// Get the old UID of the user
	oldUser, err := userByName(tx, username)
	if errors.Is(err, NoDataFoundError{}) {
		return err
	}
	if err != nil {
		return fmt.Errorf("failed to get user by name: %w", err)
	}
	oldUID := oldUser.UID

	// Update the users table
	if _, err := tx.Exec(`UPDATE users SET uid = ? WHERE name = ?`, newUID, username); err != nil {
		return err
	}

	// Update the users_to_groups table
	if _, err := tx.Exec(`UPDATE users_to_groups SET uid = ? WHERE uid = ?`, newUID, oldUID); err != nil {
		return err
	}

	// Update the users_to_local_groups table
	if _, err := tx.Exec(`UPDATE users_to_local_groups SET uid = ? WHERE uid = ?`, newUID, oldUID); err != nil {
		return err
	}

	return nil
}

// SetGroupID updates the GID of a group and returns the list of users whose primary group was updated.
func (m *Manager) SetGroupID(groupName string, newGID uint32) ([]UserRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Temporarily disable foreign key constraints to allow updating the GID without violating constraints.
	// SQLite does not allow disabling foreign key constraints in a transaction,
	// so we do it before starting the transaction. See https://www.sqlite.org/foreignkeys.html#fk_enable
	if _, err := m.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		return nil, err
	}
	defer func() {
		// Re-enable foreign key constraints after the operation
		if _, err := m.db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
			log.Errorf(context.TODO(), "Failed to re-enable foreign keys: %v", err)
		}
	}()

	// Start a transaction
	tx, err := m.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to start transaction: %w", err)
	}

	// Ensure the transaction is committed or rolled back
	defer func() {
		err = commitOrRollBackTransaction(err, tx)
	}()

	// Check if the new GID is already in use
	existingGroup, err := groupByID(tx, newGID)
	if err != nil && !errors.Is(err, NoDataFoundError{}) {
		return nil, fmt.Errorf("failed to check if new GID is already in use: %w", err)
	}
	if existingGroup.Name != "" && existingGroup.Name != groupName {
		log.Errorf(context.TODO(), "GID %d already in use by group %q", newGID, existingGroup.Name)
		return nil, fmt.Errorf("GID %d already in use by a different group", newGID)
	}
	if existingGroup.Name == groupName {
		log.Debugf(context.TODO(), "Group %q already has GID %d, no update needed", groupName, newGID)
		return nil, nil
	}

	// Get the old GID of the group
	oldGroup, err := groupByName(tx, groupName)
	if errors.Is(err, NoDataFoundError{}) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get group by name: %w", err)
	}
	oldGID := oldGroup.GID

	// Get the list of users whose primary group is the old GID
	query := fmt.Sprintf(`SELECT %s FROM users WHERE gid = ?`, userColumns)
	rows, err := tx.Query(query, oldGID)
	if err != nil {
		return nil, fmt.Errorf("failed to get users with old group as primary group: %w", err)
	}
	defer closeRows(rows)

	var users []UserRow
	for rows.Next() {
		var u UserRow
		err := u.scan(rows)
		if err != nil {
			return nil, fmt.Errorf("scan error: %w", err)
		}
		users = append(users, u)
	}

	// Update the groups table
	if _, err := tx.Exec(`UPDATE groups SET gid = ? WHERE name = ?`, newGID, groupName); err != nil {
		return nil, err
	}

	// Update the primary groups of the users table
	if _, err := tx.Exec(`UPDATE users SET gid = ? WHERE gid = ?`, newGID, oldGID); err != nil {
		return nil, err
	}

	// Update the users_to_groups table
	if _, err := tx.Exec(`UPDATE users_to_groups SET gid = ? WHERE gid = ?`, newGID, oldGID); err != nil {
		// If a foreign key error occurs, enrich it similarly to users handling if needed.
		var sqliteErr sqlite3.Error
		if errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintForeignKey {
			// Check existence to provide clearer message
			_, groupErr := groupByID(tx, newGID)
			if errors.Is(groupErr, NoDataFoundError{}) {
				err = fmt.Errorf("%w (%w)", err, groupErr)
			} else if groupErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to check if group with GID %d exists: %w", newGID, groupErr))
			}
		}
		return nil, fmt.Errorf("failed to update users_to_groups for GID change: %w", err)
	}

	return users, nil
}

// SetShell updates the shell of a user.
func (m *Manager) SetShell(username, shell string) error {
	query := `UPDATE users SET shell = ? WHERE name = ?`
	res, err := m.db.Exec(query, shell, username)
	if err != nil {
		return fmt.Errorf("failed to update shell for user: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return NewUserNotFoundError(username)
	}
	return nil
}

// SetUserName updates the user's Unix name and, when renamePrivate is true,
// its private group without changing their IDs, home directory or provider
// identity. Pass the previous override flag and original renamePrivate decision
// when undoing a rename so rollback cannot reclassify a shared primary group.
func (m *Manager) SetUserName(oldName, newName string, nameIsLocalOverride, renamePrivate bool) (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	tx, err := m.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to start transaction: %w", err)
	}
	defer func() {
		err = commitOrRollBackTransaction(err, tx)
	}()

	u, err := userByName(tx, oldName)
	if err != nil {
		return err
	}

	conflict, err := userLoginNameConflict(tx, newName, u.UID)
	if err != nil {
		return fmt.Errorf("failed to check if username %q is in use: %w", newName, err)
	}
	if conflict != "" {
		return fmt.Errorf("username %q already in use", newName)
	}

	if _, err := tx.Exec(`UPDATE users SET name = ?, name_is_local_override = ? WHERE uid = ?`,
		newName, nameIsLocalOverride, u.UID); err != nil {
		return fmt.Errorf("failed to update username: %w", err)
	}
	if oldName == newName || !renamePrivate {
		return nil
	}

	return renamePrivateGroup(tx, u, newName)
}

func renamePrivateGroup(tx queryable, u UserRow, newName string) error {
	group, err := groupByID(tx, u.GID)
	if errors.Is(err, NoDataFoundError{}) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to get primary group of user %q: %w", u.Name, err)
	}
	if !IsPrivateGroupForUser(group, u) {
		return nil
	}

	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1 OR ugid = ?1)`, newName).Scan(&exists); err != nil {
		return fmt.Errorf("failed to check if group %q is in use: %w", newName, err)
	}
	if exists {
		return fmt.Errorf("group %q already in use", newName)
	}

	var ugid string
	err = tx.QueryRow(`UPDATE groups SET name = ?1, ugid = ?1 WHERE gid = ?2 RETURNING ugid`, newName, group.GID).Scan(&ugid)
	if err != nil {
		return fmt.Errorf("failed to rename private group of user %q: %w", u.Name, err)
	}
	// Older schemas can store a numeric UGID as an integer, losing leading zeros.
	if ugid != newName {
		return fmt.Errorf("group %q cannot be stored as a private group in this database", newName)
	}
	return nil
}

// SetHomeDir updates the home directory of a user.
func (m *Manager) SetHomeDir(username, dir string) error {
	query := `UPDATE users SET dir = ? WHERE name = ?`
	res, err := m.db.Exec(query, dir, username)
	if err != nil {
		return fmt.Errorf("failed to update home directory for user: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return NewUserNotFoundError(username)
	}
	return nil
}
