package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/canonical/authd/log"
)

const userColumns = "name, uid, gid, gecos, dir, shell, broker_id, locked, provider_id, provider_username, name_is_local_override"
const userColumnsWithPlaceholders = "name = ?, uid = ?, gid = ?, gecos = ?, dir = ?, shell = ?, broker_id = ?, locked = ?, provider_id = ?, provider_username = ?, name_is_local_override = ?"

// UserRow represents a user row in the database.
type UserRow struct {
	Name  string
	UID   uint32
	GID   uint32
	Gecos string // Gecos is an optional field. It can be empty.
	Dir   string
	Shell string

	// BrokerID specifies the broker the user last successfully authenticated with.
	// It is always serialized (no omitempty) because it scopes the user's identity.
	BrokerID string `yaml:"broker_id"`

	Locked bool `yaml:"locked,omitempty"`

	// ProviderID is the stable provider identifier. Empty for pre-migration users
	// and users authenticated via v2 brokers. It is scoped by BrokerID and is always
	// serialized (no omitempty) so the user's identity fields are explicit in dumps.
	ProviderID string `yaml:"provider_id"`

	// ProviderUsername is the name used by the provider to identify the user.
	// It can differ from Name, which is the Unix username, and must be unique
	// across users.
	ProviderUsername string `yaml:"provider_username"`

	// NameIsLocalOverride reports that an administrator chose the Unix username.
	NameIsLocalOverride bool `yaml:"name_is_local_override,omitempty"`
}

func (u *UserRow) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&u.Name, &u.UID, &u.GID, &u.Gecos, &u.Dir, &u.Shell,
		&u.BrokerID, &u.Locked, &u.ProviderID, &u.ProviderUsername, &u.NameIsLocalOverride)
}

// NewUserRow creates a new UserRow.
func NewUserRow(name string, uid, gid uint32, gecos, dir, shell, brokerID, providerID, providerUsername string) UserRow {
	return UserRow{
		Name:             name,
		UID:              uid,
		GID:              gid,
		Gecos:            gecos,
		Dir:              dir,
		Shell:            shell,
		BrokerID:         brokerID,
		ProviderID:       providerID,
		ProviderUsername: providerUsername,
	}
}

// UserByID returns a user matching this uid or an error if the database is corrupted or no entry was found.
func (m *Manager) UserByID(uid uint32) (UserRow, error) {
	return userByID(m.db, uid)
}

func userByID(db queryable, uid uint32) (UserRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM users WHERE uid = ?`, userColumns)
	row := db.QueryRow(query, uid)

	var u UserRow
	err := u.scan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRow{}, NewUIDNotFoundError(uid)
	}
	if err != nil {
		return UserRow{}, fmt.Errorf("query error: %w", err)
	}

	return u, nil
}

// UserByName returns a user matching this name or an error if the database is corrupted or no entry was found.
func (m *Manager) UserByName(name string) (UserRow, error) {
	return userByName(m.db, name)
}

func userByName(db queryable, name string) (UserRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM users WHERE name = ?`, userColumns)
	row := db.QueryRow(query, name)

	var u UserRow
	err := u.scan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRow{}, NewUserNotFoundError(name)
	}
	if err != nil {
		return UserRow{}, fmt.Errorf("query error: %w", err)
	}

	return u, nil
}

// UserByLoginName looks up an exact Unix name first, then a provider username.
// If the administrator has set a Unix name, only the Unix name can be used.
func (m *Manager) UserByLoginName(name string) (UserRow, error) {
	u, err := m.UserByNameOrProviderUsername(name)
	if err != nil {
		return UserRow{}, err
	}
	if u.NameIsLocalOverride && u.Name != name {
		return UserRow{}, NewUserNotFoundError(name)
	}
	return u, nil
}

// UserByNameOrProviderUsername looks up an exact Unix name first, then a
// provider username, even if the user has a local name override.
func (m *Manager) UserByNameOrProviderUsername(name string) (UserRow, error) {
	user, err := userByName(m.db, name)
	if !errors.Is(err, NoDataFoundError{}) {
		return user, err
	}

	return m.UserByProviderUsername(name)
}

// UserByProviderUsername returns the user whose stored provider username matches name.
func (m *Manager) UserByProviderUsername(name string) (UserRow, error) {
	var u UserRow
	err := u.scan(m.db.QueryRow(
		fmt.Sprintf(`SELECT %s FROM users WHERE provider_username = ? AND provider_username != ''`, userColumns), name,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return UserRow{}, NewUserNotFoundError(name)
	}
	if err != nil {
		return UserRow{}, fmt.Errorf("query error: %w", err)
	}

	return u, nil
}

// UserLoginNameConflict returns the name of a different user that already
// owns name as either its Unix name or provider username.
func (m *Manager) UserLoginNameConflict(name string, uid uint32) (string, error) {
	return userLoginNameConflict(m.db, name, uid)
}

func userLoginNameConflict(db queryable, name string, uid uint32) (string, error) {
	var existingName string
	err := db.QueryRow(
		`SELECT name FROM users WHERE uid != ? AND (name = ? OR (provider_username = ? AND provider_username != '')) LIMIT 1`,
		uid, name, name,
	).Scan(&existingName)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("query error: %w", err)
	}

	return existingName, nil
}

// UserByProviderID returns a user matching this broker-scoped provider ID or an error if no entry was found.
func (m *Manager) UserByProviderID(brokerID, providerID string) (UserRow, error) {
	return userByProviderID(m.db, brokerID, providerID)
}

func userByProviderID(db queryable, brokerID, providerID string) (UserRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM users WHERE broker_id = ? AND provider_id = ? AND broker_id != '' AND provider_id != ''`, userColumns)
	row := db.QueryRow(query, brokerID, providerID)

	var u UserRow
	err := u.scan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRow{}, NoDataFoundError{fmt.Sprintf("user with broker ID %q and provider ID %q not found", brokerID, providerID)}
	}
	if err != nil {
		return UserRow{}, fmt.Errorf("query error: %w", err)
	}

	return u, nil
}

// AllUsers returns all users or an error if the database is corrupted.
func (m *Manager) AllUsers() ([]UserRow, error) {
	return allUsers(m.db)
}

func allUsers(db queryable) ([]UserRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM users`, userColumns)
	rows, err := db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("query error: %w", err)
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

	// Check for errors from iteration
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iteration error: %w", err)
	}

	return users, nil
}

// insertOrUpdateUserByID inserts or, if a user with the same name or UID already exists, updates the user in the database.
func insertOrUpdateUserByID(db queryable, u UserRow) error {
	if u.ProviderUsername == "" && !u.NameIsLocalOverride {
		conflict, err := userLoginNameConflict(db, u.Name, u.UID)
		if err != nil {
			return err
		}
		if conflict == "" {
			u.ProviderUsername = u.Name
		}
	}

	exists, err := userExists(db, u)
	if err != nil {
		return fmt.Errorf("failed to check if user exists: %w", err)
	}

	if !exists {
		return insertUser(db, u)
	}

	return updateUserByID(db, u)
}

// userExists checks if a user with the same name or UID already exists in the database.
func userExists(db queryable, u UserRow) (bool, error) {
	query := `
		SELECT 1 FROM users
		WHERE name = ? OR uid = ?
		LIMIT 1`
	row := db.QueryRow(query, u.Name, u.UID)

	var exists int
	err := row.Scan(&exists)

	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query error: %w", err)
	}

	return true, nil
}

// insertUser inserts a new user into the database.
func insertUser(db queryable, u UserRow) error {
	log.Debugf(context.Background(), "Inserting user %v", u.Name)
	query := fmt.Sprintf(`INSERT INTO users (%s) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, userColumns)
	_, err := db.Exec(query, u.Name, u.UID, u.GID, u.Gecos, u.Dir, u.Shell,
		u.BrokerID, u.Locked, u.ProviderID, u.ProviderUsername, u.NameIsLocalOverride)
	if err != nil {
		return fmt.Errorf("insert user error: %w", err)
	}
	return nil
}

// updateUserByID updates the user with the same UID in the database.
func updateUserByID(db queryable, u UserRow) error {
	log.Debugf(context.Background(), "Updating user %v", u.Name)
	query := fmt.Sprintf(`UPDATE users SET %s WHERE uid = ?`, userColumnsWithPlaceholders)
	_, err := db.Exec(query, u.Name, u.UID, u.GID, u.Gecos, u.Dir, u.Shell,
		u.BrokerID, u.Locked, u.ProviderID, u.ProviderUsername, u.NameIsLocalOverride, u.UID)
	if err != nil {
		return fmt.Errorf("update user error: %w", err)
	}
	return nil
}

// DeleteUser removes the user from the database.
func (m *Manager) DeleteUser(uid uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	query := `DELETE FROM users WHERE uid = ?`
	res, err := m.db.Exec(query, uid)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return NewUIDNotFoundError(uid)
	}

	return nil
}

// UsersWithPrimaryGroup returns all users whose primary GID matches the given GID.
func (m *Manager) UsersWithPrimaryGroup(gid uint32) ([]UserRow, error) {
	return usersWithPrimaryGroup(m.db, gid)
}

func usersWithPrimaryGroup(db queryable, gid uint32) ([]UserRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM users WHERE gid = ? ORDER BY uid`, userColumns)
	rows, err := db.Query(query, gid)
	if err != nil {
		return nil, fmt.Errorf("query error: %w", err)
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

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iteration error: %w", err)
	}

	return users, nil
}

// UserWithGroups returns a user and their groups, including local groups, in a single transaction.
func (m *Manager) UserWithGroups(name string) (u UserRow, groups []GroupRow, localGroups []string, err error) {
	// Start a transaction
	tx, err := m.db.Begin()
	if err != nil {
		return UserRow{}, nil, nil, fmt.Errorf("failed to start transaction: %w", err)
	}

	// Ensure the transaction is committed or rolled back
	defer func() {
		err = commitOrRollBackTransaction(err, tx)
	}()

	u, err = userByName(tx, name)
	if err != nil {
		return UserRow{}, nil, nil, err
	}

	groups, err = userGroups(tx, u.UID)
	if err != nil && !errors.Is(err, NoDataFoundError{}) {
		return UserRow{}, nil, nil, fmt.Errorf("failed to get groups: %w", err)
	}

	localGroups, err = userLocalGroups(tx, u.UID)
	if err != nil {
		return UserRow{}, nil, nil, fmt.Errorf("failed to get local groups: %w", err)
	}

	return u, groups, localGroups, nil
}
