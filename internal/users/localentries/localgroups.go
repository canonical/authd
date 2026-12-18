// Package localentries provides functions to retrieve passwd and group entries and to update the groups of a user.
package localentries

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/canonical/authd/internal/decorate"
	"github.com/canonical/authd/internal/fileutils"
	"github.com/canonical/authd/internal/sliceutils"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
)

// GetGroupEntries returns a copy of the current group entries.
func GetGroupEntries(dbLocked *UserDBLocked) (entries []types.GroupEntry, err error) {
	defer decorate.OnError(&err, "could not get groups")

	dbLocked.MustBeLocked()

	unlock := dbLocked.lockGroupFile()
	defer unlock()

	return getGroupEntriesWithContext(dbLocked)
}

func getGroupEntriesWithContext(dbLocked *UserDBLocked) (entries []types.GroupEntry, err error) {
	entries, err = dbLocked.GetLocalGroupEntries()
	if err != nil {
		return nil, err
	}

	return types.DeepCopyGroupEntries(entries), nil
}

// SaveGroupEntries saves the provided group entries to the local group file.
func SaveGroupEntries(dbLocked *UserDBLocked, entries []types.GroupEntry) (err error) {
	defer decorate.OnError(&err, "could not save groups")

	dbLocked.MustBeLocked()

	unlock := dbLocked.lockGroupFile()
	defer unlock()

	return saveLocalGroups(dbLocked, entries)
}

// UpdateGroups updates the local groups for a user, adding them to the groups in
// newGroups which they are not already part of, and removing them from the
// groups in oldGroups which are not in newGroups.
func UpdateGroups(dbLocked *UserDBLocked, username string, newGroups []string, oldGroups []string) (err error) {
	log.Debugf(context.Background(), "Updating local groups for user %q, new groups: %v, old groups: %v", username, newGroups, oldGroups)
	defer decorate.OnError(&err, "could not update local groups for user %q", username)

	dbLocked.MustBeLocked()

	unlock := dbLocked.lockGroupFile()
	defer unlock()

	if len(newGroups) == 0 && len(oldGroups) == 0 {
		return nil
	}

	allGroups, err := getGroupEntriesWithContext(dbLocked)
	if err != nil {
		return err
	}

	userGroups := userLocalGroups(allGroups, username)
	currentGroupsNames := sliceutils.Map(userGroups, func(g types.GroupEntry) string {
		return g.Name
	})

	groupsToAdd := sliceutils.Difference(newGroups, currentGroupsNames)
	log.Debugf(context.Background(), "Adding %q to local groups: %v", username, groupsToAdd)
	groupsToRemove := sliceutils.Difference(oldGroups, newGroups)
	// Only remove user from groups which they are part of
	groupsToRemove = sliceutils.Intersection(groupsToRemove, currentGroupsNames)
	log.Debugf(context.Background(), "Removing %q from local groups: %v", username, groupsToRemove)

	if len(groupsToRemove) == 0 && len(groupsToAdd) == 0 {
		return nil
	}

	getGroupByName := func(name string) *types.GroupEntry {
		idx := slices.IndexFunc(allGroups, func(g types.GroupEntry) bool { return g.Name == name })
		if idx == -1 {
			return nil
		}
		return &allGroups[idx]
	}

	for _, g := range groupsToRemove {
		group := getGroupByName(g)
		if group == nil {
			continue
		}
		group.Users = slices.DeleteFunc(group.Users, func(u string) bool {
			return u == username
		})
	}
	for _, g := range groupsToAdd {
		group := getGroupByName(g)
		if group == nil {
			continue
		}
		group.Users = append(group.Users, username)
	}

	return saveLocalGroups(dbLocked, allGroups)
}

func parseLocalGroups(groupPath string) (groups []types.GroupEntry, invalidEntries []invalidEntry, err error) {
	defer decorate.OnError(&err, "could not fetch existing local group")

	log.Debugf(context.Background(), "Reading groups from %q", groupPath)

	f, err := os.Open(groupPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	// Format of a line composing the group file is:
	// group_name:password:group_id:user1,…,usern
	scanner := bufio.NewScanner(f)
	for lineNum := 0; scanner.Scan(); lineNum++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			invalidEntries = append(invalidEntries,
				invalidEntry{lineNum: lineNum, line: line})
			continue
		}

		elems := strings.SplitN(line, ":", 4)
		if len(elems) < 4 {
			log.Warningf(context.Background(),
				"Malformed entry in group file (should have 4 separators, got %d): %q",
				len(elems), line)
			invalidEntries = append(invalidEntries,
				invalidEntry{lineNum: lineNum, line: line})
			continue
		}

		name, passwd, gidValue, usersValue := elems[0], elems[1], elems[2], elems[3]

		gid, err := strconv.ParseUint(gidValue, 10, 0)
		if err != nil || gid > math.MaxUint32 {
			log.Warningf(context.Background(),
				"Failed parsing entry %q, unexpected GID value: %v", line, err)
			invalidEntries = append(invalidEntries,
				invalidEntry{lineNum: lineNum, line: line})
			continue
		}

		var users []string
		if usersValue != "" {
			users = strings.Split(usersValue, ",")
		}

		groups = append(groups, types.GroupEntry{
			Name:   name,
			Passwd: passwd,
			GID:    uint32(gid),
			Users:  users,
		})
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	if err := types.ValidateGroupEntries(groups); err != nil {
		log.Warningf(context.Background(),
			"The group file %q contains at least one invalid entry: %v",
			groupPath, err)
	}

	return groups, invalidEntries, nil
}

func groupFileTemporaryPath(groupPath string) string {
	return fmt.Sprintf("%s+", groupPath)
}

func groupFileBackupPath(groupPath string) string {
	return fmt.Sprintf("%s-", groupPath)
}

type fileSnapshot struct {
	path    string
	existed bool
	content []byte
	mode    os.FileMode
	uid     int
	gid     int
}

func takeFileSnapshot(path string) (*fileSnapshot, error) {
	snapshot := &fileSnapshot{path: path, uid: -1, gid: -1}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	snapshot.existed = true
	snapshot.content = data
	snapshot.mode = info.Mode().Perm()
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		snapshot.uid = int(st.Uid)
		snapshot.gid = int(st.Gid)
	}
	return snapshot, nil
}

func (s *fileSnapshot) restore() error {
	if !s.existed {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("could not remove %q: %w", s.path, err)
		}
		return nil
	}
	tempPath := groupFileTemporaryPath(s.path)
	if err := writeFileTemp(tempPath, s.content, s.mode, s.uid, s.gid); err != nil {
		return fmt.Errorf("could not write restored %q: %w", s.path, err)
	}
	if err := fileutils.Lrename(tempPath, s.path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("could not replace %q: %w", s.path, err)
	}
	if err := syncRenamedFile(s.path); err != nil {
		return fmt.Errorf("could not sync restored %q: %w", s.path, err)
	}
	return nil
}

func formatGroupEntries(dbLocked *UserDBLocked, groups []types.GroupEntry) string {
	groupLines := sliceutils.Map(groups, func(group types.GroupEntry) string {
		return group.String()
	})

	for _, entry := range dbLocked.localGroupInvalidEntries {
		groupLines = slices.Insert(groupLines,
			min(entry.lineNum, len(groupLines)-1), entry.line)
	}

	// Add final new line to the group file.
	groupLines = append(groupLines, "")

	return strings.Join(groupLines, "\n")
}

func saveLocalGroups(dbLocked *UserDBLocked, groups []types.GroupEntry) error {
	_, err := saveLocalGroupsWithSnapshot(dbLocked, groups)
	return err
}

func saveLocalGroupsWithSnapshot(dbLocked *UserDBLocked, groups []types.GroupEntry) (snapshot *fileSnapshot, err error) {
	lockedEntries := dbLocked
	inputPath := lockedEntries.options.inputGroupPath
	groupPath := lockedEntries.options.outputGroupPath

	defer decorate.OnError(&err, "could not write local groups to %q", groupPath)

	currentGroups, err := getGroupEntriesWithContext(dbLocked)
	if err != nil {
		return nil, err
	}

	if slices.EqualFunc(currentGroups, groups, types.GroupEntry.Equals) {
		log.Debugf(context.Background(), "Nothing to do, groups are equal")
		return nil, nil
	}

	if err := validateChangedGroups(currentGroups, groups); err != nil {
		log.Debugf(context.Background(), "New groups are not valid: %v", err)
		return nil, err
	}

	groupsEntries := formatGroupEntries(dbLocked, groups)

	log.Debugf(context.Background(), "Saving group entries %#v to %q", groups, groupPath)
	if len(groupsEntries) > 0 {
		log.Debugf(context.Background(), "Group file content:\n%s", groupsEntries)
	}

	snapshot, err = lockedEntries.replaceFileAtomically(inputPath, groupPath, []byte(groupsEntries), 0, -1, -1, false)
	if err != nil {
		if snapshot != nil {
			return nil, lockedEntries.restoreLocalGroupsSnapshot(snapshot, nil, err)
		}
		return nil, err
	}

	lockedEntries.updateLocalGroupEntriesCache(groups)
	return snapshot, nil
}

// replaceFileAtomically backs up inputPath, replaces outputPath with content,
// and runs the after-file-replace hook and directory sync. It returns the
// snapshot taken before the replace so callers can restore it when the hook or
// sync fails. A nil snapshot with an error means outputPath was not replaced.
// A zero mode preserves the mode and ownership from the snapshot, using mode
// 0644 for a new file.
func (l *UserDBLocked) replaceFileAtomically(inputPath, outputPath string, content []byte, mode os.FileMode, uid, gid int, chownBackup bool) (*fileSnapshot, error) {
	backupPath := groupFileBackupPath(outputPath)
	if err := os.Remove(backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warningf(context.Background(), "Failed to remove backup for %q: %v", backupPath, err)
	}

	log.Debugf(context.Background(), "Backing up %q to %q", inputPath, backupPath)
	if err := fileutils.CopyFile(inputPath, backupPath); err != nil {
		log.Warningf(context.Background(), "Failed to make a backup for %q: %v", inputPath, err)
	} else if chownBackup && uid >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(backupPath, uid, gid); err != nil {
			log.Warningf(context.Background(), "Failed to preserve ownership on %q: %v", backupPath, err)
		}
	}

	snapshot, err := takeFileSnapshot(outputPath)
	if err != nil {
		return nil, fmt.Errorf("could not snapshot %s: %w", outputPath, err)
	}
	if mode == 0 {
		mode = os.FileMode(0644)
		if snapshot.existed {
			mode = snapshot.mode
		}
		uid, gid = snapshot.uid, snapshot.gid
	}
	tempPath := groupFileTemporaryPath(outputPath)
	if err := writeFileTemp(tempPath, content, mode, uid, gid); err != nil {
		return nil, err
	}
	if err := fileutils.Lrename(tempPath, outputPath); err != nil {
		_ = os.Remove(tempPath)
		return nil, fmt.Errorf("error renaming %s to %s: %w", tempPath, outputPath, err)
	}
	if hook := l.options.afterFileReplace; hook != nil {
		if err := hook(outputPath); err != nil {
			return snapshot, err
		}
	}
	if err := syncRenamedFile(outputPath); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

func (l *UserDBLocked) restoreLocalGroupsSnapshot(snapshot *fileSnapshot, originalGroups []types.GroupEntry, cause error) error {
	restored, err := restoreSnapshot(snapshot, cause)
	if !restored {
		l.invalidateLocalGroupEntriesCache()
		return err
	}
	if originalGroups != nil {
		l.updateLocalGroupEntriesCache(originalGroups)
	}
	return err
}

func restoreSnapshot(snapshot *fileSnapshot, cause error) (restored bool, err error) {
	if restoreErr := snapshot.restore(); restoreErr != nil {
		return false, errors.Join(cause, fmt.Errorf("could not restore %s: %w", snapshot.path, restoreErr))
	}
	return true, cause
}

func syncRenamedFile(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("error resolving %s after rename: %w", path, err)
	}
	if err := syncPath(filepath.Dir(resolved)); err != nil {
		return fmt.Errorf("error syncing parent directory of %s: %w", path, err)
	}
	return nil
}

func syncPath(path string) (err error) {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	return file.Sync()
}

func validateChangedGroups(currentGroups, newGroups []types.GroupEntry) error {
	changedGroups := sliceutils.DifferenceFunc(newGroups, currentGroups,
		types.GroupEntry.Equals)
	if len(changedGroups) == 0 {
		log.Debugf(context.Background(), "No new groups added to validate")
		return nil
	}

	log.Debugf(context.Background(), "Groups added or modified: %#v", changedGroups)

	if err := types.ValidateGroupEntries(changedGroups); err != nil {
		// One of the group that has been changed is not valid.
		return fmt.Errorf("changed groups are not valid: %w", err)
	}

	if err := types.ValidateGroupEntries(newGroups); err == nil {
		// The groups we got are all good, no need to proceed further!
		return nil
	}

	validCurrentGroups := types.GetValidGroupEntries(currentGroups)

	// So, now we know that:
	//  1) the changed groups alone are good
	//  2) the whole set of the new groups are not good
	// So let's try to check if the changed groups are compatible with the
	// current valid groups that we have.
	validGroupsWithChanged := append(validCurrentGroups, changedGroups...)
	return types.ValidateGroupEntries(validGroupsWithChanged)
}

// userLocalGroups returns all groups the user is part of.
func userLocalGroups(entries []types.GroupEntry, user string) (userGroups []types.GroupEntry) {
	return slices.DeleteFunc(slices.Clone(entries), func(g types.GroupEntry) bool {
		return !slices.Contains(g.Users, user)
	})
}

// replaceMemberName returns nil when the group has no matching members.
func replaceMemberName(members, oldNames []string, newName string) []string {
	if !slices.ContainsFunc(oldNames, func(name string) bool { return slices.Contains(members, name) }) {
		return nil
	}
	out := make([]string, 0, len(members))
	hasNewName := false
	for _, name := range members {
		if slices.Contains(oldNames, name) {
			name = newName
		}
		if name == newName {
			if hasNewName {
				continue
			}
			hasNewName = true
		}
		out = append(out, name)
	}
	return out
}

func renameGshadowField(field string, oldNames []string, newName string) (string, bool) {
	if field == "" {
		return "", false
	}
	members := replaceMemberName(strings.Split(field, ","), oldNames, newName)
	if members == nil {
		return field, false
	}
	return strings.Join(members, ","), true
}

func prepareGshadowRename(gshadowPath string, oldNames []string, newName string) ([]byte, os.FileInfo, bool, error) {
	if gshadowPath == "" {
		return nil, nil, false, nil
	}
	info, err := os.Stat(gshadowPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("could not stat %q: %w", gshadowPath, err)
	}

	data, err := os.ReadFile(gshadowPath)
	if err != nil {
		return nil, nil, false, fmt.Errorf("could not read %q: %w", gshadowPath, err)
	}

	// Format of /etc/gshadow: group_name:encrypted_password:admins:members
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 {
			continue
		}
		admins, adminsChanged := renameGshadowField(fields[2], oldNames, newName)
		members, membersChanged := renameGshadowField(fields[3], oldNames, newName)
		if adminsChanged || membersChanged {
			fields[2] = admins
			fields[3] = members
			lines[i] = strings.Join(fields, ":")
			changed = true
		}
	}
	if !changed {
		return nil, nil, false, nil
	}
	if strings.ContainsAny(newName, ":, \t\r\n") {
		return nil, nil, false, fmt.Errorf("invalid username %q for %q", newName, gshadowPath)
	}
	return []byte(strings.Join(lines, "\n")), info, true, nil
}

func (l *UserDBLocked) saveGshadow(inputPath, outputPath string, content []byte, info os.FileInfo) (err error) {
	defer decorate.OnError(&err, "could not write local shadow groups to %q", outputPath)

	mode := info.Mode().Perm()
	uid, gid := -1, -1
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid = int(st.Uid)
		gid = int(st.Gid)
	}

	snapshot, err := l.replaceFileAtomically(inputPath, outputPath, content, mode, uid, gid, true)
	if err != nil {
		if snapshot != nil {
			_, err = restoreSnapshot(snapshot, err)
		}
		return err
	}
	return nil
}

func writeFileTemp(tempPath string, content []byte, mode os.FileMode, uid, gid int) (err error) {
	// Create with 0600 first so shadow hashes are never briefly world-readable
	// before ownership and final permissions are applied.
	f, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("error writing %s: %w", tempPath, err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tempPath)
		}
	}()
	if uid >= 0 && os.Geteuid() == 0 {
		if err := f.Chown(uid, gid); err != nil {
			_ = f.Close()
			return fmt.Errorf("error preserving ownership on %s: %w", tempPath, err)
		}
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("error preserving mode on %s: %w", tempPath, err)
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("error writing %s: %w", tempPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("error syncing %s: %w", tempPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("error closing %s: %w", tempPath, err)
	}
	return nil
}
