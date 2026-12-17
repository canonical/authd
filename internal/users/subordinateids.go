package users

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// checkSubordinateIDRename rejects a rename while /etc/subuid or /etc/subgid
// still keys ranges by the old or the new name. The mappings are name-based and
// moving them with the account files is outside this operation, so the rename
// would strand the ranges or hand them to a later account with the same name.
func (m *Manager) checkSubordinateIDRename(oldName, providerUsername, newName string) error {
	retiredNames := []string{oldName}
	if providerUsername != "" && providerUsername != oldName {
		retiredNames = append(retiredNames, providerUsername)
	}

	for _, path := range m.subordinateIDFiles {
		names, err := subordinateIDNames(path)
		if err != nil {
			return err
		}
		for _, retired := range retiredNames {
			if !slices.Contains(names, retired) {
				continue
			}
			if retired == oldName {
				return fmt.Errorf("cannot rename user %q: %s has subordinate ID entries for %q; update or remove them first",
					oldName, path, retired)
			}
			return fmt.Errorf("cannot rename user %q: %s has subordinate ID entries for its provider alias %q; update or remove them first",
				oldName, path, retired)
		}
		if slices.Contains(names, newName) {
			return fmt.Errorf("cannot rename user %q to %q: %s already has subordinate ID entries for %q",
				oldName, newName, path, newName)
		}
	}
	return nil
}

func subordinateIDNames(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not read subordinate ID file %s: %w", path, err)
	}

	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 3 || fields[0] == "" {
			continue
		}
		names = append(names, fields[0])
	}
	return names, nil
}
