package types

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxUserNameLength matches Linux NAME_MAX (255 bytes) so email-shaped usernames
// remain allowed while keeping /home/<name> within filesystem path limits.
const MaxUserNameLength = 255

// ValidateUserName checks whether a name is safe to use in system account files
// and as a path component. Names such as email addresses are allowed.
func ValidateUserName(name string) error {
	if name == "" {
		return errors.New("username cannot be empty")
	}
	if len(name) > MaxUserNameLength {
		return fmt.Errorf("username cannot be longer than %d bytes", MaxUserNameLength)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("username %q must be valid UTF-8", name)
	}

	// Purely numeric names are ambiguous with UIDs in tools like chown and ps.
	digitsOnly := true
	for i := range len(name) {
		if name[i] < '0' || name[i] > '9' {
			digitsOnly = false
			break
		}
	}
	if digitsOnly {
		return fmt.Errorf("username %q cannot be purely numeric", name)
	}

	if name == "." || name == ".." {
		return fmt.Errorf("username %q is not allowed", name)
	}
	for _, c := range ":,/" {
		if strings.ContainsRune(name, c) {
			return fmt.Errorf("username %q cannot contain %q character", name, c)
		}
	}
	for _, r := range name {
		if unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("username %q cannot contain format characters", name)
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("username %q cannot contain control characters", name)
		}
		if unicode.IsSpace(r) {
			return fmt.Errorf("username %q cannot contain whitespace", name)
		}
	}
	// A leading '+' or '-' introduces NIS entries in account files.
	if name[0] == '+' || name[0] == '-' {
		return fmt.Errorf("username %q cannot start with %q", name, name[:1])
	}
	return nil
}
