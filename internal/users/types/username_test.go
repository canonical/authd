package types_test

import (
	"strings"
	"testing"

	"github.com/canonical/authd/internal/users/types"
	"github.com/stretchr/testify/require"
)

func TestValidateUserName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"user1", "1user", "user.one_1-renamed@example.com", "machine$", ".user"} {
		require.NoError(t, types.ValidateUserName(name))
	}
	for _, tc := range []struct{ name, message string }{
		{"", "cannot be empty"},
		{"user\xff", "must be valid UTF-8"},
		{".", "is not allowed"},
		{"..", "is not allowed"},
		{"user:x:0:0", "cannot contain ':' character"},
		{"user,root", "cannot contain ',' character"},
		{"user/other", "cannot contain '/' character"},
		{"user\nroot", "cannot contain control characters"},
		{"user\x00", "cannot contain control characters"},
		{"user\u00a0root", "cannot contain whitespace"},
		{"0", "cannot be purely numeric"},
		{"1000", "cannot be purely numeric"},
		{"0001", "cannot be purely numeric"},
		{"root\u200b", "cannot contain format characters"},
		{"user\u202eroot", "cannot contain format characters"},
		{"+@user", `cannot start with "+"`},
		{"-user", `cannot start with "-"`},
		{strings.Repeat("a", types.MaxUserNameLength+1), "cannot be longer than 255 bytes"},
	} {
		require.ErrorContains(t, types.ValidateUserName(tc.name), tc.message, "name %q", tc.name)
	}
}
