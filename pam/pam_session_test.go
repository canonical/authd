package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/canonical/authd/internal/sshservice"
	"github.com/canonical/authd/pam/internal/adapter"
	"github.com/canonical/authd/pam/internal/pam_test"
	"github.com/msteinert/pam/v2"
	"github.com/stretchr/testify/require"
)

func TestSetAuthenticatedPamUser(t *testing.T) {
	t.Parallel()

	const noble = "ID=ubuntu\nVERSION_ID=\"24.04\""
	const resolute = "ID=ubuntu\nVERSION_ID=26.04"

	tests := map[string]struct {
		release         string
		vendorRelease   string
		releaseIsDir    bool
		unixName        string
		loginName       string
		serviceName     string
		sshEnv          string
		wantError       error
		wantReadError   error
		wantErrContains string
		wantMessage     string
	}{
		"Reject_SSH_alias_on_24.04": {
			release: noble, unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd", wantError: pam.ErrAuth,
		},
		"Allow_alias_on_non_SSH_service_with_connection_env": {
			release: noble, unixName: "unix-user", loginName: "provider-alias", serviceName: "custom-ssh",
			sshEnv: "SSH_CONNECTION=connection",
		},
		"Allow_alias_on_non_SSH_service_with_auth_info_env": {
			release: noble, unixName: "unix-user", loginName: "provider-alias", serviceName: "custom-ssh",
			sshEnv: "SSH_AUTH_INFO_0=authinfo",
		},
		"Reject_names_that_only_match_with_Unicode_case_folding": {
			release: noble, unixName: "unix-user", loginName: "unix-uſer", serviceName: "sshd", wantError: pam.ErrAuth,
		},
		"Allow_Unix_name_on_24.04": {
			release: noble, unixName: "unix-user", loginName: "unix-user", serviceName: "sshd",
		},
		"Allow_case_variant_without_OS_release": {
			unixName: "unix-user", loginName: "UNIX-USER", serviceName: "sshd",
		},
		"Allow_non_SSH_alias_without_OS_release": {
			unixName: "unix-user", loginName: "provider-alias", serviceName: "login",
		},
		"Allow_SSH_alias_on_26.04_even_if_vendor_file_says_24.04": {
			release: resolute, vendorRelease: noble, unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd",
		},
		"Ignore_unknown_os_release_keys": {
			release: "# vendor fields\r\nID=ubuntu\r\nVERSION_ID=\"26.04\"\r\n" +
				"SUPPORT_END=2029-05-31\r\nOEM_ID=\"custom\"\r\nRELEASE_TYPE=lts\r\n",
			unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd",
		},
		"Allow_SSH_alias_on_later_Ubuntu": {
			release: "ID=ubuntu\nVERSION_ID=26.10", unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd",
		},
		"Leave_other_distributions_unchanged": {
			release: "ID=debian\nVERSION_ID=24.04", unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd",
		},
		"Leave_PAM_USER_untouched_without_Unix_name": {
			loginName: "provider-alias", serviceName: "sshd",
		},
		"Reject_alias_if_only_vendor_OS_release_says_24.04": {
			vendorRelease: noble, unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd", wantError: pam.ErrAuth,
		},
		"Error_when_both_OS_release_files_are_missing": {
			unixName: "unix-user", loginName: "provider-alias", serviceName: "sshd",
			wantError: pam.ErrSystem, wantReadError: os.ErrNotExist,
		},
		"Error_when_primary_OS_release_cannot_be_read": {
			releaseIsDir: true, vendorRelease: resolute, unixName: "unix-user", loginName: "provider-alias",
			serviceName: "sshd", wantError: pam.ErrSystem, wantReadError: syscall.EISDIR,
		},
		"Error_when_primary_OS_release_cannot_be_parsed": {
			release: "invalid os-release", vendorRelease: resolute, unixName: "unix-user", loginName: "provider-alias",
			serviceName: "sshd", wantError: pam.ErrSystem, wantErrContains: "invalid os-release line",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, "os-release")
			vendorPath := filepath.Join(dir, "vendor-os-release")
			if tc.releaseIsDir {
				require.NoError(t, os.Mkdir(path, 0700))
			} else if tc.release != "" {
				require.NoError(t, os.WriteFile(path, []byte(tc.release), 0600))
			}
			if tc.vendorRelease != "" {
				require.NoError(t, os.WriteFile(vendorPath, []byte(tc.vendorRelease), 0600))
			}
			var message string
			tx := pam_test.NewModuleTransactionDummy(pam.ConversationFunc(func(style pam.Style, msg string) (string, error) {
				require.Equal(t, pam.ErrorMsg, style)
				message = msg
				return "", nil
			}))
			require.NoError(t, tx.SetItem(pam.Service, tc.serviceName))
			require.NoError(t, tx.SetItem(pam.User, tc.loginName))
			if tc.sshEnv != "" {
				require.NoError(t, tx.PutEnv(tc.sshEnv))
			}
			originalName, err := originalSSHLoginName(tx, tc.serviceName)
			require.NoError(t, err)

			err = setAuthenticatedPamUser(tx, tc.unixName, originalName, path, vendorPath)
			if tc.wantError != nil {
				require.ErrorIs(t, err, tc.wantError)
				if tc.wantReadError != nil {
					require.ErrorIs(t, err, tc.wantReadError)
				}
				if tc.wantErrContains != "" {
					require.ErrorContains(t, err, tc.wantErrContains)
				}
				currentName, err := tx.GetItem(pam.User)
				require.NoError(t, err)
				require.Equal(t, tc.loginName, currentName, "a failed alias must not rewrite PAM_USER")
				if !errors.Is(tc.wantError, pam.ErrAuth) {
					return
				}
				wantMsg := tc.wantMessage
				if wantMsg == "" {
					wantMsg = `Log in with your Unix username "unix-user" on Ubuntu 24.04.`
				}
				require.Equal(t, wantMsg, message)

				// Even if another module changes PAM_USER, retries must retain
				// the SSH connection's original name.
				require.NoError(t, tx.SetItem(pam.User, "unix-user"))
				retryName, err := originalSSHLoginName(tx, tc.serviceName)
				require.NoError(t, err)
				require.ErrorIs(t, setAuthenticatedPamUser(tx, tc.unixName, retryName, path, vendorPath), pam.ErrAuth)
				return
			}
			require.NoError(t, err)
			currentName, err := tx.GetItem(pam.User)
			require.NoError(t, err)
			wantName := "unix-user"
			if tc.unixName == "" {
				wantName = tc.loginName
			}
			require.Equal(t, wantName, currentName)
			require.Empty(t, message)
		})
	}
}

func TestUnsetPAMUser(t *testing.T) {
	t.Parallel()

	t.Run("sshd_requires_an_original_login_name", func(t *testing.T) {
		t.Parallel()

		tx := pam_test.NewModuleTransactionDummy(nil)
		require.NoError(t, tx.SetItem(pam.Service, "sshd"))
		_, err := originalSSHLoginName(tx, "sshd")
		require.ErrorIs(t, err, pam.ErrUserUnknown)
	})

	t.Run("non_ssh_service_does_not_require_name", func(t *testing.T) {
		t.Parallel()

		tx := pam_test.NewModuleTransactionDummy(nil)
		require.NoError(t, tx.SetItem(pam.Service, "custom-ssh"))
		require.NoError(t, tx.PutEnv("SSH_CONNECTION=connection"))
		originalName, err := originalSSHLoginName(tx, "custom-ssh")
		require.NoError(t, err)
		require.Empty(t, originalName)
	})
}

func TestConfiguredSSHServiceName(t *testing.T) {
	previous := sshservice.ServiceName
	sshservice.ServiceName = "remote-login"
	t.Cleanup(func() { sshservice.ServiceName = previous })

	const noble = "ID=ubuntu\nVERSION_ID=\"24.04\""
	tx := pam_test.NewModuleTransactionDummy(pam.ConversationFunc(func(style pam.Style, msg string) (string, error) {
		require.Equal(t, pam.ErrorMsg, style)
		require.Contains(t, msg, `Log in with your Unix username "unix-user"`)
		return "", nil
	}))
	require.NoError(t, tx.SetItem(pam.Service, "remote-login"))
	require.NoError(t, tx.SetItem(pam.User, "provider-alias"))
	originalName, err := originalSSHLoginName(tx, "remote-login")
	require.NoError(t, err)
	require.Equal(t, "provider-alias", originalName)
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osRelease, []byte(noble), 0600))
	err = setAuthenticatedPamUser(tx, "unix-user", originalName, osRelease, filepath.Join(dir, "vendor"))
	require.ErrorIs(t, err, pam.ErrAuth)

	similarTx := pam_test.NewModuleTransactionDummy(nil)
	require.NoError(t, similarTx.SetItem(pam.Service, "remote-ssh-proxy"))
	require.NoError(t, similarTx.SetItem(pam.User, "provider-alias"))
	originalName, err = originalSSHLoginName(similarTx, "remote-ssh-proxy")
	require.NoError(t, err)
	require.Empty(t, originalName, "a similarly named service must not be treated as SSH")
}

type testPamReturnError struct {
	status pam.Error
}

func (e testPamReturnError) Message() string   { return "message" }
func (e testPamReturnError) Status() pam.Error { return e.status }

func TestShouldSendPamMessage(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		style      pam.Style
		clientType adapter.PamClientType
		retStatus  adapter.PamReturnValue

		want bool
	}{
		"Does_not_send_native_success_info_messages_again": {
			style:      pam.TextInfo,
			clientType: adapter.Native,
			retStatus:  adapter.PamSuccess{},
			want:       false,
		},
		"Sends_gdm_success_info_messages_via_pam_conversation": {
			style:      pam.TextInfo,
			clientType: adapter.Gdm,
			retStatus:  adapter.PamSuccess{},
			want:       true,
		},
		"Sends_interactive_terminal_success_info_messages": {
			style:      pam.TextInfo,
			clientType: adapter.InteractiveTerminal,
			retStatus:  adapter.PamSuccess{},
			want:       true,
		},
		"Does_not_send_gdm_auth_error_messages": {
			style:      pam.ErrorMsg,
			clientType: adapter.Gdm,
			retStatus:  testPamReturnError{status: pam.ErrAuth},
			want:       false,
		},
		"Does_not_send_gdm_maxtries_error_messages": {
			style:      pam.ErrorMsg,
			clientType: adapter.Gdm,
			retStatus:  testPamReturnError{status: pam.ErrMaxtries},
			want:       false,
		},
		"Sends_gdm_system_error_messages": {
			style:      pam.ErrorMsg,
			clientType: adapter.Gdm,
			retStatus:  testPamReturnError{status: pam.ErrSystem},
			want:       true,
		},
		"Sends_native_ignore_info_messages": {
			style:      pam.TextInfo,
			clientType: adapter.Native,
			retStatus:  testPamReturnError{status: pam.ErrIgnore},
			want:       true,
		},
		"Sends_native_error_messages": {
			style:      pam.ErrorMsg,
			clientType: adapter.Native,
			retStatus:  testPamReturnError{status: pam.ErrAuth},
			want:       true,
		},
		"Sends_interactive_terminal_error_messages": {
			style:      pam.ErrorMsg,
			clientType: adapter.InteractiveTerminal,
			retStatus:  testPamReturnError{status: pam.ErrAuth},
			want:       true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want,
				shouldSendPamMessage(tc.style, tc.clientType, tc.retStatus))
		})
	}
}
