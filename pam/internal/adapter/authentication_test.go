package adapter

import (
	"testing"

	"github.com/canonical/authd/internal/brokers/auth"
	"github.com/canonical/authd/internal/brokers/layouts"
	"github.com/canonical/authd/internal/brokers/layouts/entries"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/internal/sshservice"
	"github.com/canonical/authd/pam/internal/pam_test"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/msteinert/pam/v2"
	"github.com/stretchr/testify/require"
)

func TestBrokerSessionUsesSuppliedUsername(t *testing.T) {
	t.Parallel()

	const username = "ProviderAlias@example.com"
	client := pam_test.NewDummyClient(gdmTestPrivateKey,
		pam_test.WithSelectBrokerReturn(&authd.SBResponse{SessionId: "session", EncryptionKey: "key"}, nil))
	tx := pam_test.NewModuleTransactionDummy(nil)
	userSelection, _ := newUserSelectionModel(tx, Gdm).Update(userSelected{username: username})
	model := uiModel{client: client, userSelectionModel: userSelection}

	_, start := model.Update(BrokerSelected{BrokerID: "broker"})
	require.IsType(t, SessionStarted{}, start())
	require.Equal(t, username, client.SelectedUsername())
	pamUser, err := tx.GetItem(pam.User)
	require.NoError(t, err)
	require.Equal(t, username, pamUser, "user selection must preserve typed casing in PAM_USER before authd grants login")
}

func TestUserSelectionPreservesPresetCasingWhenDisabled(t *testing.T) {
	t.Parallel()

	tx := pam_test.NewModuleTransactionDummy(nil)
	require.NoError(t, tx.SetItem(pam.User, "alice"))

	model, _ := newUserSelectionModel(tx, Gdm).Update(userSelected{username: "Alice"})
	require.Equal(t, "alice", model.Username())
	pamUser, err := tx.GetItem(pam.User)
	require.NoError(t, err)
	require.Equal(t, "alice", pamUser, "a case-only event must not overwrite a preset PAM_USER when selection is disabled")
}

func TestIsSSHSession(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		service string
		env     string
		want    bool
	}{
		{name: "sshd", service: "sshd", want: true},
		{name: "sshd_with_path", service: "/usr/sbin/sshd", want: true},
		{name: "sshd_with_uppercase", service: "SSHD", want: true},
		{name: "custom_ssh_with_connection_env", service: "custom-ssh", env: "SSH_CONNECTION=1 2 3 4", want: false},
		{name: "custom_ssh_with_auth_info_env", service: "custom-ssh", env: "SSH_AUTH_INFO_0=info", want: false},
		{name: "login_without_SSH", service: "login", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tx := pam_test.NewModuleTransactionDummy(nil)
			require.NoError(t, tx.SetItem(pam.Service, tc.service))
			if tc.env != "" {
				require.NoError(t, tx.PutEnv(tc.env))
			}

			require.Equal(t, tc.want, IsSSHSession(tx))
		})
	}
}

func TestIsSSHSessionUsesConfiguredServiceName(t *testing.T) {
	previous := sshservice.ServiceName
	sshservice.ServiceName = "remote-login"
	t.Cleanup(func() { sshservice.ServiceName = previous })

	tx := pam_test.NewModuleTransactionDummy(nil)
	require.NoError(t, tx.SetItem(pam.Service, "remote-login"))
	require.True(t, IsSSHSession(tx))

	otherTx := pam_test.NewModuleTransactionDummy(nil)
	require.NoError(t, otherTx.SetItem(pam.Service, "sshd"))
	require.False(t, IsSSHSession(otherTx))
}

func TestAuthenticationModelLocksTerminalInputWhileAuthenticating(t *testing.T) {
	t.Parallel()

	entry := newTextInputModel(entries.CharsPassword)
	entry.SetValue("password")
	form := formModel{focusableModels: []authenticationComponent{&entry}}

	model := newAuthenticationModel(nil, InteractiveTerminal, authd.SessionMode_LOGIN)
	model.currentModel = form
	model.currentModel.Focus()

	updated, _ := model.Update(isAuthenticatedRequested{
		item: &authd.IARequest_AuthenticationData_Secret{Secret: "password"},
	})
	require.True(t, updated.inputLocked)
	require.False(t, updated.Focused())

	updated, _ = updated.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	require.False(t, updated.Focused())
	require.Equal(t, "password", entry.Value())

	updated, _ = updated.Update(startAuthentication{})
	require.False(t, updated.inputLocked)
	require.True(t, updated.Focused())
}

func TestAuthenticationModelIgnoresStaleStopAuthentication(t *testing.T) {
	t.Parallel()

	model := newAuthenticationModel(nil, InteractiveTerminal, authd.SessionMode_LOGIN)
	model.currentModel = newFormModel("", entries.CharsPassword, "", false)
	model.currentModel.Focus()

	model, _ = model.Update(startAuthentication{})
	require.True(t, model.inProgress)
	require.Equal(t, uint64(1), model.authGen)

	stopPreviousChallenge := model.Reset()

	model.currentModel = newFormModel("", entries.CharsPassword, "", false)
	model.currentModel.Focus()
	model, _ = model.Update(startAuthentication{})
	require.True(t, model.inProgress)
	require.Equal(t, uint64(2), model.authGen)

	updated, _ := model.Update(stopPreviousChallenge())
	require.True(t, updated.inProgress,
		"a stop from a previous challenge must not stop the current one")

	updated, _ = updated.Update(updated.cancelIsAuthenticated()())
	require.False(t, updated.inProgress,
		"a stop from the current challenge must still stop authentication")
}

func TestUIModelDoesNotForwardStaleStopAuthenticationToGDM(t *testing.T) {
	t.Parallel()

	authenticationModel := newAuthenticationModel(nil, Gdm, authd.SessionMode_LOGIN)
	currentModel := &focusTrackerModel{}
	currentModel.Focus()
	authenticationModel.currentModel = currentModel

	model := uiModel{
		clientType:          Gdm,
		authenticationModel: authenticationModel,
	}

	updated, _ := model.Update(startAuthentication{})
	model = convertTo[uiModel](updated)
	require.True(t, model.authenticationModel.inProgress)
	require.True(t, model.gdmModel.waitingAuth)

	stopPreviousChallenge := model.authenticationModel.Reset()

	currentModel = &focusTrackerModel{}
	currentModel.Focus()
	model.authenticationModel.currentModel = currentModel
	updated, _ = model.Update(startAuthentication{})
	model = convertTo[uiModel](updated)
	require.True(t, model.authenticationModel.inProgress)
	require.True(t, model.gdmModel.waitingAuth)

	updated, _ = model.Update(stopPreviousChallenge())
	model = convertTo[uiModel](updated)
	require.True(t, model.authenticationModel.inProgress,
		"a stale stop must not stop the current authentication")
	require.True(t, model.gdmModel.waitingAuth,
		"a stale stop must not stop GDM from accepting the current request")

	updated, _ = model.Update(model.authenticationModel.cancelIsAuthenticated()())
	model = convertTo[uiModel](updated)
	require.False(t, model.authenticationModel.inProgress)
	require.False(t, model.gdmModel.waitingAuth,
		"a stop from the current challenge must stop GDM authentication")
}

func TestAuthenticationModelKeepsWaitLayoutVisibleWhileAuthenticating(t *testing.T) {
	t.Parallel()

	entry := newTextInputModel(entries.CharsPassword)
	form := formModel{focusableModels: []authenticationComponent{&entry}}

	model := newAuthenticationModel(nil, InteractiveTerminal, authd.SessionMode_LOGIN)
	model.currentModel = form
	model.currentModel.Focus()

	updated, _ := model.Update(isAuthenticatedRequested{
		item: &authd.IARequest_AuthenticationData_Wait{Wait: layouts.True},
	})
	require.False(t, updated.inputLocked)
	require.True(t, updated.Focused())
}

func TestFormModelLocksInputOnSubmission(t *testing.T) {
	t.Parallel()

	entry := newTextInputModel(entries.CharsPassword)
	entry.SetValue("password")
	form := formModel{focusableModels: []authenticationComponent{&entry}}
	form.Focus()

	updated, _ := form.Update(tea.KeyMsg{Type: tea.KeyEnter})
	updatedForm, ok := updated.(formModel)
	require.True(t, ok)
	require.True(t, updatedForm.submitting)

	updated, _ = updatedForm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	updatedForm, ok = updated.(formModel)
	require.True(t, ok)
	require.True(t, updatedForm.submitting)
	require.Equal(t, "password", entry.Value())
}

func TestParseAuthMessage(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		access  string
		data    string
		want    authMessage
		wantErr bool
	}{
		"Legacy_denial": {
			access: auth.Denied,
			data:   `{"message":"Access denied"}`,
			want:   authMessage{message: "Access denied"},
		},
		"Policy_denial": {
			access: auth.Denied,
			data:   `{"message":"Account disabled","errorCode":"permission-denied"}`,
			want:   authMessage{message: "Account disabled", errorCode: auth.DenialCodePermissionDenied},
		},
		"Invalid_code_does_not_replace_the_denial": {
			access: auth.Denied,
			data:   `{"message":"Access denied","errorCode":true}`,
			want:   authMessage{message: "Access denied"},
		},
		"Code_does_not_replace_the_required_message_field": {
			access:  auth.Denied,
			data:    `{"errorCode":"permission-denied"}`,
			wantErr: true,
		},
		"Granted_notice_with_userinfo": {
			access: auth.Granted,
			data:   `{"userinfo":{"name":"user"},"message":"Welcome"}`,
			want:   authMessage{message: "Welcome"},
		},
		"Empty_payload": {
			access: auth.Denied,
			data:   "",
			want:   authMessage{},
		},
		"Empty_json_object": {
			access: auth.Denied,
			data:   "{}",
			want:   authMessage{},
		},
		"Non_string_message_on_denial_fails": {
			access:  auth.Denied,
			data:    `{"message":123,"errorCode":"permission-denied"}`,
			wantErr: true,
		},
		"Invalid_json_on_granted_is_ignored": {
			access: auth.Granted,
			data:   "not-json",
			want:   authMessage{},
		},
		"Non_string_message_on_granted_is_ignored": {
			access: auth.Granted,
			data:   `{"message":123}`,
			want:   authMessage{},
		},
		"Code_on_granted_does_not_hide_notice": {
			access: auth.Granted,
			data:   `{"message":"Welcome","errorCode":"permission-denied"}`,
			want:   authMessage{message: "Welcome", errorCode: auth.DenialCodePermissionDenied},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reply, err := parseAuthMessage(tc.access, tc.data)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, reply)
		})
	}
}
