package adapter

import (
	"testing"

	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/pam/internal/gdm"
	"github.com/canonical/authd/pam/internal/pam_test"
	"github.com/canonical/authd/pam/internal/proto"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/msteinert/pam/v2"
	"github.com/stretchr/testify/require"
)

func newGdmUIModelForSessionTests(t *testing.T, protocolEvents *[]string, sessionID string) uiModel {
	t.Helper()

	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			switch data.Type {
			case gdm.DataType_request:
				*protocolEvents = append(*protocolEvents, "stage")
				return &gdm.Data{
					Type: gdm.DataType_response,
					Response: &gdm.ResponseData{
						Type: data.Request.Type,
						Data: &gdm.ResponseData_Ack{},
					},
				}, nil
			case gdm.DataType_event:
				if data.Event.Type == gdm.EventType_authModesReceived {
					*protocolEvents = append(*protocolEvents, "modes")
				}
			}
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))

	client := pam_test.NewDummyClient(nil, pam_test.WithIgnoreSessionIDChecks())
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	if sessionID != "" {
		m.currentSession = &sessionInfo{brokerID: "broker", sessionID: sessionID}
	}
	return m
}

func TestGdmAuthModesReceivedSessionChecks(t *testing.T) {
	t.Parallel()

	modes := []*authd.GAMResponse_AuthenticationMode{{Id: "password", Label: "Password"}}

	tests := map[string]struct {
		currentSessionID string
		msg              authModesReceived

		wantError bool
	}{
		"Error_without_session_id": {
			currentSessionID: "session",
			msg:              authModesReceived{authModes: modes},
			wantError:        true,
		},
		"Ignored_without_current_session": {
			msg: authModesReceived{authModes: modes, sessionID: "session"},
		},
		"Ignored_for_superseded_session": {
			currentSessionID: "new-session",
			msg:              authModesReceived{authModes: modes, sessionID: "old-session"},
		},
		"Ignored_when_stage_ready_for_superseded_session": {
			currentSessionID: "new-session",
			msg: authModesReceived{
				authModes: modes, sessionID: "old-session", stageReady: true,
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var protocolEvents []string
			m := newGdmUIModelForSessionTests(t, &protocolEvents, tc.currentSessionID)

			updated, cmd := m.Update(tc.msg)
			m = convertTo[uiModel](updated)

			require.Nil(t, m.pendingAuthModes)
			require.Empty(t, m.authModeSelectionModel.availableAuthModes)
			require.Empty(t, protocolEvents, "nothing must be sent to GDM")

			if !tc.wantError {
				require.Nil(t, cmd)
				return
			}

			msgs := collectMessages(cmd)
			require.Len(t, msgs, 1)
			pamErr, ok := msgs[0].(pamError)
			require.True(t, ok, "unexpected message %T", msgs[0])
			require.Equal(t, pam.ErrSystem, pamErr.status)
		})
	}
}

func TestGdmStaleAuthModesStageChangeIsIgnored(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		currentSessionID string
	}{
		"Without_current_session":     {},
		"With_a_different_session_id": {currentSessionID: "new-session"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var protocolEvents []string
			m := newGdmUIModelForSessionTests(t, &protocolEvents, tc.currentSessionID)

			_, cmd := m.Update(ChangeStage{
				Stage:              proto.Stage_authModeSelection,
				authModesSessionID: "old-session",
			})
			require.Nil(t, cmd)
			require.Empty(t, protocolEvents)
		})
	}
}

func TestGdmAuthModesStageReadyIsIgnoredForUnrelatedSessions(t *testing.T) {
	t.Parallel()

	modes := []*authd.GAMResponse_AuthenticationMode{{Id: "password", Label: "Password"}}

	tests := map[string]struct {
		currentSessionID string
		pending          *authModesReceived

		wantPendingCleared bool
	}{
		"Without_pending_modes": {
			currentSessionID: "session",
		},
		"With_pending_modes_for_another_session": {
			currentSessionID: "session",
			pending:          &authModesReceived{authModes: modes, sessionID: "other"},
		},
		"With_session_ended_after_modes_were_received": {
			pending:            &authModesReceived{authModes: modes, sessionID: "session"},
			wantPendingCleared: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var protocolEvents []string
			m := newGdmUIModelForSessionTests(t, &protocolEvents, tc.currentSessionID)
			m.pendingAuthModes = tc.pending

			updated, cmd := m.Update(gdmAuthModesStageReady{sessionID: "session"})
			m = convertTo[uiModel](updated)

			require.Nil(t, cmd, "the modes must not be released")
			if tc.wantPendingCleared {
				require.Nil(t, m.pendingAuthModes)
			} else {
				require.Equal(t, tc.pending, m.pendingAuthModes)
			}
		})
	}
}

func TestGdmNewAuthModesReplacePendingOnes(t *testing.T) {
	t.Parallel()

	const sessionID = "session"
	var protocolEvents []string
	m := newGdmUIModelForSessionTests(t, &protocolEvents, sessionID)

	first := authModesReceived{
		sessionID: sessionID,
		authModes: []*authd.GAMResponse_AuthenticationMode{{Id: "first", Label: "First"}},
	}
	second := authModesReceived{
		sessionID: sessionID,
		authModes: []*authd.GAMResponse_AuthenticationMode{{Id: "second", Label: "Second"}},
	}

	for _, msg := range []authModesReceived{first, second} {
		updated, cmd := m.Update(msg)
		m = convertTo[uiModel](updated)
		require.NotNil(t, cmd)
		collectMessages(cmd)
	}
	require.Equal(t, []string{"modes", "modes"}, protocolEvents)
	require.NotNil(t, m.pendingAuthModes)
	require.Equal(t, "second", m.pendingAuthModes.authModes[0].Id)

	updated, cmd := m.Update(gdmAuthModesStageReady{sessionID: sessionID})
	m = convertTo[uiModel](updated)
	require.Nil(t, m.pendingAuthModes)
	msgs := collectMessages(cmd)
	require.Len(t, msgs, 1)
	released, ok := msgs[0].(authModesReceived)
	require.True(t, ok)
	require.True(t, released.stageReady)
	require.Equal(t, "second", released.authModes[0].Id)
}

func TestGdmSessionEndedDropsPendingAuthModes(t *testing.T) {
	t.Parallel()

	var protocolEvents []string
	m := newGdmUIModelForSessionTests(t, &protocolEvents, "session")
	m.pendingAuthModes = &authModesReceived{
		sessionID: "session",
		authModes: []*authd.GAMResponse_AuthenticationMode{{Id: "password"}},
	}
	m.authModeSelectionModel.pendingAutoSelectedAuthModeID = "password"

	updated, _ := m.Update(SessionEnded{})
	m = convertTo[uiModel](updated)

	require.Nil(t, m.pendingAuthModes)
	require.Empty(t, m.authModeSelectionModel.pendingAutoSelectedAuthModeID)
}

func TestGdmStageChangeIsAcknowledgedWhenAlreadyInAuthModeSelection(t *testing.T) {
	t.Parallel()

	const sessionID = "session"
	var protocolEvents []string
	m := newGdmUIModelForSessionTests(t, &protocolEvents, sessionID)

	var focusCmd = m.authModeSelectionModel.Focus()
	m.authModeSelectionModel, _ = m.authModeSelectionModel.Update(focusCmd())
	require.Equal(t, proto.Stage_authModeSelection, m.currentStage())

	// This happens on MFA, where the modes are requested again while
	// the list is already shown.
	updated, cmd := m.Update(ChangeStage{
		Stage:              proto.Stage_authModeSelection,
		authModesSessionID: sessionID,
	})
	m = convertTo[uiModel](updated)

	msgs := collectMessages(cmd)
	require.Len(t, msgs, 1)
	stageChanged, ok := msgs[0].(StageChanged)
	require.True(t, ok, "unexpected message %T", msgs[0])
	require.Equal(t, proto.Stage_authModeSelection, stageChanged.Stage)
	require.Equal(t, sessionID, stageChanged.authModesSessionID)

	// GDM must still be told, so that it releases the pending modes.
	_, cmd = m.Update(stageChanged)
	var ready gdmAuthModesStageReady
	foundReady := false
	for _, msg := range collectMessages(cmd) {
		if r, ok := msg.(gdmAuthModesStageReady); ok {
			ready, foundReady = r, true
		}
	}
	require.True(t, foundReady)
	require.Equal(t, sessionID, ready.sessionID)
	require.Equal(t, []string{"stage"}, protocolEvents)
}

func TestGdmSecondModesFetchDefersEarlySelection(t *testing.T) {
	t.Parallel()

	const sessionID = "session"

	oldModes := []*authd.GAMResponse_AuthenticationMode{
		{Id: "password", Label: "Password"},
		{Id: "qrcode", Label: "QR code"},
	}

	tests := map[string]struct {
		earlySelection string
		newModes       []*authd.GAMResponse_AuthenticationMode

		wantSelected        string
		wantSelectedFromGDM bool
	}{
		"Selection_of_a_mode_that_was_in_the_old_list_and_is_still_offered": {
			earlySelection: "password",
			newModes: []*authd.GAMResponse_AuthenticationMode{
				{Id: "password", Label: "Password"},
				{Id: "totp", Label: "TOTP"},
			},
			wantSelected:        "password",
			wantSelectedFromGDM: true,
		},
		"Selection_of_a_mode_that_is_only_in_the_new_list": {
			earlySelection: "totp",
			newModes: []*authd.GAMResponse_AuthenticationMode{
				{Id: "totp", Label: "TOTP"},
				{Id: "fido", Label: "FIDO"},
			},
			wantSelected:        "totp",
			wantSelectedFromGDM: true,
		},
		"Selection_of_a_mode_that_is_gone_falls_back_to_the_first_one": {
			earlySelection: "qrcode",
			newModes: []*authd.GAMResponse_AuthenticationMode{
				{Id: "totp", Label: "TOTP"},
				{Id: "fido", Label: "FIDO"},
			},
			wantSelected: "totp",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var protocolEvents []string
			m := newGdmUIModelForSessionTests(t, &protocolEvents, sessionID)
			m.authModeSelectionModel.availableAuthModes = oldModes

			updated, _ := m.Update(GetAuthenticationModesRequested{})
			m = convertTo[uiModel](updated)
			require.Empty(t, m.authModeSelectionModel.availableAuthModes,
				"the previous modes must not stay selectable during a new fetch")

			updated, cmd := m.Update(authModeSelected{id: tc.earlySelection, fromGDM: true})
			m = convertTo[uiModel](updated)
			require.Empty(t, collectMessages(cmd),
				"an early selection must be deferred, not applied or dropped")
			require.Equal(t, tc.earlySelection, m.authModeSelectionModel.autoSelectedAuthModeID)

			updated, cmd = m.Update(authModesReceived{authModes: tc.newModes, sessionID: sessionID})
			m = convertTo[uiModel](updated)
			collectMessages(cmd)
			require.Empty(t, m.authModeSelectionModel.availableAuthModes)

			// GDM acknowledged the stage change, so the list gets focus
			// before the modes are released. The focus re-sends the
			// deferred selection, which must be deferred again as the
			// modes are still not there.
			var focusCmd tea.Cmd
			m.authModeSelectionModel, focusCmd = m.authModeSelectionModel.Update(
				m.authModeSelectionModel.Focus()())
			for _, msg := range collectMessages(focusCmd) {
				if s, ok := msg.(authModeSelected); ok {
					updated, cmd = m.Update(s)
					m = convertTo[uiModel](updated)
					require.Empty(t, collectMessages(cmd))
				}
			}
			require.Equal(t, tc.earlySelection, m.authModeSelectionModel.autoSelectedAuthModeID)

			updated, cmd = m.Update(gdmAuthModesStageReady{sessionID: sessionID})
			m = convertTo[uiModel](updated)
			msgs := collectMessages(cmd)
			require.Len(t, msgs, 1)
			released, ok := msgs[0].(authModesReceived)
			require.True(t, ok)
			require.True(t, released.stageReady)

			updated, cmd = m.Update(released)
			m = convertTo[uiModel](updated)
			require.Len(t, m.authModeSelectionModel.availableAuthModes, len(tc.newModes))

			var selected *authModeSelected
			for _, msg := range collectMessages(cmd) {
				if s, ok := msg.(authModeSelected); ok {
					selected = &s
				}
			}
			require.NotNil(t, selected, "the deferred selection must be applied")
			require.Equal(t, tc.wantSelected, selected.id)
			require.Equal(t, tc.wantSelectedFromGDM, selected.fromGDM)
		})
	}
}
