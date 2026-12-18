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

			change := ChangeStage{
				Stage:              proto.Stage_authModeSelection,
				authModesSessionID: "old-session",
			}
			for _, msg := range []tea.Msg{change, StageChanged(change)} {
				_, cmd := m.Update(msg)
				require.Nil(t, cmd, "stale %T must not change stages", msg)
			}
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
		"With_session_replaced_after_modes_were_received": {
			currentSessionID:   "new-session",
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

func TestGdmNewRequestIgnoresStaleHandshake(t *testing.T) {
	t.Parallel()

	const sessionID = "session"
	var protocolEvents []string
	m := newGdmUIModelForSessionTests(t, &protocolEvents, sessionID)
	m.client = pam_test.NewDummyClient(nil,
		pam_test.WithIgnoreSessionIDChecks(),
		pam_test.WithGetAuthenticationModesReturn([]*authd.GAMResponse_AuthenticationMode{
			{Id: "new-first"}, {Id: "password"},
		}, nil),
	)
	m.authModeSelectionModel, _ = m.authModeSelectionModel.Update(m.authModeSelectionModel.Focus()())

	requestModes := func() (authModesReceived, ChangeStage) {
		updated, cmd := m.Update(GetAuthenticationModesRequested{})
		m = convertTo[uiModel](updated)
		msgs := collectMessages(cmd)
		require.Len(t, msgs, 2)
		modes, ok := msgs[0].(authModesReceived)
		require.True(t, ok)
		stage, ok := msgs[1].(ChangeStage)
		require.True(t, ok)
		return modes, stage
	}

	first, firstStage := requestModes()
	updated, cmd := m.Update(first)
	m = convertTo[uiModel](updated)
	collectMessages(cmd)
	updated, cmd = m.Update(StageChanged(firstStage))
	m = convertTo[uiModel](updated)
	msgs := collectMessages(cmd)
	require.Len(t, msgs, 1)
	firstReady, ok := msgs[0].(gdmAuthModesStageReady)
	require.True(t, ok)

	updated, cmd = m.Update(authModeSelected{id: "password", fromGDM: true})
	m = convertTo[uiModel](updated)
	require.Empty(t, collectMessages(cmd))
	require.Equal(t, "password", m.authModeSelectionModel.deferredAuthModeSelection.id)

	second, secondStage := requestModes()
	require.NotEqual(t, first.requestID, second.requestID)
	require.Nil(t, m.pendingAuthModes)

	// Late messages must be ignored both while fetching and while waiting
	// for the new stage acknowledgement.
	for _, responseReceived := range []bool{false, true} {
		if responseReceived {
			updated, cmd = m.Update(second)
			m = convertTo[uiModel](updated)
			collectMessages(cmd)
		}
		wantPending := m.pendingAuthModes
		wantEvents := append([]string(nil), protocolEvents...)
		for _, stale := range []tea.Msg{first, firstStage, StageChanged(firstStage), firstReady} {
			updated, cmd = m.Update(stale)
			m = convertTo[uiModel](updated)
			require.Empty(t, collectMessages(cmd), "stale %T must not produce commands", stale)
			require.Equal(t, wantPending, m.pendingAuthModes)
			require.Empty(t, m.authModeSelectionModel.availableAuthModes)
			require.Equal(t, wantEvents, protocolEvents, "stale %T must not reach GDM", stale)
		}
	}
	require.NotNil(t, m.pendingAuthModes)

	updated, cmd = m.Update(StageChanged(secondStage))
	m = convertTo[uiModel](updated)
	msgs = collectMessages(cmd)
	require.Len(t, msgs, 1)
	ready, ok := msgs[0].(gdmAuthModesStageReady)
	require.True(t, ok)
	updated, cmd = m.Update(ready)
	m = convertTo[uiModel](updated)
	require.Nil(t, m.pendingAuthModes)
	require.Equal(t, second.authModes, m.authModeSelectionModel.availableAuthModes)
	require.Equal(t, []tea.Msg{authModeSelected{id: "new-first"}}, collectMessages(cmd),
		"the new request must not inherit the previous request's deferred choice")

	_, cmd = m.Update(ready)
	require.Nil(t, cmd, "a duplicate acknowledgement must not select again")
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
		earlySelection      string
		selectionAfterFocus string
		newModes            []*authd.GAMResponse_AuthenticationMode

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
		"Latest_selection_before_acknowledgement_wins": {
			earlySelection:      "password",
			selectionAfterFocus: "totp",
			newModes: []*authd.GAMResponse_AuthenticationMode{
				{Id: "password", Label: "Password"},
				{Id: "totp", Label: "TOTP"},
			},
			wantSelected:        "totp",
			wantSelectedFromGDM: true,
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
			require.Equal(t, tc.earlySelection, m.authModeSelectionModel.deferredAuthModeSelection.id)

			updated, cmd = m.Update(authModesReceived{
				authModes: tc.newModes, sessionID: sessionID, requestID: m.authModesRequestID,
			})
			m = convertTo[uiModel](updated)
			collectMessages(cmd)
			require.Empty(t, m.authModeSelectionModel.availableAuthModes)

			// The list gets focus before GDM acknowledges the stage change.
			// Its deferred selection must still wait for that acknowledgement.
			var focusCmd tea.Cmd
			m.authModeSelectionModel, focusCmd = m.authModeSelectionModel.Update(
				m.authModeSelectionModel.Focus()())
			require.Empty(t, collectMessages(focusCmd),
				"focus must not queue a selection that could overwrite a later choice")
			require.Equal(t, tc.earlySelection, m.authModeSelectionModel.deferredAuthModeSelection.id)

			if tc.selectionAfterFocus != "" {
				updated, cmd = m.Update(authModeSelected{id: tc.selectionAfterFocus, fromGDM: true})
				m = convertTo[uiModel](updated)
				require.Empty(t, collectMessages(cmd))
			}

			updated, cmd = m.Update(gdmAuthModesStageReady{
				sessionID: sessionID, requestID: m.authModesRequestID,
			})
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
