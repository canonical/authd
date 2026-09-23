package adapter

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/canonical/authd/internal/brokers/layouts"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/pam/internal/gdm"
	"github.com/canonical/authd/pam/internal/gdm_test"
	"github.com/canonical/authd/pam/internal/pam_test"
	"github.com/canonical/authd/pam/internal/proto"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// collectMessages runs a command and recursively flattens the batch/sequence
// messages it produces into the concrete messages they ultimately deliver.
// tea.Batch and tea.Sequence return []tea.Cmd-shaped messages whose concrete
// types are unexported, so they are detected structurally via reflection.
func collectMessages(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if msg == nil {
		return nil
	}
	if cmds, ok := asCmdSlice(msg); ok {
		var msgs []tea.Msg
		for _, c := range cmds {
			msgs = append(msgs, collectMessages(c)...)
		}
		return msgs
	}
	return []tea.Msg{msg}
}

// asCmdSlice reports whether msg is a []tea.Cmd-shaped batch/sequence message
// and, if so, returns its commands.
func asCmdSlice(msg tea.Msg) ([]tea.Cmd, bool) {
	v := reflect.ValueOf(msg)
	if v.Kind() != reflect.Slice || v.Type().Elem() != reflect.TypeOf(tea.Cmd(nil)) {
		return nil, false
	}
	cmdType := reflect.TypeOf(tea.Cmd(nil))
	cmds := make([]tea.Cmd, v.Len())
	for i := range cmds {
		cmd, ok := v.Index(i).Convert(cmdType).Interface().(tea.Cmd)
		if !ok {
			return nil, false
		}
		cmds[i] = cmd
	}
	return cmds, true
}

func containsAuthModeSelected(msgs []tea.Msg, id string) bool {
	for _, msg := range msgs {
		if m, ok := msg.(authModeSelected); ok && m.id == id {
			return true
		}
	}
	return false
}

func TestGdmModelIgnoresAuthModeSelectedEcho(t *testing.T) {
	t.Parallel()

	// After we select an auth mode, GDM echoes the selection back as a poll
	// event. Acting on that echo would re-run SelectAuthenticationMode and, for
	// device auth, mint a second device code while the poll is still on the
	// first one (https://github.com/canonical/authd/issues/1121).
	m := gdmModel{}
	m, _ = m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Equal(t, "device_auth_qr", m.pendingEchoAuthModeID,
		"selecting an auth mode should record the expected echo")

	echo := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	var cmd tea.Cmd
	m, cmd = m.handlePollResponse(echo)
	msgs := collectMessages(cmd)
	require.False(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"echo of the just-selected auth mode must not trigger a re-selection")
	require.Empty(t, m.pendingEchoAuthModeID,
		"consuming the echo should clear the expected echo")
}

func TestGdmModelActsOnAuthModeChange(t *testing.T) {
	t.Parallel()

	// A genuine change to a different auth mode must still be acted on.
	m := gdmModel{}
	m, _ = m.Update(AuthModeSelected{ID: "device_auth_qr"})

	change := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("password")}
	_, cmd := m.handlePollResponse(change)
	msgs := collectMessages(cmd)
	require.True(t, containsAuthModeSelected(msgs, "password"),
		"selecting a different auth mode must trigger a re-selection")
}

func TestGdmModelActsOnSameAuthModeReselection(t *testing.T) {
	t.Parallel()

	// Suppression is a one-shot: only the immediate echo of our own selection
	// is dropped. A later genuine re-selection of the same auth mode (the user
	// picking it again) must be honored, because the pending echo has already
	// been consumed.
	m := gdmModel{}
	m, _ = m.Update(AuthModeSelected{ID: "device_auth_qr"})

	echo := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	m, cmd := m.handlePollResponse(echo)
	_ = collectMessages(cmd)
	require.Empty(t, m.pendingEchoAuthModeID,
		"the echo should have been consumed")

	reselect := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	_, cmd = m.handlePollResponse(reselect)
	msgs := collectMessages(cmd)
	require.True(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"a genuine re-selection of the same auth mode must be honored")
}

func TestGdmModelStageChangeHandlesPendingEcho(t *testing.T) {
	t.Parallel()

	// The normal transition to challenge must preserve a pending echo because
	// the asynchronous GDM poll may deliver it after the stage change.
	m := gdmModel{}
	m, _ = m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Equal(t, "device_auth_qr", m.pendingEchoAuthModeID)

	m, _ = m.Update(StageChanged{Stage: proto.Stage_challenge})
	require.Equal(t, "device_auth_qr", m.pendingEchoAuthModeID,
		"entering challenge must preserve a pending GDM echo")

	echo := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	var cmd tea.Cmd
	m, cmd = m.handlePollResponse(echo)
	msgs := collectMessages(cmd)
	require.False(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"a delayed echo after entering challenge must still be suppressed")
	require.Empty(t, m.pendingEchoAuthModeID,
		"consuming the delayed echo should clear the expected echo")

	// Entering authModeSelection permits a genuine same-mode re-selection, so
	// discard an echo that was not delivered before navigating back.
	m, _ = m.Update(AuthModeSelected{ID: "device_auth_qr"})
	m, _ = m.Update(StageChanged{Stage: proto.Stage_authModeSelection})
	require.Empty(t, m.pendingEchoAuthModeID,
		"entering auth mode selection must clear a pending echo")

	reselect := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	_, cmd = m.handlePollResponse(reselect)
	msgs = collectMessages(cmd)
	require.True(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"re-selecting the same auth mode after a stage change must be honored")
}

func TestUIModelClearsPendingEchoAcrossSessions(t *testing.T) {
	t.Parallel()

	const authModeID = "device_auth_qr"

	m := uiModel{clientType: Gdm}
	m.gdmModel.pendingEchoAuthModeID = authModeID

	// A new session must not inherit an echo from an earlier session.
	updated, _ := m.Update(sessionStartedForTest(t, "first-session"))
	m = convertTo[uiModel](updated)
	require.Empty(t, m.gdmModel.pendingEchoAuthModeID,
		"starting a session must clear a pending echo")

	// The first session arms the echo suppression for its own selection.
	updated, _ = m.Update(AuthModeSelected{ID: authModeID})
	m = convertTo[uiModel](updated)
	require.Equal(t, authModeID, m.gdmModel.pendingEchoAuthModeID)

	updated, _ = m.Update(SessionEnded{})
	m = convertTo[uiModel](updated)
	require.Empty(t, m.gdmModel.pendingEchoAuthModeID,
		"ending a session must clear a pending echo")

	// A same-ID selection in the next session is genuine and must be
	// forwarded, rather than mistaken for the previous session's echo.
	updated, _ = m.Update(sessionStartedForTest(t, "second-session"))
	m = convertTo[uiModel](updated)
	updated, cmd := m.Update(gdmPollResponse{
		pollResponse: []*gdm.EventData{gdm_test.AuthModeSelectedEvent(authModeID)},
	})
	m = convertTo[uiModel](updated)
	require.True(t, containsAuthModeSelected(collectMessages(cmd), authModeID),
		"a same-ID selection in a new session must not be suppressed")
}

func sessionStartedForTest(t *testing.T, sessionID string) SessionStarted {
	t.Helper()

	pubASN1, err := x509.MarshalPKIXPublicKey(&gdmTestPrivateKey.PublicKey)
	require.NoError(t, err)

	return SessionStarted{
		brokerID:      "test-broker",
		sessionID:     sessionID,
		encryptionKey: base64.StdEncoding.EncodeToString(pubASN1),
	}
}

type countingPAMClient struct {
	*pam_test.DummyClient

	selectAuthenticationModeCalls atomic.Int32
}

func (c *countingPAMClient) SelectAuthenticationMode(ctx context.Context,
	in *authd.SAMRequest, opts ...grpc.CallOption) (*authd.SAMResponse, error) {
	c.selectAuthenticationModeCalls.Add(1)
	return c.DummyClient.SelectAuthenticationMode(ctx, in, opts...)
}

func TestGdmAuthModeEchoDoesNotSelectAuthenticationModeTwice(t *testing.T) {
	t.Parallel()

	const authModeID = "device_auth_qr"

	client := &countingPAMClient{
		DummyClient: pam_test.NewDummyClient(nil,
			pam_test.WithIgnoreSessionIDChecks(),
			pam_test.WithUILayout(authModeID, "Device authentication", pam_test.QrCodeUILayout()),
		),
	}
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(*gdm.Data) (*gdm.Data, error) {
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{sessionID: "session"}
	m.authModeSelectionModel.availableAuthModes = []*authd.GAMResponse_AuthenticationMode{
		{Id: authModeID},
	}

	updated, cmd := m.Update(AuthModeSelected{ID: authModeID})
	m = convertTo[uiModel](updated)
	_ = collectMessages(cmd)
	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load(),
		"the initial auth mode selection should call the broker once")

	updated, cmd = m.Update(gdmPollResponse{
		pollResponse: []*gdm.EventData{gdm_test.AuthModeSelectedEvent(authModeID)},
	})
	m = convertTo[uiModel](updated)

	// Feed any selection generated by the poll response through the same
	// sub-model path as Bubble Tea. A duplicate selection would result in a
	// second SelectAuthenticationMode call here.
	for _, msg := range collectMessages(cmd) {
		selected, ok := msg.(authModeSelected)
		if !ok {
			continue
		}

		var selectionCmd tea.Cmd
		m.authModeSelectionModel, selectionCmd = m.authModeSelectionModel.Update(selected)
		for _, selectionMsg := range collectMessages(selectionCmd) {
			authMode, ok := selectionMsg.(AuthModeSelected)
			if !ok {
				continue
			}

			updated, layoutCmd := m.Update(authMode)
			m = convertTo[uiModel](updated)
			_ = collectMessages(layoutCmd)
		}
	}

	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load(),
		"GDM's echo must not select the auth mode again")
}

func TestGdmReselectionDuringAuthModesHandshake(t *testing.T) {
	t.Parallel()

	const modeID = "device_auth_qr"
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(*gdm.Data) (*gdm.Data, error) {
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))
	client := &countingPAMClient{
		DummyClient: pam_test.NewDummyClient(nil,
			pam_test.WithIgnoreSessionIDChecks(),
			pam_test.WithUILayout(modeID, "Device authentication", pam_test.QrCodeUILayout()),
		),
	}
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{sessionID: "session"}
	m.authModeSelectionModel.currentAuthModeSelectedID = modeID

	updated, cmd := m.Update(reselectAuthMode{})
	m = convertTo[uiModel](updated)
	msgs := collectMessages(cmd)
	require.Contains(t, msgs, AuthModeSelected{}, "a refresh of the current mode must be honored")

	updated, cmd = m.Update(AuthModeSelected{})
	m = convertTo[uiModel](updated)
	collectMessages(cmd)
	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load())

	updated, _ = m.Update(GetAuthenticationModesRequested{})
	m = convertTo[uiModel](updated)

	_, cmd = m.Update(reselectAuthMode{})
	require.Nil(t, cmd, "a stale refresh must not cancel authentication or queue a reselection")

	_, cmd = m.Update(AuthModeSelected{})
	require.Nil(t, cmd, "a previously queued reselection must not abort login")
}

func TestGdmChallengeProtocolEventsAreOrdered(t *testing.T) {
	t.Parallel()

	var protocolEvents []string
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			switch data.Type {
			case gdm.DataType_event:
				switch data.Event.Type {
				case gdm.EventType_uiLayoutReceived:
					protocolEvents = append(protocolEvents, "layout")
				case gdm.EventType_startAuthentication:
					protocolEvents = append(protocolEvents, "start")
				}
				return &gdm.Data{Type: gdm.DataType_eventAck}, nil

			case gdm.DataType_request:
				protocolEvents = append(protocolEvents, "stage")
				return &gdm.Data{
					Type: gdm.DataType_response,
					Response: &gdm.ResponseData{
						Type: data.Request.Type,
						Data: &gdm.ResponseData_Ack{},
					},
				}, nil
			}

			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))

	client := pam_test.NewDummyClient(nil,
		pam_test.WithIgnoreSessionIDChecks(),
		pam_test.WithUILayout(layouts.QrCode, "Device authentication", pam_test.QrCodeUILayout()),
	)
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{brokerID: "broker", sessionID: "session"}
	label := "Device authentication"

	updated, cmd := m.Update(UILayoutReceived{
		layout: &authd.UILayout{
			Type:  layouts.QrCode,
			Label: &label,
		},
	})
	m = convertTo[uiModel](updated)
	layoutCommands, ok := asCmdSlice(cmd())
	require.True(t, ok)
	require.Len(t, layoutCommands, 2)
	require.Nil(t, layoutCommands[0]())
	require.Equal(t, []string{"layout"}, protocolEvents)

	stageRequest, ok := layoutCommands[1]().(ChangeStage)
	require.True(t, ok)
	require.Equal(t, proto.Stage_challenge, stageRequest.Stage)

	updated, cmd = m.Update(stageRequest)
	m = convertTo[uiModel](updated)
	msgs := collectMessages(cmd)

	var stageChanged StageChanged
	for _, msg := range msgs {
		if msg, ok := msg.(StageChanged); ok {
			stageChanged = msg
			break
		}
	}
	require.Equal(t, proto.Stage_challenge, stageChanged.Stage)

	updated, cmd = m.Update(stageChanged)
	m = convertTo[uiModel](updated)
	stageCommands, ok := asCmdSlice(cmd())
	require.True(t, ok)
	require.Len(t, stageCommands, 2)
	require.Nil(t, stageCommands[0]())
	require.Equal(t, []string{"layout", "stage"}, protocolEvents)

	start, ok := stageCommands[1]().(startAuthentication)
	require.True(t, ok)
	updated, cmd = m.Update(start)
	m = convertTo[uiModel](updated)
	_ = collectMessages(cmd)

	require.Equal(t, []string{"layout", "stage", "start"}, protocolEvents)
}

func TestGdmModeSelectionWaitsForStageAcknowledgement(t *testing.T) {
	t.Parallel()

	const sessionID = "session"

	var protocolEvents []string
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			switch data.Type {
			case gdm.DataType_request:
				protocolEvents = append(protocolEvents, "stage")
				return &gdm.Data{
					Type: gdm.DataType_response,
					Response: &gdm.ResponseData{
						Type: data.Request.Type,
						Data: &gdm.ResponseData_Ack{},
					},
				}, nil
			case gdm.DataType_event:
				switch data.Event.Type {
				case gdm.EventType_authModesReceived:
					protocolEvents = append(protocolEvents, "modes")
				case gdm.EventType_authModeSelected:
					protocolEvents = append(protocolEvents, "selection")
				}
				return &gdm.Data{Type: gdm.DataType_eventAck}, nil
			}
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))

	client := pam_test.NewDummyClient(nil,
		pam_test.WithIgnoreSessionIDChecks(),
		pam_test.WithGetAuthenticationModesReturn([]*authd.GAMResponse_AuthenticationMode{
			{Id: "password", Label: "Password"},
		}, nil),
	)
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{brokerID: "broker", sessionID: sessionID}

	updated, cmd := m.Update(GetAuthenticationModesRequested{})
	m = convertTo[uiModel](updated)
	getModesMessages := collectMessages(cmd)
	require.Len(t, getModesMessages, 2)
	modesReceived, ok := getModesMessages[0].(authModesReceived)
	require.True(t, ok)
	require.Equal(t, sessionID, modesReceived.sessionID)
	require.NotZero(t, modesReceived.requestID)
	changeStage, ok := getModesMessages[1].(ChangeStage)
	require.True(t, ok)
	require.Equal(t, proto.Stage_authModeSelection, changeStage.Stage)
	require.Equal(t, sessionID, changeStage.authModesSessionID)
	require.Equal(t, modesReceived.requestID, changeStage.authModesRequestID)

	updated, cmd = m.Update(modesReceived)
	m = convertTo[uiModel](updated)
	require.Nil(t, cmd())
	require.Equal(t, []string{"modes"}, protocolEvents)
	require.Empty(t, m.authModeSelectionModel.availableAuthModes,
		"the auth mode list must not be selectable before GDM acknowledges the stage change")

	updated, cmd = m.Update(changeStage)
	m = convertTo[uiModel](updated)
	var stageReady gdmAuthModesStageReady
	foundStageReady := false
	for _, msg := range collectMessages(cmd) {
		updated, nextCmd := m.Update(msg)
		m = convertTo[uiModel](updated)
		for _, nextMsg := range collectMessages(nextCmd) {
			if ready, ok := nextMsg.(gdmAuthModesStageReady); ok {
				stageReady = ready
				foundStageReady = true
			}
		}
	}
	require.True(t, foundStageReady)
	require.Equal(t, modesReceived.requestID, stageReady.requestID)
	require.Equal(t, []string{"modes", "stage"}, protocolEvents)

	updated, cmd = m.Update(stageReady)
	m = convertTo[uiModel](updated)
	require.Nil(t, m.pendingAuthModes)
	require.Len(t, m.authModeSelectionModel.availableAuthModes, 1)

	var selectedMode authModeSelected
	foundSelectedMode := false
	for _, msg := range collectMessages(cmd) {
		if selected, ok := msg.(authModeSelected); ok {
			selectedMode = selected
			foundSelectedMode = true
		}
	}
	require.True(t, foundSelectedMode)
	require.Equal(t, []string{"modes", "stage"}, protocolEvents)

	updated, cmd = m.Update(selectedMode)
	m = convertTo[uiModel](updated)
	var authModeSelectedEvent AuthModeSelected
	foundAuthModeSelectedEvent := false
	for _, msg := range collectMessages(cmd) {
		if selected, ok := msg.(AuthModeSelected); ok {
			authModeSelectedEvent = selected
			foundAuthModeSelectedEvent = true
		}
	}
	require.True(t, foundAuthModeSelectedEvent)

	updated, cmd = m.Update(authModeSelectedEvent)
	m = convertTo[uiModel](updated)
	selectionCommands, ok := asCmdSlice(cmd())
	require.True(t, ok)
	require.Len(t, selectionCommands, 2)
	require.Nil(t, selectionCommands[0]())
	require.Equal(t, []string{"modes", "stage", "selection"}, protocolEvents)
}
