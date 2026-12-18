package adapter

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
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
	"github.com/msteinert/pam/v2"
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

func authModePollTransaction(events *[]*gdm.EventData) pam.ModuleTransaction {
	return pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			switch data.Type {
			case gdm.DataType_poll:
				return &gdm.Data{Type: gdm.DataType_pollResponse, PollResponse: *events}, nil
			case gdm.DataType_request:
				return &gdm.Data{Type: gdm.DataType_response, Response: &gdm.ResponseData{
					Type: gdm.RequestType_changeStage, Data: &gdm.ResponseData_Ack{},
				}}, nil
			default:
				return &gdm.Data{Type: gdm.DataType_eventAck}, nil
			}
		},
	))
}

func TestGdmModelIgnoresAuthModeSelectedEcho(t *testing.T) {
	t.Parallel()

	// After we select an auth mode, GDM echoes the selection back as a poll
	// event. Acting on that echo would re-run SelectAuthenticationMode and, for
	// device auth, mint a second device code while the poll is still on the
	// first one (https://github.com/canonical/authd/issues/1121).
	events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, notify := m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Nil(t, notify())
	_, cmd := m.Update(m.pollGdm()())
	msgs := collectMessages(cmd)
	require.False(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"echo of the just-selected auth mode must not trigger a re-selection")
}

func TestGdmModelActsOnAuthModeChange(t *testing.T) {
	t.Parallel()

	// A genuine change to a different auth mode must still be acted on.
	events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("password")}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, notify := m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Nil(t, notify())
	_, cmd := m.Update(m.pollGdm()())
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
	events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, notify := m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Nil(t, notify())
	m, cmd := m.Update(m.pollGdm()())
	require.False(t, containsAuthModeSelected(collectMessages(cmd), "device_auth_qr"))
	_, cmd = m.Update(m.pollGdm()())
	msgs := collectMessages(cmd)
	require.True(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"a genuine re-selection of the same auth mode must be honored")
}

func TestGdmModelStageChangeHandlesPendingEcho(t *testing.T) {
	t.Parallel()

	// The normal transition to challenge must preserve a pending echo because
	// the asynchronous GDM poll may deliver it after the stage change.
	events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent("device_auth_qr")}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, notify := m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Nil(t, notify())
	m, stage := m.Update(StageChanged{Stage: proto.Stage_challenge})
	require.Nil(t, stage())
	m, cmd := m.Update(m.pollGdm()())
	msgs := collectMessages(cmd)
	require.False(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"a delayed echo after entering challenge must still be suppressed")
	// Entering authModeSelection permits a genuine same-mode re-selection, so
	// discard an echo that was not delivered before navigating back.
	m, notify = m.Update(AuthModeSelected{ID: "device_auth_qr"})
	require.Nil(t, notify())
	m, stage = m.Update(StageChanged{Stage: proto.Stage_authModeSelection})
	require.Nil(t, stage())
	_, cmd = m.Update(m.pollGdm()())
	msgs = collectMessages(cmd)
	require.True(t, containsAuthModeSelected(msgs, "device_auth_qr"),
		"re-selecting the same auth mode after a stage change must be honored")
}

func TestUIModelClearsPendingEchoAcrossSessions(t *testing.T) {
	t.Parallel()

	const authModeID = "device_auth_qr"

	for name, msg := range map[string]tea.Msg{
		"start": sessionStartedForTest(t, "next-session"),
		"end":   SessionEnded{},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent(authModeID)}
			m := newUIModelForClients(authModePollTransaction(&events), Gdm, authd.SessionMode_LOGIN, nil, nil, nil)
			gdmModel, notify := m.gdmModel.Update(AuthModeSelected{ID: authModeID})
			m.gdmModel = gdmModel
			require.Nil(t, notify())

			updated, _ := m.Update(msg)
			m = convertTo[uiModel](updated)
			_, cmd := m.Update(m.gdmModel.pollGdm()())
			require.True(t, containsAuthModeSelected(collectMessages(cmd), authModeID),
				"a same-ID selection after a session change must not be suppressed")
		})
	}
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

func TestGdmQueuedPollResponseDoesNotConsumeAuthModeEcho(t *testing.T) {
	t.Parallel()

	const authModeID = "device_auth_qr"

	client := &countingPAMClient{
		DummyClient: pam_test.NewDummyClient(nil,
			pam_test.WithIgnoreSessionIDChecks(),
			pam_test.WithUILayout(authModeID, "Device authentication", pam_test.QrCodeUILayout()),
		),
	}
	polledEvents := []*gdm.EventData{gdm_test.AuthModeSelectedEvent(authModeID)}
	m := newUIModelForClients(authModePollTransaction(&polledEvents), Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{sessionID: "session"}
	m.authModeSelectionModel.availableAuthModes = []*authd.GAMResponse_AuthenticationMode{
		{Id: authModeID},
	}

	poll := m.gdmModel.pollGdm()
	queuedResponse := poll()
	updated, cmd := m.Update(AuthModeSelected{ID: authModeID})
	m = convertTo[uiModel](updated)
	// Returning to mode selection must not make a pre-notification poll
	// current, even if its command runs after the dispatch.
	var stage tea.Cmd
	m.gdmModel, stage = m.gdmModel.Update(StageChanged{Stage: proto.Stage_authModeSelection})
	require.Nil(t, stage())
	preNotificationResponse := m.gdmModel.pollGdm()()
	_ = collectMessages(cmd)
	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load(),
		"the initial auth mode selection should call the broker once")

	updated, cmd = m.Update(queuedResponse)
	m = convertTo[uiModel](updated)
	for _, msg := range collectMessages(cmd) {
		if selected, ok := msg.(authModeSelected); ok {
			updated, cmd = m.Update(selected)
			m = convertTo[uiModel](updated)
			for _, forwarded := range collectMessages(cmd) {
				updated, cmd = m.Update(forwarded)
				m = convertTo[uiModel](updated)
				_ = collectMessages(cmd)
			}
		}
	}
	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load())
	_, cmd = m.Update(preNotificationResponse)
	require.False(t, containsAuthModeSelected(collectMessages(cmd), authModeID))

	// The same poll command can be queued before selection but run after
	// notification, and can return a queued selection along with the echo.
	polledEvents = append(polledEvents, gdm_test.AuthModeSelectedEvent(authModeID))
	_, cmd = m.Update(poll())
	require.False(t, containsAuthModeSelected(collectMessages(cmd), authModeID),
		"neither the queued selection nor its echo should select the mode again")
}

func TestGdmModelIgnoresOutOfOrderAuthModeEchoes(t *testing.T) {
	t.Parallel()

	const mode = "device_auth_qr"
	events := []*gdm.EventData{gdm_test.AuthModeSelectedEvent(mode)}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, earlier := m.Update(AuthModeSelected{ID: mode})
	m, later := m.Update(AuthModeSelected{ID: mode})

	for _, notify := range []tea.Cmd{later, earlier} {
		require.Nil(t, notify())
		_, cmd := m.Update(m.pollGdm()())
		require.False(t, containsAuthModeSelected(collectMessages(cmd), mode),
			"each notification can produce an echo, even when sent out of order")
	}
}

func TestGdmModelHonorsReselectionAfterStageChangeInSamePoll(t *testing.T) {
	t.Parallel()

	const mode = "device_auth_qr"
	events := []*gdm.EventData{
		gdm_test.AuthModeSelectedEvent(mode),
		gdm_test.ChangeStageEvent(proto.Stage_authModeSelection),
		gdm_test.AuthModeSelectedEvent(mode),
	}
	m := gdmModel{state: &gdmConversationState{}, pamMTx: authModePollTransaction(&events)}
	m, notify := m.Update(AuthModeSelected{ID: mode})
	require.Nil(t, notify())
	_, cmd := m.Update(m.pollGdm()())
	require.Equal(t, []tea.Msg{
		ChangeStage{Stage: proto.Stage_authModeSelection},
		authModeSelected{id: mode, fromGDM: true, selectionGeneration: 1},
		gdmPollDone{},
	}, collectMessages(cmd))
}

func TestGdmSelectionSupersededWhileWaitingForAcknowledgement(t *testing.T) {
	t.Parallel()

	const mode = "device_auth_qr"
	client := &countingPAMClient{
		DummyClient: pam_test.NewDummyClient(nil,
			pam_test.WithIgnoreSessionIDChecks(),
			pam_test.WithUILayout(mode, "Device authentication", pam_test.QrCodeUILayout()),
		),
	}
	waiting, acknowledge := make(chan struct{}), make(chan struct{})
	first := true
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			if first && data.Event.GetAuthModeSelected() != nil {
				first = false
				close(waiting)
				<-acknowledge
			}
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{sessionID: "session"}

	updated, fromGDM := m.Update(AuthModeSelected{ID: mode, fromGDM: true})
	m = convertTo[uiModel](updated)
	done := make(chan []tea.Msg, 1)
	go func() { done <- collectMessages(fromGDM) }()
	<-waiting
	_, local := m.Update(AuthModeSelected{ID: mode})
	close(acknowledge)

	require.Empty(t, <-done, "a superseded GDM selection must not request a layout")
	require.Len(t, collectMessages(local), 1)
	require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load())
}

func TestGdmRepeatedAuthModeChoiceInOnePoll(t *testing.T) {
	t.Parallel()

	const first, second = "device_auth_qr", "password"
	client := &countingPAMClient{
		DummyClient: pam_test.NewDummyClient(nil,
			pam_test.WithIgnoreSessionIDChecks(),
			pam_test.WithUILayout(first, "Device authentication", pam_test.QrCodeUILayout()),
			pam_test.WithUILayout(second, "Password", pam_test.QrCodeUILayout()),
		),
	}
	mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
		func(data *gdm.Data) (*gdm.Data, error) {
			return &gdm.Data{Type: gdm.DataType_eventAck}, nil
		},
	))
	m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
	m.currentSession = &sessionInfo{sessionID: "session"}
	m.authModeSelectionModel.availableAuthModes = []*authd.GAMResponse_AuthenticationMode{
		{Id: first}, {Id: second},
	}
	update := func(msg tea.Msg) []tea.Msg {
		updated, cmd := m.Update(msg)
		m = convertTo[uiModel](updated)
		return collectMessages(cmd)
	}

	msgs := update(gdmPollResponse{pollResponse: []*gdm.EventData{
		gdm_test.AuthModeSelectedEvent(first),
		gdm_test.AuthModeSelectedEvent(second),
		gdm_test.AuthModeSelectedEvent(first),
	}})
	for _, msg := range msgs {
		if selected, ok := msg.(authModeSelected); ok {
			for _, forwarded := range update(selected) {
				update(forwarded)
			}
		}
	}
	require.Equal(t, first, m.authModeSelectionModel.currentAuthModeSelectedID)
	require.Equal(t, int32(3), client.selectAuthenticationModeCalls.Load())
}

func TestGdmQueuedAuthModeSelection(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		queuedID    string
		newerChoice bool
	}{
		{queuedID: "device_auth_qr"},
		{queuedID: "device_auth_qr", newerChoice: true},
		{queuedID: "password"},
	} {
		for _, forwarded := range []bool{false, true} {
			for _, echoFirst := range []bool{false, true} {
				name := fmt.Sprintf("%s/newer_choice=%t/forwarded=%t/echo_first=%t", tc.queuedID, tc.newerChoice, forwarded, echoFirst)
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					client := &countingPAMClient{
						DummyClient: pam_test.NewDummyClient(nil,
							pam_test.WithIgnoreSessionIDChecks(),
							pam_test.WithUILayout("device_auth_qr", "Device authentication", pam_test.QrCodeUILayout()),
							pam_test.WithUILayout("password", "Password", pam_test.QrCodeUILayout()),
						),
					}
					var selectionsSent []string
					var polledID string
					mTx := pam_test.NewModuleTransactionDummy(gdm.DataConversationFunc(
						func(data *gdm.Data) (*gdm.Data, error) {
							if data.Type == gdm.DataType_poll {
								return &gdm.Data{
									Type:         gdm.DataType_pollResponse,
									PollResponse: []*gdm.EventData{gdm_test.AuthModeSelectedEvent(polledID)},
								}, nil
							}
							if data.Event != nil && data.Event.Type == gdm.EventType_authModeSelected {
								selectionsSent = append(selectionsSent, data.Event.GetAuthModeSelected().AuthModeId)
							}
							return &gdm.Data{Type: gdm.DataType_eventAck}, nil
						},
					))
					m := newUIModelForClients(mTx, Gdm, authd.SessionMode_LOGIN, client, nil, nil)
					m.currentSession = &sessionInfo{sessionID: "session"}
					m.authModeSelectionModel.availableAuthModes = []*authd.GAMResponse_AuthenticationMode{
						{Id: "device_auth_qr"}, {Id: "password"},
					}

					update := func(msg tea.Msg) []tea.Msg {
						updated, cmd := m.Update(msg)
						m = convertTo[uiModel](updated)
						return collectMessages(cmd)
					}
					poll := func(id string) []tea.Msg {
						polledID = id
						return update(m.gdmModel.pollGdm()())
					}
					selection := func(msgs []tea.Msg) tea.Msg {
						for _, msg := range msgs {
							switch msg.(type) {
							case authModeSelected, AuthModeSelected:
								return msg
							}
						}
						t.Fatal("missing selection message")
						return nil
					}
					dispatch := func(msg tea.Msg) {
						if _, ok := msg.(authModeSelected); ok {
							msg = selection(update(msg))
						}
						update(msg)
					}
					consumeEcho := func() {
						require.False(t, containsAuthModeSelected(poll("device_auth_qr"), "device_auth_qr"),
							"the actual echo must still be suppressed")
					}

					// A poll can queue either selection message before the local
					// selection reaches the broker.
					queued := selection(poll(tc.queuedID))
					if forwarded {
						queued = selection(update(queued))
					}
					update(AuthModeSelected{ID: "device_auth_qr"})
					require.Equal(t, int32(1), client.selectAuthenticationModeCalls.Load())
					if echoFirst {
						consumeEcho()
					}
					if tc.newerChoice {
						dispatch(selection(poll("password")))
					}
					dispatch(queued)

					wantCalls := int32(1)
					wantSelections := []string{"device_auth_qr"}
					if tc.newerChoice || tc.queuedID != "device_auth_qr" {
						wantCalls++
						wantSelections = append(wantSelections, "password")
					}
					require.Equal(t, wantCalls, client.selectAuthenticationModeCalls.Load(),
						"a queued duplicate must not request another layout")
					require.Equal(t, wantSelections, selectionsSent,
						"a queued duplicate must not be sent back to GDM")
					if !echoFirst {
						consumeEcho()
					}

					retryID := wantSelections[len(wantSelections)-1]
					update(AuthModeSelected{})
					require.Equal(t, wantCalls+1, client.selectAuthenticationModeCalls.Load(),
						"explicit reselection must still work")
					require.Equal(t, retryID, selectionsSent[len(selectionsSent)-1],
						"explicit reselection must retry the most recent dispatched mode")
					require.False(t, containsAuthModeSelected(poll(retryID), retryID), "the retry echo must be suppressed")

					dispatch(selection(poll(tc.queuedID)))
					require.Equal(t, wantCalls+2, client.selectAuthenticationModeCalls.Load(),
						"a later genuine selection of the same mode must still work")
				})
			}
		}
	}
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
