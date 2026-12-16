package adapter

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/canonical/authd/internal/brokers/auth"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/log"
	"github.com/canonical/authd/pam/internal/gdm"
	"github.com/canonical/authd/pam/internal/proto"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/msteinert/pam/v2"
)

const (
	gdmPollFrequency time.Duration = time.Millisecond * 16
)

// gdmConversationState is shared by all copies of a gdmModel. Bubble Tea
// commands run in separate goroutines and capture a copy of the model, so a
// bool field cannot be used to stop commands that have already been queued
// (for example the Init sequence's requestUICapabilities).
type gdmConversationState struct {
	mu      sync.Mutex
	stopped bool
	active  int

	// Serialize polls, local selection notifications and returns to mode
	// selection in wire order. Never hold mu while talking to GDM.
	selectionMu sync.Mutex

	selections               map[string]gdmAuthModeSelection
	selectionGeneration      uint64
	selectionResetGeneration uint64
}

type gdmAuthModeSelection struct {
	dispatched  uint64
	notified    uint64
	echoPending bool
}

func (s *gdmConversationState) dispatchAuthMode(id string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selectionGeneration++
	if s.selections == nil {
		s.selections = make(map[string]gdmAuthModeSelection)
	}
	selection := s.selections[id]
	selection.dispatched = s.selectionGeneration
	s.selections[id] = selection
	return selection.dispatched
}

func (s *gdmConversationState) authModeSelectionIsStale(id string, generation uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return generation < s.selections[id].dispatched
}

func (s *gdmConversationState) resetAuthModeSelections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selections = nil
	s.selectionResetGeneration = s.selectionGeneration
}

func (s *gdmConversationState) recordAuthModeNotification(id string, generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation <= s.selectionResetGeneration {
		return
	}
	selection := s.selections[id]
	selection.notified = max(selection.notified, generation)
	// Even an older notification sent out of order can generate a new echo.
	selection.echoPending = true
	s.selections[id] = selection
}

// clearAuthModeEchoes requires mu to be held.
func (s *gdmConversationState) clearAuthModeEchoes() {
	for id, selection := range s.selections {
		selection.echoPending = false
		s.selections[id] = selection
	}
}

func (s *gdmConversationState) filterPollSelections(events []*gdm.EventData) gdmPollResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	response := gdmPollResponse{pollResponse: events[:0]}
	var echoed []string
	for _, event := range events {
		if stage := event.GetStageChanged(); stage != nil && stage.Stage == proto.Stage_authModeSelection {
			s.clearAuthModeEchoes()
		}
		if selected := event.GetAuthModeSelected(); selected != nil {
			id := selected.AuthModeId
			selection := s.selections[id]
			switch {
			case selection.echoPending:
				// A queued duplicate and its echo look identical. Drop all
				// matches in this poll until a return to mode selection.
				echoed = append(echoed, id)
				continue
			case selection.notified < selection.dispatched:
				// This poll preceded the notification, even if a stage
				// change cleared the echo of an earlier notification.
				continue
			}
			if selection.notified != 0 {
				if response.selectionGenerations == nil {
					response.selectionGenerations = make(map[string]uint64)
				}
				response.selectionGenerations[id] = selection.notified
			}
		}
		response.pollResponse = append(response.pollResponse, event)
	}
	for _, id := range echoed {
		selection := s.selections[id]
		selection.echoPending = false
		s.selections[id] = selection
	}
	return response
}

func (s *gdmConversationState) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// tryStart registers a new conversation unless the model has stopped. The
// stopped check and the active count are updated under the same lock, so a
// stop cannot slip between them.
func (s *gdmConversationState) tryStart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return false
	}
	s.active++
	return true
}

func (s *gdmConversationState) done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
}

func (s *gdmConversationState) stopAndWait() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()

	// Returning while a conversation is still running makes the next PAM
	// module re-enter the GDM conversation, which GDM does not expect and
	// which aborts the session worker. Do not use a short timeout here: a
	// slow but healthy shell can take longer than a second to answer. GDM
	// sets the worker's D-Bus proxy timeout to G_MAXINT, so a shell that
	// never answers will block the PAM module for a very long time; that is
	// preferable to aborting the user's session, and the healthy-shell
	// assumption is explicit.
	waitStart := time.Now()
	for {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active == 0 {
			return
		}
		if time.Since(waitStart) > 5*time.Second {
			log.Warning(context.TODO(), "Still waiting for GDM conversations to finish")
			waitStart = time.Now()
		}
		time.Sleep(gdmPollFrequency + 1)
	}
}

type gdmModel struct {
	pamMTx pam.ModuleTransaction
	state  *gdmConversationState

	waitingAuth bool

	// Given the bubbletea async nature we may end up receiving and forwarding
	// events after we've got a PamReturnValue and even after the PAM module
	// has returned to libpam caller (since go goroutines can still be alive).
	// However, after the quit point we should really not interact anymore with
	// GDM or we'll make it crash (as it doesn't expect any conversation
	// happening at that point).
	// So we use this as a control point, once we've set this to true, no
	// further conversation with GDM should happen.
	conversationsStopped  bool
	stoppingConversations bool
}

type gdmPollResponse struct {
	pollResponse         []*gdm.EventData
	selectionGenerations map[string]uint64
}

type gdmPollDone struct{}

type gdmStopConversations struct{}

// Init initializes the main model orchestrator.
func (m gdmModel) Init() tea.Cmd {
	return tea.Sequence(m.protoHello(),
		m.requestUICapabilities(),
		m.pollGdm())
}

func (m gdmModel) protoHello() tea.Cmd {
	reply, err := gdm.SendData(m.pamMTx, &gdm.Data{Type: gdm.DataType_hello})
	if err != nil {
		return sendEvent(pamError{
			status: pam.ErrCredUnavail,
			msg:    fmt.Sprintf("GDM initialization failed: %v", err),
		})
	}
	if reply.Type != gdm.DataType_hello || reply.Hello == nil ||
		reply.Hello.Version != gdm.ProtoVersion {
		version := -1
		if reply.Hello != nil {
			version = int(reply.Hello.Version)
		}
		return sendEvent(pamError{
			status: pam.ErrCredUnavail,
			msg: fmt.Sprintf("GDM protocol initialization failed, type %s, version %d",
				reply.Type, version),
		})
	}
	log.Debugf(context.TODO(), "Gdm Reply is %v", reply)
	return nil
}

func (m gdmModel) requestUICapabilities() tea.Cmd {
	return func() tea.Msg {
		if !m.startConversation() {
			log.Debug(context.TODO(),
				"GdmModel: not requesting UI capabilities, conversations are stopped")
			return nil
		}
		defer m.endConversation()

		res, err := gdm.SendRequestTyped[*gdm.ResponseData_UiLayoutCapabilities](m.pamMTx,
			&gdm.RequestData_UiLayoutCapabilities{})
		if err != nil {
			return pamError{
				status: pam.ErrSystem,
				msg:    fmt.Sprintf("Sending GDM UI capabilities Request failed: %v", err),
			}
		}
		if res == nil {
			return supportedUILayoutsReceived{}
		}
		return supportedUILayoutsReceived{res.UiLayoutCapabilities.SupportedUiLayouts}
	}
}

func (m gdmModel) pollGdm() tea.Cmd {
	if m.isStopped() {
		return nil
	}

	return func() tea.Msg {
		if m.state != nil {
			m.state.selectionMu.Lock()
			defer m.state.selectionMu.Unlock()
		}
		if !m.startConversation() {
			log.Debug(context.TODO(), "GdmModel: not polling GDM, conversations are stopped")
			return nil
		}
		defer m.endConversation()

		gdmPollResults, err := gdm.SendPoll(m.pamMTx)
		if err != nil {
			return pamError{
				status: pam.ErrSystem,
				msg:    fmt.Sprintf("Sending GDM poll failed: %v", err),
			}
		}
		if m.state != nil {
			return m.state.filterPollSelections(gdmPollResults)
		}
		return gdmPollResponse{pollResponse: gdmPollResults}
	}
}

func (m gdmModel) handlePollResponse(response gdmPollResponse) (gdmModel, tea.Cmd) {
	if log.IsLevelEnabled(log.DebugLevel) {
		for _, result := range response.pollResponse {
			log.Debugf(context.TODO(), "GDM poll response: %v", result.SafeString())
		}
	}

	var commands []tea.Cmd

	for _, result := range response.pollResponse {
		switch res := result.Data.(type) {
		case *gdm.EventData_UserSelected:
			commands = append(commands, sendUserSelected(res.UserSelected.UserId))

		case *gdm.EventData_BrokerSelected:
			if res.BrokerSelected == nil {
				return m, sendEvent(pamError{status: pam.ErrSystem,
					msg: "missing broker selected",
				})
			}
			commands = append(commands, sendEvent(brokerSelected{
				brokerID: res.BrokerSelected.BrokerId,
			}))

		case *gdm.EventData_AuthModeSelected:
			if res.AuthModeSelected == nil {
				return m, sendEvent(pamError{
					status: pam.ErrSystem, msg: "missing auth mode id",
				})
			}
			id := res.AuthModeSelected.AuthModeId
			commands = append(commands, selectGdmAuthMode(id, response.selectionGenerations[id]))

		case *gdm.EventData_IsAuthenticatedRequested:
			if !m.waitingAuth {
				log.Warningf(context.TODO(), "unexpected authentication received: %#v", res.IsAuthenticatedRequested)
				break
			}
			m.waitingAuth = false
			if res.IsAuthenticatedRequested == nil || res.IsAuthenticatedRequested.AuthenticationData == nil {
				return m, sendEvent(pamError{
					status: pam.ErrSystem, msg: "missing auth requested",
				})
			}

			authItem := res.IsAuthenticatedRequested.AuthenticationData.Item

			// TODO: Drop this when we don't care supporting anymore old gnome-shell versions
			if ch, ok := authItem.(*authd.IARequest_AuthenticationData_Challenge); ok && ch != nil {
				authItem = &authd.IARequest_AuthenticationData_Secret{
					Secret: ch.Challenge,
				}
			}
			commands = append(commands, sendEvent(isAuthenticatedRequested{authItem}))

		case *gdm.EventData_ReselectAuthMode:
			commands = append(commands, sendEvent(reselectAuthMode{}))

		case *gdm.EventData_IsAuthenticatedCancelled:
			commands = append(commands, sendEvent(isAuthenticatedCancelled{}))

		case *gdm.EventData_StageChanged:
			if res.StageChanged == nil {
				return m, sendEvent(pamError{
					status: pam.ErrSystem, msg: "missing stage changed",
				})
			}
			log.Infof(context.TODO(), "GDM Stage changed to %s", res.StageChanged.Stage)
			commands = append(commands, sendEvent(ChangeStage{res.StageChanged.Stage}))
		}
	}

	commands = append(commands, sendEvent(gdmPollDone{}))
	return m, tea.Sequence(commands...)
}

func (m gdmModel) isStopped() bool {
	if m.state != nil {
		return m.state.isStopped()
	}
	return m.conversationsStopped
}

func (m gdmModel) startConversation() bool {
	if m.state == nil {
		return !m.conversationsStopped
	}
	return m.state.tryStart()
}

func (m gdmModel) endConversation() {
	if m.state != nil {
		m.state.done()
	}
}

func (m gdmModel) emitEvent(event gdm.Event) tea.Cmd {
	return func() tea.Msg {
		return m.emitEventSync(event)
	}
}

func (m gdmModel) emitEventSync(event gdm.Event) tea.Msg {
	if !m.startConversation() {
		return nil
	}
	defer m.endConversation()

	err := gdm.EmitEvent(m.pamMTx, event)
	log.Debug(context.TODO(), "EventSend", event, "result", err)
	if err != nil {
		return pamError{
			status: pam.ErrSystem,
			msg:    fmt.Sprintf("Sending GDM event failed: %v", err),
		}
	}
	return nil
}

func (m gdmModel) Update(msg tea.Msg) (gdmModel, tea.Cmd) {
	if m.isStopped() {
		return m, nil
	}

	switch msg := msg.(type) {
	case gdmPollResponse:
		return m.handlePollResponse(msg)

	case gdmPollDone:
		return m, tea.Sequence(
			tea.Tick(gdmPollFrequency, func(time.Time) tea.Msg { return nil }),
			m.pollGdm())

	case StageChanged:
		return m, m.changeStage(msg.Stage)

	case userSelected:
		return m, m.emitEvent(&gdm.EventData_UserSelected{
			UserSelected: &gdm.Events_UserSelected{UserId: msg.username},
		})

	case brokersListReceived:
		return m, m.emitEvent(&gdm.EventData_BrokersReceived{
			BrokersReceived: &gdm.Events_BrokersReceived{BrokersInfos: msg.brokers},
		})

	case brokerBoundToUser:
		return m, m.emitEvent(&gdm.EventData_BrokerSelected{
			BrokerSelected: &gdm.Events_BrokerSelected{BrokerId: msg.brokerID},
		})

	case brokerSelected:
		return m, m.emitEvent(&gdm.EventData_BrokerSelected{
			BrokerSelected: &gdm.Events_BrokerSelected{BrokerId: msg.brokerID},
		})

	case authModesReceived:
		return m, m.emitEvent(&gdm.EventData_AuthModesReceived{
			AuthModesReceived: &gdm.Events_AuthModesReceived{AuthModes: msg.authModes},
		})

	case AuthModeSelected:
		event := &gdm.EventData_AuthModeSelected{
			AuthModeSelected: &gdm.Events_AuthModeSelected{AuthModeId: msg.ID},
		}
		if msg.fromGDM || m.state == nil {
			return m, m.emitEvent(event)
		}
		generation := m.state.dispatchAuthMode(msg.ID)
		return m, func() tea.Msg {
			m.state.selectionMu.Lock()
			defer m.state.selectionMu.Unlock()
			result := m.emitEventSync(event)
			if result == nil {
				m.state.recordAuthModeNotification(msg.ID, generation)
			}
			return result
		}

	case UILayoutReceived:
		return m, sendEvent(m.emitEventSync(&gdm.EventData_UiLayoutReceived{
			UiLayoutReceived: &gdm.Events_UiLayoutReceived{UiLayout: msg.layout},
		}))

	case startAuthentication:
		m.waitingAuth = true
		return m, m.emitEvent(&gdm.EventData_StartAuthentication{
			StartAuthentication: &gdm.Events_StartAuthentication{},
		})

	case stopAuthentication:
		m.waitingAuth = false

	case isAuthenticatedResultReceived:
		access := msg.access
		reply, err := parseAuthMessage(access, msg.msg)
		if err != nil {
			return m, sendEvent(pamError{status: pam.ErrSystem, msg: err.Error()})
		}

		event := &gdm.EventData_AuthEvent{
			AuthEvent: &gdm.Events_AuthEvent{Response: &authd.IAResponse{
				Access: access,
				Msg:    reply.message,
			}},
		}

		switch access {
		case auth.Granted:
		case auth.Denied:
			if reply.errorCode != auth.DenialCodePermissionDenied {
				// Let GDM's normal PAM failure path handle generic denials.
				return m, nil
			}
			if event.AuthEvent.Response.Msg == "" {
				event.AuthEvent.Response.Msg = defaultAuthDeniedMessage
			}
			// Send the reason before the PAM failure ends the conversation,
			// without replacing the authentication model's PAM_AUTH_ERR if
			// event delivery fails.
			err := gdm.EmitEvent(m.pamMTx, event)
			log.Debug(context.TODO(), "EventSend", event, "result", err)
			if err != nil {
				log.Warningf(context.TODO(), "Sending GDM denial event failed: %v", err)
			}
			return m, nil
		case auth.DeniedMaxTries:
			// GNOME Shell does not handle denied-max-tries. Send the supported
			// denied result so it completes the authentication.
			event.AuthEvent.Response.Access = auth.Denied
			if event.AuthEvent.Response.Msg == "" {
				event.AuthEvent.Response.Msg = "Maximum number of tries exceeded"
			}
			return m, sendEvent(m.emitEventSync(event))
		case auth.Cancelled:
		case auth.Retry:
		case auth.Next:
		default:
			errMsg := fmt.Sprintf("Access %q is not valid", access)
			event.AuthEvent.Response.Access = auth.Denied
			event.AuthEvent.Response.Msg = errMsg
			return m, sendEvent(m.emitEventSync(event))
		}

		return m, m.emitEvent(event)

	case gdmStopConversations:
		m.stopConversations()
		return m, nil
	}

	return m, nil
}

func (m gdmModel) changeStage(s proto.Stage) tea.Cmd {
	return func() tea.Msg {
		returningToModes := s == proto.Stage_authModeSelection && m.state != nil
		if returningToModes {
			m.state.selectionMu.Lock()
			defer m.state.selectionMu.Unlock()
		}
		if !m.startConversation() {
			return nil
		}
		defer m.endConversation()

		_, err := gdm.SendRequest(m.pamMTx, &gdm.RequestData_ChangeStage{
			ChangeStage: &gdm.Requests_ChangeStage{Stage: s},
		})
		if err != nil {
			return pamError{
				status: pam.ErrSystem,
				msg:    fmt.Sprintf("Changing GDM stage failed: %v", err),
			}
		}
		if returningToModes {
			m.state.mu.Lock()
			m.state.clearAuthModeEchoes()
			m.state.mu.Unlock()
		}
		log.Debugf(context.TODO(), "Gdm stage change to %v sent", s)
		return nil
	}
}

func (m *gdmModel) stopConversations() {
	if m.stoppingConversations {
		return
	}
	m.stoppingConversations = true

	// Mark the model as stopped and wait for in-flight conversations before
	// returning. The state's tryStart() check and active count share a lock,
	// so a command cannot start a new conversation between the stop and the
	// wait. Returning while one is still running makes the next PAM module
	// re-enter the GDM conversation, which GDM does not expect and which
	// aborts the session worker.
	if m.state != nil {
		m.state.stopAndWait()
	} else {
		// Tests may construct a gdmModel without a shared state; fall back
		// to the package-level conversation count.
		waitStart := time.Now()
		for gdm.ConversationInProgress() {
			if time.Since(waitStart) > 5*time.Second {
				log.Warning(context.TODO(), "Still waiting for GDM conversations to finish")
				waitStart = time.Now()
			}
			time.Sleep(gdmPollFrequency + 1)
		}
	}

	m.conversationsStopped = true
}
