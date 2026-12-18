package adapter

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/canonical/authd/pam/internal/gdm"
	"github.com/canonical/authd/pam/internal/pam_test"
	"github.com/canonical/authd/pam/internal/proto"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"
)

func TestGdmModelStoppedCommandsDoNotSend(t *testing.T) {
	var calls atomic.Int32
	handler := gdm.DataConversationFunc(func(*gdm.Data) (*gdm.Data, error) {
		calls.Add(1)
		return nil, errors.New("unexpected GDM conversation")
	})
	mTx := pam_test.NewModuleTransactionDummy(handler)

	state := &gdmConversationState{}
	m := gdmModel{pamMTx: mTx, state: state}

	// Create the commands while the model is still running, then stop it
	// before they are executed. This is the Init-sequence race: Bubble Tea
	// runs the commands in a separate goroutine, so they may start after
	// stopConversations() has returned.
	requestCmd := m.requestUICapabilities()
	pollCmd := m.pollGdm()
	stageCmd := m.changeStage(proto.Stage_challenge, "", 0)
	modeStageCmd := m.changeStage(proto.Stage_authModeSelection, "session", 1)
	eventCmd := m.emitEvent(nil)

	state.stopAndWait()

	require.Nil(t, requestCmd())
	require.Nil(t, pollCmd())
	require.Nil(t, stageCmd())
	require.Nil(t, modeStageCmd())
	require.Nil(t, eventCmd())
	require.Zero(t, calls.Load(), "stopped model started a GDM conversation")
}

func TestGdmModelStopWaitsForInFlightConversation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var startedOnce sync.Once
		started := make(chan struct{})
		release := make(chan struct{})
		handler := gdm.DataConversationFunc(func(*gdm.Data) (*gdm.Data, error) {
			calls.Add(1)
			startedOnce.Do(func() { close(started) })
			<-release
			return nil, errors.New("conversation failed")
		})
		mTx := pam_test.NewModuleTransactionDummy(handler)

		state := &gdmConversationState{}
		m := gdmModel{pamMTx: mTx, state: state}

		requestCmd := m.requestUICapabilities()
		pollCmd := m.pollGdm()

		requestDone := make(chan tea.Msg, 1)
		go func() { requestDone <- requestCmd() }()

		<-started

		stopDone := make(chan struct{})
		go func() {
			m.stopConversations()
			close(stopDone)
		}()

		synctest.Wait()

		// Hold the conversation open beyond the former one-second timeout.
		time.Sleep(2 * time.Second)
		synctest.Wait()

		select {
		case <-stopDone:
			t.Fatal("stopConversations returned while a conversation was in flight")
		default:
		}

		// A command created before the stop must be rejected while the stop
		// is waiting for the in-flight conversation.
		require.Nil(t, pollCmd())
		require.Equal(t, int32(1), calls.Load())

		close(release)
		<-requestDone
		<-stopDone
		require.True(t, state.isStopped())
	})
}

func TestGdmModelStopWithoutSharedState(t *testing.T) {
	m := gdmModel{}
	require.False(t, m.isStopped())
	require.True(t, m.startConversation())
	m.endConversation()

	m.stopConversations()

	require.True(t, m.conversationsStopped)
	require.True(t, m.isStopped())
	require.False(t, m.startConversation())
}

func TestGdmModelStopSetsSharedState(t *testing.T) {
	state := &gdmConversationState{}
	m := gdmModel{state: state}

	m.stopConversations()

	require.True(t, state.isStopped())
	require.True(t, m.conversationsStopped)
}

func TestGdmModelStoppedUpdateDoesNothing(t *testing.T) {
	state := &gdmConversationState{}
	state.stopAndWait()
	m := gdmModel{state: state}

	updated, cmd := m.Update(gdmPollDone{})

	require.Nil(t, cmd)
	require.Equal(t, m, updated)
}
