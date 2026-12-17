// Package pam implements the pam grpc service protocol to the daemon.
package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canonical/authd/internal/brokers"
	"github.com/canonical/authd/internal/brokers/auth"
	"github.com/canonical/authd/internal/brokers/layouts"
	"github.com/canonical/authd/internal/decorate"
	"github.com/canonical/authd/internal/proto/authd"
	"github.com/canonical/authd/internal/services/permissions"
	"github.com/canonical/authd/internal/sshservice"
	"github.com/canonical/authd/internal/users"
	"github.com/canonical/authd/internal/users/tempentries"
	"github.com/canonical/authd/internal/users/types"
	"github.com/canonical/authd/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

var _ authd.PAMServer = Service{}

// pamDDirs are the directories containing PAM service configuration files.
var pamDDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

// pamDefaultService is the service whose configuration PAM uses when a
// service has no configuration of its own.
const pamDefaultService = "other"

// ConfigDirs returns the directories containing PAM service configuration files.
func ConfigDirs() []string {
	return slices.Clone(pamDDirs)
}

// authFailMaxTracked is the maximum number of distinct (service, username) pairs tracked
// simultaneously to bound memory usage.
var authFailMaxTracked = 10000

// lookupUserByName resolves a name through all NSS sources. It is a variable
// so that tests can simulate other NSS sources.
var lookupUserByName = user.Lookup

// BruteForceMitigationConfig holds brute-force mitigation parameters for one PAM service context.
type BruteForceMitigationConfig struct {
	// AuthFailDelayThreshold is the number of consecutive authentication failures before
	// a delay is imposed on subsequent attempts, to mitigate brute-force attacks.
	AuthFailDelayThreshold int `mapstructure:"auth_fail_delay_threshold" yaml:"auth_fail_delay_threshold"`
	// AuthFailDelay is the delay imposed after AuthFailDelayThreshold consecutive failures.
	AuthFailDelay time.Duration `mapstructure:"auth_fail_delay" yaml:"auth_fail_delay"`
	// AuthFailResetWindow is the duration after the last failure before the failure count
	// is automatically reset, to avoid penalizing users indefinitely.
	AuthFailResetWindow time.Duration `mapstructure:"auth_fail_reset_window" yaml:"auth_fail_reset_window"`
}

// BruteForceOverride holds optional per-service overrides for BruteForceMitigationConfig.
// A nil pointer means "not set" and falls back to the default value.
type BruteForceOverride struct {
	AuthFailDelayThreshold *int           `mapstructure:"auth_fail_delay_threshold" yaml:"auth_fail_delay_threshold,omitempty"`
	AuthFailDelay          *time.Duration `mapstructure:"auth_fail_delay" yaml:"auth_fail_delay,omitempty"`
	AuthFailResetWindow    *time.Duration `mapstructure:"auth_fail_reset_window" yaml:"auth_fail_reset_window,omitempty"`
}

// Config holds the configurable parameters for the PAM service.
// The BruteForceMitigationConfig fields are the defaults applied to all PAM services;
// per-service overrides can be specified in the Services map.
type Config struct {
	BruteForceMitigationConfig `mapstructure:",squash" yaml:",inline"`
	Services                   map[string]BruteForceOverride `mapstructure:"services" yaml:"services,omitempty"`
}

// DefaultConfig is the default configuration for the PAM service.
var DefaultConfig = Config{
	BruteForceMitigationConfig: BruteForceMitigationConfig{
		AuthFailDelayThreshold: 3,
		AuthFailDelay:          2 * time.Second,
		AuthFailResetWindow:    15 * time.Minute,
	},
	Services: map[string]BruteForceOverride{
		// SSH is a common brute-force target; use a longer delay by default.
		"sshd": {AuthFailDelay: durPtr(5 * time.Second)},
	},
}

// ForService returns the BruteForceMitigationConfig for the given PAM service name,
// merging the default config with any service-specific override.
func (c Config) ForService(name string) BruteForceMitigationConfig {
	override, ok := c.Services[name]
	if !ok {
		return c.BruteForceMitigationConfig
	}

	result := c.BruteForceMitigationConfig
	if override.AuthFailDelayThreshold != nil {
		result.AuthFailDelayThreshold = *override.AuthFailDelayThreshold
	}
	if override.AuthFailDelay != nil {
		result.AuthFailDelay = *override.AuthFailDelay
	}
	if override.AuthFailResetWindow != nil {
		result.AuthFailResetWindow = *override.AuthFailResetWindow
	}
	return result
}

// WarnOnUnknownServices logs a warning for each service name in cfg.Services that
// does not have a corresponding PAM configuration file in pamDDirs.
// We don't treat this as an error to avoid authd failing to start when a PAM service
// is removed from the system but still present in the config file.
func (c Config) WarnOnUnknownServices(ctx context.Context, pamDDirs []string) {
	for name := range c.Services {
		if !hasPAMServiceFile(pamDDirs, name) {
			log.Warningf(ctx, "PAM service %q configured in authd but not found in %s", name, strings.Join(pamDDirs, " or "))
		}
	}
}

// durPtr returns a pointer to the given duration value.
func durPtr(d time.Duration) *time.Duration { return &d }

// authFailEntry holds the failure count and the time of the most recent failure for one user.
type authFailEntry struct {
	count    int
	lastFail time.Time
}

// authFailKey is the composite key used to track failures per (service, user) pair
// so that each service's brute-force policy is enforced independently.
type authFailKey struct {
	serviceName string
	username    string
}

// authFailTracker counts consecutive per-user authentication failures and imposes
// a delay once the threshold is reached.
type authFailTracker struct {
	mu      sync.Mutex
	entries map[authFailKey]*authFailEntry
}

func newAuthFailTracker() *authFailTracker {
	return &authFailTracker{
		entries: make(map[authFailKey]*authFailEntry),
	}
}

// recordFailure increments the failure count for the (serviceName, username) pair
// and returns the new count.
// If the previous failure is older than resetWindow the counter is reset first.
// A resetWindow of 0 keeps failures accumulated indefinitely (no inactivity reset).
// When the tracker is at capacity the entry is not stored, but math.MaxInt is
// returned so that the delay is still applied (fail-secure).
func (t *authFailTracker) recordFailure(serviceName, username string, resetWindow time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := authFailKey{serviceName: serviceName, username: username}
	e, ok := t.entries[key]
	if ok && resetWindow > 0 && time.Since(e.lastFail) >= resetWindow {
		// Stale entry: treat as fresh start.
		ok = false
	}
	if !ok {
		if len(t.entries) >= authFailMaxTracked {
			// At capacity: return a count that always exceeds the threshold so
			// the delay is applied.  This prevents a fill attack (flooding the
			// tracker with bogus usernames) from disabling brute-force protection
			// for the real target.
			return math.MaxInt
		}
		e = &authFailEntry{}
		t.entries[key] = e
	}
	e.count++
	e.lastFail = time.Now()
	return e.count
}

// recordSuccess resets the failure count for the (serviceName, username) pair.
func (t *authFailTracker) recordSuccess(serviceName, username string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, authFailKey{serviceName: serviceName, username: username})
}

// Service is the implementation of the PAM module service.
type Service struct {
	userManager       *users.Manager
	brokerManager     *brokers.Manager
	permissionManager *permissions.Manager
	failedAuths       *authFailTracker
	authFailConfig    Config

	authd.UnimplementedPAMServer
}

// NewService returns a new PAM GRPC service.
func NewService(ctx context.Context, userManager *users.Manager, brokerManager *brokers.Manager, permissionManager *permissions.Manager, cfg Config) Service {
	log.Debug(ctx, "Building new gRPC PAM service")

	return Service{
		userManager:       userManager,
		brokerManager:     brokerManager,
		permissionManager: permissionManager,
		failedAuths:       newAuthFailTracker(),
		authFailConfig:    cfg,
	}
}

// AvailableBrokers returns the list of all brokers with their details.
func (s Service) AvailableBrokers(ctx context.Context, _ *authd.Empty) (*authd.ABResponse, error) {
	var r authd.ABResponse

	for _, b := range s.brokerManager.AvailableBrokers() {
		r.BrokersInfos = append(r.BrokersInfos, &authd.ABResponse_BrokerInfo{
			Id:        b.ID,
			Name:      b.Name,
			BrandIcon: &b.BrandIconPath,
		})
	}

	return &r, nil
}

// GetBroker returns the previous broker set for a given user, if any.
// If the user is not in our database, it checks whether the user exists on the system and returns "local".
func (s Service) GetBroker(ctx context.Context, req *authd.GBRequest) (*authd.GBResponse, error) {
	loginName := req.GetUsername()
	username := strings.ToLower(loginName)

	identity, err := s.loginIdentityForRequest(ctx, loginName, username)
	if status.Code(err) == codes.PermissionDenied {
		return nil, err
	}
	if err != nil && !errors.Is(err, users.NoDataFoundError{}) {
		log.Infof(ctx, "GetBroker: Could not resolve user %q: %v", username, err)
		return &authd.GBResponse{}, nil
	}

	brokerID := ""
	if err == nil {
		if rejectForeignNSSAccount(loginName, identity.Name, identity.UID) != nil ||
			(username != loginName && rejectForeignNSSAccount(username, identity.Name, identity.UID) != nil) {
			return &authd.GBResponse{Broker: brokers.LocalBrokerName}, nil
		}
		username = identity.Name
		brokerID = identity.BrokerID
	} else {
		// FIXME: this part will not be here in the v2 API version, as we won’t have GetBroker and handle
		// autoselection silently in authd.
		// User not in database, if there is only the local broker available, return this one without saving it.
		if len(s.brokerManager.AvailableBrokers()) == 1 {
			log.Debugf(ctx, "GetBroker: User %q not found in database and only local broker available, selecting local broker", req.GetUsername())
			return &authd.GBResponse{Broker: brokers.LocalBrokerName}, nil
		}

		// User not accessible through NSS, first time login or no valid user. Anyway, no broker selected.
		// NSS sources may be case-sensitive. Try the requested name, then the
		// lowercase form authd uses.
		_, lookupErr := lookupUserByName(loginName)
		if lookupErr != nil && username != loginName {
			_, lookupErr = lookupUserByName(username)
		}
		if lookupErr != nil {
			log.Debugf(ctx, "GetBroker: User %q not found", username)
			return &authd.GBResponse{}, nil
		}

		// We could resolve the user through NSS, which means then that another non authd service
		// (passwd, winbind, sss…) is handling that user.
		brokerID = brokers.LocalBrokerName
	}

	// No error but the brokerID is empty (broker in database but default broker not stored yet due no successful login)
	if brokerID == "" {
		log.Infof(ctx, "GetBroker: No broker set for user %q, letting the user select a new one", username)
		return &authd.GBResponse{}, nil
	}

	// Check if the broker still exists. Its config file might have been removed from the config directory after the
	// user logged in the last time, in which case we let the user select a new broker.
	if !s.brokerManager.BrokerExists(brokerID) {
		log.Warningf(ctx, "GetBroker: Broker %q set for user %q does not exist, letting the user select a new one", brokerID, req.GetUsername())
		return &authd.GBResponse{}, nil
	}

	return &authd.GBResponse{
		Broker: brokerID,
	}, nil
}

// SelectBroker starts a new session and selects the requested broker for the user.
func (s Service) SelectBroker(ctx context.Context, req *authd.SBRequest) (resp *authd.SBResponse, err error) {
	loginName := req.GetUsername()
	username := strings.ToLower(loginName)
	providerUsername := username
	brokerID := req.GetBrokerId()
	lang := req.GetLang()

	if username == "" {
		log.Errorf(ctx, "SelectBroker: No user name provided")
		return nil, status.Error(codes.InvalidArgument, "no user name provided")
	}
	identity, identityErr := s.loginIdentityForRequest(ctx, loginName, username)
	if status.Code(identityErr) == codes.PermissionDenied {
		return nil, identityErr
	}
	if brokerID == "" {
		log.Errorf(ctx, "SelectBroker: No broker selected")
		return nil, status.Error(codes.InvalidArgument, "no broker selected")
	}
	if lang == "" {
		lang = "C"
	}

	var mode string
	switch req.GetMode() {
	case authd.SessionMode_LOGIN:
		mode = auth.SessionModeLogin
	case authd.SessionMode_CHANGE_PASSWORD:
		mode = auth.SessionModeChangePassword
	default:
		log.Errorf(ctx, "SelectBroker: Invalid session mode %q", req.GetMode())
		return nil, status.Error(codes.InvalidArgument, "invalid session mode")
	}

	// Look up the user's stored broker and stable provider identifier. If the
	// user is already bound to a different broker, reject early before opening
	// a session that would inevitably fail after authentication completes.
	if identityErr != nil && !errors.Is(identityErr, users.NoDataFoundError{}) {
		log.Errorf(ctx, "SelectBroker: Could not resolve user %q: %v", username, identityErr)
		return nil, status.Errorf(codes.FailedPrecondition, "could not resolve login name %q: %v", username, identityErr)
	}
	storedBrokerID, userProviderID, unixUsername := "", "", ""
	if identityErr == nil {
		if err := checkNSSLoginNames(loginName, identity.Name, identity.UID); err != nil {
			log.Errorf(ctx, "SelectBroker: %v", err)
			return nil, err
		}

		username = identity.Name
		providerUsername = identity.ProviderUsername
		if providerUsername == "" {
			providerUsername = identity.Name
		}
		storedBrokerID = identity.BrokerID
		userProviderID = identity.ProviderID
		unixUsername = identity.Name
	} else if brokerID != brokers.LocalBrokerName && s.userManager.ShortUsernameAllowed() && !strings.Contains(username, "@") {
		// A name not yet known to authd may still belong to a local account.
		_, lookupErr := lookupUserByName(loginName)
		var unknown user.UnknownUserError
		if errors.As(lookupErr, &unknown) && loginName != username {
			_, lookupErr = lookupUserByName(username)
		}
		if errors.As(lookupErr, &unknown) {
			return nil, status.Errorf(codes.NotFound,
				"unknown user %q: log in with the full username, including the domain", username)
		}
		if lookupErr != nil {
			log.Errorf(ctx, "SelectBroker: Could not check name %q in NSS: %v", loginName, lookupErr)
			return nil, status.Errorf(codes.FailedPrecondition, "could not check name %q in NSS", loginName)
		}
	}
	if storedBrokerID != "" && storedBrokerID != brokerID {
		log.Errorf(ctx, "SelectBroker: User %q is bound to broker %q and cannot authenticate with broker %q", username, storedBrokerID, brokerID)
		return nil, status.Errorf(codes.PermissionDenied, "user %q is already bound to broker %q and cannot authenticate with broker %q", username, storedBrokerID, brokerID)
	}
	// If the requested broker doesn't match the stored one, the provider ID
	// from the stored broker is not applicable.
	if storedBrokerID != brokerID {
		userProviderID = ""
	}

	// Create a session and Memorize selected broker for it.
	connectionID, ok := permissions.ConnectionID(ctx)
	if !ok {
		log.Errorf(ctx, "SelectBroker: Could not identify the client connection")
		return nil, status.Error(codes.Internal, "impossible to identify the client connection")
	}
	sessionID, encryptionKey, err := s.brokerManager.NewSession(
		brokerID, loginName, providerUsername, unixUsername, lang, mode, userProviderID, pamServiceName(req.GetServiceName()), connectionID)
	if err != nil {
		log.Errorf(ctx, "SelectBroker: Could not create session for user %q with broker %q: %v", username, brokerID, err)
		return nil, err
	}

	// The client may have gone away while the session was being created, in
	// which case the connection closure has already been notified and will not
	// clean up this session, so abandon it ourselves.
	if ctx.Err() != nil {
		s.brokerManager.AbandonSession(sessionID)
		return nil, status.FromContextError(ctx.Err()).Err()
	}

	return &authd.SBResponse{
		SessionId:     sessionID,
		EncryptionKey: encryptionKey,
	}, nil
}

// GetAuthenticationModes fetches a list of authentication modes supported by the broker depending on the session information.
func (s Service) GetAuthenticationModes(ctx context.Context, req *authd.GAMRequest) (resp *authd.GAMResponse, err error) {
	defer decorate.OnError(&err, "could not get authentication modes")

	sessionID := req.GetSessionId()
	if sessionID == "" {
		log.Errorf(ctx, "GetAuthenticationModes: No session ID provided")
		return nil, status.Error(codes.InvalidArgument, "no session ID provided")
	}
	if err := s.checkSessionOwnership(ctx, sessionID); err != nil {
		return nil, err
	}

	broker, err := s.brokerManager.BrokerFromSessionID(sessionID)
	if err != nil {
		log.Errorf(ctx, "GetAuthenticationModes: Could not get broker for session %q: %v", sessionID, err)
		return nil, err
	}

	var supportedLayouts []map[string]string
	for _, l := range req.GetSupportedUiLayouts() {
		layout, err := uiLayoutToMap(l)
		if err != nil {
			log.Errorf(ctx, "GetAuthenticationModes: Invalid UI layout %v: %v", l, err)
			return nil, err
		}
		supportedLayouts = append(supportedLayouts, layout)
	}

	authenticationModes, err := broker.GetAuthenticationModes(ctx, sessionID, supportedLayouts)
	if err != nil {
		log.Errorf(ctx, "GetAuthenticationModes: Could not get authentication modes for session %q: %v", sessionID, err)
		return nil, err
	}

	var authModes []*authd.GAMResponse_AuthenticationMode
	for _, a := range authenticationModes {
		authModes = append(authModes, &authd.GAMResponse_AuthenticationMode{
			Id:    a[layouts.ID],
			Label: a[layouts.Label],
		})
	}

	return &authd.GAMResponse{
		AuthenticationModes: authModes,
	}, nil
}

// SelectAuthenticationMode set given authentication mode as selected for this sessionID to the broker.
func (s Service) SelectAuthenticationMode(ctx context.Context, req *authd.SAMRequest) (resp *authd.SAMResponse, err error) {
	defer decorate.OnError(&err, "can't select authentication mode")

	sessionID := req.GetSessionId()
	authenticationModeID := req.GetAuthenticationModeId()

	if sessionID == "" {
		log.Errorf(ctx, "SelectAuthenticationMode: No session ID provided")
		return nil, status.Error(codes.InvalidArgument, "no session ID provided")
	}
	if authenticationModeID == "" {
		log.Errorf(ctx, "SelectAuthenticationMode: No authentication mode provided")
		return nil, status.Error(codes.InvalidArgument, "no authentication mode provided")
	}
	if err := s.checkSessionOwnership(ctx, sessionID); err != nil {
		return nil, err
	}

	broker, err := s.brokerManager.BrokerFromSessionID(sessionID)
	if err != nil {
		log.Errorf(ctx, "SelectAuthenticationMode: Could not get broker for session %q: %v", sessionID, err)
		return nil, err
	}

	uiLayoutInfo, err := broker.SelectAuthenticationMode(ctx, sessionID, authenticationModeID)
	if err != nil {
		log.Errorf(ctx, "SelectAuthenticationMode: Could not select authentication mode %q for session %q: %v", authenticationModeID, sessionID, err)
		return nil, err
	}

	return &authd.SAMResponse{
		UiLayoutInfo: mapToUILayout(uiLayoutInfo),
	}, nil
}

func (s Service) delayAfterFailedAuthentication(ctx context.Context, sessionID, serviceName, username string, cfg BruteForceMitigationConfig) {
	if count := s.failedAuths.recordFailure(serviceName, username, cfg.AuthFailResetWindow); count > cfg.AuthFailDelayThreshold {
		log.Debugf(ctx, "%s: Delaying response after %d consecutive authentication failures for %q", sessionID, count, username)
		timer := time.NewTimer(cfg.AuthFailDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
}

// IsAuthenticated returns broker answer to authentication request.
func (s Service) IsAuthenticated(ctx context.Context, req *authd.IARequest) (resp *authd.IAResponse, err error) {
	sessionID := req.GetSessionId()
	if sessionID == "" {
		log.Errorf(ctx, "IsAuthenticated: No session ID provided")
		return nil, status.Error(codes.InvalidArgument, "no session ID provided")
	}
	connectionID, err := sessionConnectionID(ctx, sessionID)
	if err != nil {
		return nil, err
	}

	// Get the session information before authenticating, as the session may
	// be ended while the broker checks the authentication.
	broker, username, loginName, serviceName, err := s.brokerManager.OwnedSession(sessionID, connectionID)
	if err != nil {
		return nil, sessionOwnershipError(ctx, sessionID, err)
	}

	authenticationDataJSON, err := protojson.Marshal(req.GetAuthenticationData())
	if err != nil {
		log.Errorf(ctx, "IsAuthenticated: Could not marshal authentication data for session %q: %v", sessionID, err)
		return nil, err
	}

	access, data, requireProviderID, err := broker.IsAuthenticated(ctx, sessionID, string(authenticationDataJSON))
	if err != nil {
		log.Errorf(ctx, "IsAuthenticated: Could not check authentication for session %q: %v", sessionID, err)
		return nil, err
	}

	log.Debugf(ctx, "%s: Authentication result: %s", sessionID, access)

	bfCfg := s.authFailConfig.ForService(serviceName)

	if access != auth.Granted {
		if access == auth.Denied || access == auth.DeniedMaxTries || access == auth.Retry {
			s.delayAfterFailedAuthentication(ctx, sessionID, serviceName, username, bfCfg)
		}
		return &authd.IAResponse{
			Access: access,
			Msg:    data,
		}, nil
	}

	var grantedData struct {
		UserInfo types.UserInfo `json:"userinfo"`
		Message  string         `json:"message"`
	}
	if err := json.Unmarshal([]byte(data), &grantedData); err != nil {
		log.Errorf(ctx, "IsAuthenticated: Could not unmarshal user data for session %q: %v", sessionID, err)
		return nil, fmt.Errorf("user data from broker invalid: %v", err)
	}
	uInfo := grantedData.UserInfo
	uInfo.RequireStableProviderIDForNewUsers = requireProviderID
	// The broker username is authenticated provider data. Keep it separate
	// from the stable Unix name stored for this account.
	providerUsername := strings.ToLower(uInfo.ProviderUsername)
	if providerUsername == "" {
		providerUsername = strings.ToLower(uInfo.Name)
	}
	identity, err := s.userManager.ResolveAuthenticatedIdentity(
		username, broker.ID, uInfo.ProviderID, providerUsername, strings.ToLower(uInfo.Name))
	if err != nil {
		log.Errorf(ctx, "IsAuthenticated: Could not resolve broker identity for %q: %v", providerUsername, err)
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	uInfo.Name = identity.Name
	uInfo.ProviderUsername = providerUsername
	uInfo.BrokerID = broker.ID
	for i, g := range uInfo.Groups {
		uInfo.Groups[i].Name = strings.ToLower(g.Name)
	}
	if identity.Locked {
		log.Noticef(ctx, "Authentication failure: user %q is locked", uInfo.Name)
		return nil, status.Error(codes.PermissionDenied, fmt.Sprintf("user %s is locked", uInfo.Name))
	}
	if identity.UID == 0 {
		if err := s.checkNewAccountNSSLoginNames(loginName, identity.Name); err != nil {
			return nil, err
		}
	}
	// A new alias may still have a temporary UID until the canonical account is saved.
	checkedNames := identity.UID != 0 && username == identity.Name
	if checkedNames {
		if err := checkNSSLoginNames(loginName, identity.Name, identity.UID); err != nil {
			return nil, err
		}
	}

	// Update database and local groups on granted auth.
	updatedInfo, err := s.userManager.UpdateAuthenticatedUser(uInfo, loginName)
	if err != nil {
		if errors.Is(err, users.ErrLocalNameRequired) {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		if errors.Is(err, users.ErrUserLocked) {
			log.Noticef(ctx, "Authentication failure: user %q is locked", uInfo.Name)
			return nil, status.Error(codes.PermissionDenied, fmt.Sprintf("user %s is locked", uInfo.Name))
		}
		log.Errorf(ctx, "IsAuthenticated: Could not update user %q in database: %v", uInfo.Name, err)
		return nil, err
	}
	uInfo = updatedInfo
	if !checkedNames || identity.Name != uInfo.Name || identity.UID != uInfo.UID {
		if err := checkNSSLoginNames(loginName, uInfo.Name, uInfo.UID); err != nil {
			return nil, err
		}
	}

	// Clear prior failed-auth penalties as soon as the account update is
	// committed, even if an SSH enrollment asks the user to reconnect with
	// their new short Unix name.
	s.failedAuths.recordSuccess(serviceName, username)
	if uInfo.Name != "" && uInfo.Name != username {
		s.failedAuths.recordSuccess(serviceName, uInfo.Name)
	}

	if isSSHOrUnknownService(serviceName) &&
		s.userManager.ShortNameNeedsNewConnection(loginName, uInfo.Name, uInfo.UID) {
		messageData, err := json.Marshal(map[string]string{
			"message": fmt.Sprintf("Connect again with the Unix username %q.", uInfo.Name),
		})
		if err != nil {
			return nil, err
		}
		return &authd.IAResponse{
			Access: auth.DeniedMaxTries,
			Msg:    string(messageData),
		}, nil
	}

	// IAResponse.Msg carries a JSON {"message": ...} envelope (or an empty
	// string when there is no message), matching the format expected by the
	// PAM client's parseAuthData parser.
	msg := ""
	if grantedData.Message != "" {
		messageData, err := json.Marshal(map[string]string{"message": grantedData.Message})
		if err != nil {
			log.Warningf(ctx, "IsAuthenticated: Could not marshal granted message for session %q, ignoring: %v", sessionID, err)
		} else {
			msg = string(messageData)
		}
	}

	return &authd.IAResponse{
		Access:  access,
		Msg:     msg,
		PamUser: uInfo.Name,
	}, nil
}

// checkNewAccountNSSLoginNames rejects a new account when NSS already maps
// one of its names to an account that is not an authd temporary pre-auth entry.
func (s Service) checkNewAccountNSSLoginNames(loginName, unixName string) error {
	lowerLogin := strings.ToLower(loginName)
	seen := make([]string, 0, 3)
	for _, name := range [...]string{loginName, lowerLogin, unixName} {
		if slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)
		usr, err := lookupUserByName(name)
		if err != nil {
			var unknown user.UnknownUserError
			if errors.As(err, &unknown) {
				continue
			}
			return status.Errorf(codes.PermissionDenied, "could not check name %q in NSS: %v", name, err)
		}
		uid, err := strconv.ParseUint(usr.Uid, 10, 32)
		if err != nil {
			return status.Errorf(codes.PermissionDenied, "name %q resolves to an invalid NSS UID %q", name, usr.Uid)
		}
		entry, err := s.userManager.UserByID(uint32(uid))
		// Pre-auth entries use a random name and store the login name in GECOS.
		isPreAuth := err == nil &&
			strings.HasPrefix(entry.Name, tempentries.UserPrefix+"-") &&
			strings.EqualFold(entry.Gecos, name)
		if err != nil || (!strings.EqualFold(entry.Name, name) && !isPreAuth) {
			if name == unixName {
				return status.Errorf(codes.PermissionDenied, "the Unix username %q resolves to another account (UID %s) in NSS", name, usr.Uid)
			}
			return status.Errorf(codes.PermissionDenied, "name %q resolves to another account (UID %s) in NSS; log in with the Unix username %q", name, usr.Uid, unixName)
		}
	}
	return nil
}

func checkNSSLoginNames(loginName, unixName string, uid uint32) error {
	lowerLogin := strings.ToLower(loginName)
	seen := make([]string, 0, 3)
	for _, name := range [...]string{loginName, lowerLogin, unixName} {
		if slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)
		if err := rejectForeignNSSAccount(name, unixName, uid); err != nil {
			return status.Error(codes.PermissionDenied, err.Error())
		}
	}
	return nil
}

// rejectForeignNSSAccount refuses a name that NSS resolves to another UID.
func rejectForeignNSSAccount(name, unixName string, uid uint32) error {
	usr, err := lookupUserByName(name)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return nil
		}
		return fmt.Errorf("could not check name %q in NSS: %w", name, err)
	}
	if usr.Uid != strconv.FormatUint(uint64(uid), 10) {
		if name == unixName {
			return fmt.Errorf("the Unix username %q resolves to another account (UID %s) in NSS", name, usr.Uid)
		}
		return fmt.Errorf("name %q resolves to another account (UID %s) in NSS; log in with the Unix username %q",
			name, usr.Uid, unixName)
	}
	return nil
}

// EndSession asks the broker associated with the sessionID to end the session.
func (s Service) EndSession(ctx context.Context, req *authd.ESRequest) (empty *authd.Empty, err error) {
	defer decorate.OnError(&err, "could not abort session")

	sessionID := req.GetSessionId()
	if sessionID == "" {
		log.Errorf(ctx, "EndSession: No session ID given")
		return nil, status.Error(codes.InvalidArgument, "no session id given")
	}
	if err := s.checkSessionOwnership(ctx, sessionID); err != nil {
		return nil, err
	}

	return &authd.Empty{}, s.brokerManager.EndSession(sessionID)
}

// loginIdentityForRequest resolves and authorizes the same identity, so a
// provider alias cannot change accounts between the permission check and use.
func (s Service) loginIdentityForRequest(ctx context.Context, loginName, username string) (types.LoginIdentity, error) {
	var identity types.LoginIdentity
	var lookupErr error
	var checkedUID bool
	if err := s.permissionManager.CheckRequestIsFromRootOrUser(ctx, func() (uint32, error) {
		checkedUID = true
		if username == "" {
			return 0, errors.New("no user name provided")
		}
		identity, lookupErr = s.userManager.LoginIdentityByName(username)
		if lookupErr == nil {
			return checkUserUID(identity.UID)
		}
		if !errors.Is(lookupErr, users.NoDataFoundError{}) {
			return 0, lookupErr
		}
		return systemUserUID(loginName, username)
	}); err != nil {
		log.Warningf(ctx, "Refusing request about user %q: %v", username, err)
		return types.LoginIdentity{}, status.Error(codes.PermissionDenied, err.Error())
	}
	if !checkedUID {
		return s.userManager.LoginIdentityByName(username)
	}
	return identity, lookupErr
}

func systemUserUID(loginName, username string) (uint32, error) {
	nssUser, err := lookupUserByName(loginName)
	if err != nil && loginName != username {
		nssUser, err = lookupUserByName(username)
	}
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(nssUser.Uid, 10, 32)
	if err != nil {
		return 0, err
	}
	return checkUserUID(uint32(uid))
}

func checkUserUID(uid uint32) (uint32, error) {
	if uid == 0 {
		return 0, errors.New("users cannot be root")
	}
	return uid, nil
}

// isSSHOrUnknownService reports whether serviceName may be an sshd session.
// Named non-SSH PAM services (login, su, sddm, xrdp-sesman, etc.) resolve to
// their own /etc/pam.d entry, while the configured sshd service and
// unconfigured/omitted services (which pamServiceName maps to
// pamDefaultService) keep the reconnect guard.
func isSSHOrUnknownService(serviceName string) bool {
	return sshservice.IsSSH(serviceName) || serviceName == "" || serviceName == pamDefaultService
}

// pamServiceName returns the name of the service whose configuration PAM uses
// for the given service name.
//
// PAM lowercases service names and only keeps the part after the last '/'.
// If there is no configuration file for the service, it uses the one of the
// default service.
func pamServiceName(name string) string {
	name = strings.ToLower(name)
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}

	if name == "" || name == "." || name == ".." || !hasPAMServiceFile(pamDDirs, name) {
		return pamDefaultService
	}

	return name
}

// hasPAMServiceFile returns whether there is a configuration file for the PAM
// service in one of the given directories.
func hasPAMServiceFile(dirs []string, name string) bool {
	for _, dir := range dirs {
		if fi, err := os.Stat(filepath.Join(dir, name)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}

	return false
}

// EndSessionsForConnection ends the sessions created by the given client connection.
func (s Service) EndSessionsForConnection(connectionID string) {
	s.brokerManager.EndSessionsForConnection(connectionID)
}

// checkSessionOwnership ensures that the session was created by the client connection sending the request.
func (s Service) checkSessionOwnership(ctx context.Context, sessionID string) error {
	connectionID, err := sessionConnectionID(ctx, sessionID)
	if err != nil {
		return err
	}

	return sessionOwnershipError(ctx, sessionID, s.brokerManager.CheckSessionOwnership(sessionID, connectionID))
}

// sessionConnectionID returns the ID of the client connection sending the request about the session.
func sessionConnectionID(ctx context.Context, sessionID string) (string, error) {
	connectionID, ok := permissions.ConnectionID(ctx)
	if !ok {
		log.Errorf(ctx, "%s: Impossible to identify the client connection", sessionID)
		return "", status.Error(codes.Internal, "impossible to identify the client connection")
	}

	return connectionID, nil
}

// sessionOwnershipError converts the error of a session ownership check into the one to return.
func sessionOwnershipError(ctx context.Context, sessionID string, err error) error {
	if errors.Is(err, brokers.ErrSessionNotOwned) {
		log.Errorf(ctx, "%s: Session was created by another client connection", sessionID)
		return status.Error(codes.PermissionDenied, err.Error())
	}

	return err
}

func uiLayoutToMap(layout *authd.UILayout) (mapLayout map[string]string, err error) {
	if layout.GetType() == "" {
		return nil, fmt.Errorf("invalid layout option: type is required, got: %v", layout)
	}
	r := map[string]string{layouts.Type: layout.GetType()}
	if l := layout.GetLabel(); l != "" {
		r[layouts.Label] = l
	}
	if b := layout.GetButton(); b != "" {
		r[layouts.Button] = b
	}
	if w := layout.GetWait(); w != "" {
		r[layouts.Wait] = w
	}
	if e := layout.GetEntry(); e != "" {
		r[layouts.Entry] = e
	}
	if c := layout.GetContent(); c != "" {
		r[layouts.Content] = c
	}
	if c := layout.GetCode(); c != "" {
		r[layouts.Code] = c
	}

	if layout.GetType() != layouts.QrCode {
		return r, nil
	}

	r[layouts.RendersQrCode] = layouts.False
	if rc := layout.RendersQrcode; rc == nil || *rc {
		// If the field is not set, we keep retro-compatibility with what we were
		// dong before of the addition of the field.
		r[layouts.RendersQrCode] = layouts.True
	}
	return r, nil
}

// mapToUILayout generates an UILayout from the input map.
func mapToUILayout(layout map[string]string) (r *authd.UILayout) {
	typ := layout[layouts.Type]
	label := layout[layouts.Label]
	entry := layout[layouts.Entry]
	button := layout[layouts.Button]
	wait := layout[layouts.Wait]
	content := layout[layouts.Content]
	code := layout[layouts.Code]

	// We don't return whether the qrcode rendering is enabled back to the
	// client on purpose, since it's something it mandates.

	return &authd.UILayout{
		Type:    typ,
		Label:   &label,
		Entry:   &entry,
		Button:  &button,
		Wait:    &wait,
		Content: &content,
		Code:    &code,
	}
}
