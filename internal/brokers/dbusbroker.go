package brokers

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/canonical/authd/internal/decorate"
	"github.com/canonical/authd/internal/services/errmessages"
	"github.com/canonical/authd/log"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"golang.org/x/exp/slices"
	"gopkg.in/ini.v1"
)

const (
	// DbusBaseInterface is the expected interface that should be implemented by the brokers.
	DbusBaseInterface string = "com.ubuntu.authd.Broker"

	// LatestAPIVersion is the latest API version supported by authd.
	LatestAPIVersion     = 4
	providerIDAPIVersion = 3
)

type dbusInterface struct {
	name    string
	version uint
	owner   string
}

// brokerUnavailableMessageError keeps the administrator-focused message in
// logs while exposing the user-focused message through the gRPC error redactor.
type brokerUnavailableMessageError struct {
	logError     error
	displayError error
}

func (e brokerUnavailableMessageError) Error() string {
	return e.logError.Error()
}

func (e brokerUnavailableMessageError) Unwrap() error {
	return e.displayError
}

// brokerUnavailableDBusErrors are the D-Bus error names that all indicate the
// broker isn't running or failed to start. See call() for details.
var brokerUnavailableDBusErrors = map[string]bool{
	"com.ubuntu.authd.BrokerUnavailable":             true,
	"org.freedesktop.DBus.Error.ServiceUnknown":      true,
	"org.freedesktop.DBus.Error.TimedOut":            true,
	"org.freedesktop.DBus.Error.NoReply":             true,
	"org.freedesktop.DBus.Error.Disconnected":        true,
	"org.freedesktop.DBus.Error.UnknownObject":       true,
	"org.freedesktop.DBus.Error.UnknownInterface":    true,
	"org.freedesktop.DBus.Error.UnknownMethod":       true,
	"org.freedesktop.DBus.Error.Spawn.ChildExited":   true,
	"org.freedesktop.DBus.Error.Spawn.ExecFailed":    true,
	"org.freedesktop.DBus.Error.Spawn.ChildSignaled": true,
	"org.freedesktop.DBus.Error.Spawn.Failed":        true,
}

const brokerStatusCommand = "sudo systemctl status 'snap.authd-*.service'"

func brokerUnavailableError(name string, cause error) error {
	logMessage := fmt.Sprintf("Couldn't connect to broker %q. Is it running? Check broker service status with: %s.",
		name, brokerStatusCommand)
	if cause != nil {
		logMessage += fmt.Sprintf(" Broker error: %v.", cause)
	}

	return brokerUnavailableMessageError{
		logError: errors.New(logMessage),
		displayError: errmessages.NewToDisplayError(
			fmt.Errorf("Couldn't connect to broker %q. Please contact your administrator.", name)), //nolint:staticcheck,revive // ST1005 This error is displayed as is to the user.
	}
}

type dbusBroker struct {
	name       string
	bus        *dbus.Conn
	dbusObject dbus.BusObject

	// iface is the broker D-Bus interface to call, resolved lazily on first
	// use. We can't resolve it at construction time because that requires
	// introspecting — and thus activating — the broker, which would drop a
	// broker that fails to start from the available list. Deferring it keeps
	// such a broker listed so the user gets a clear error on selection.
	// The cached interface belongs to a unique D-Bus owner and is refreshed
	// when the broker restarts.
	iface   dbusInterface
	ifaceMu sync.Mutex
}

// newDbusBroker returns a dbus broker and broker attributes from its configuration file.
func newDbusBroker(ctx context.Context, bus *dbus.Conn, configFile string) (b *dbusBroker, name, brandIcon string, err error) {
	defer decorate.OnError(&err, "D-Bus broker from configuration file: %q", configFile)

	log.Debugf(ctx, "D-Bus broker configuration at %q", configFile)

	cfg, err := ini.Load(configFile)
	if err != nil {
		return b, "", "", fmt.Errorf("could not read ini configuration for broker %v", err)
	}

	nameVal, err := cfg.Section("authd").GetKey("name")
	if err != nil {
		return b, "", "", fmt.Errorf("missing field for broker: %v", err)
	}

	brandIconVal, err := cfg.Section("authd").GetKey("brand_icon")
	if err != nil {
		return b, "", "", fmt.Errorf("missing field for broker: %v", err)
	}

	dbusName, err := cfg.Section("authd").GetKey("dbus_name")
	if err != nil {
		return b, "", "", fmt.Errorf("missing field for broker: %v", err)
	}

	objectName, err := cfg.Section("authd").GetKey("dbus_object")
	if err != nil {
		return b, "", "", fmt.Errorf("missing field for broker: %v", err)
	}

	dBroker := &dbusBroker{
		name:       nameVal.String(),
		bus:        bus,
		dbusObject: bus.Object(dbusName.String(), dbus.ObjectPath(objectName.String())),
	}

	return dBroker, nameVal.String(), brandIconVal.String(), nil
}

// getInterface introspects the broker's D-Bus object and returns the interface with the highest version supported both
// by the broker and authd.
func getInterface(ctx context.Context, obj dbus.BusObject) (dbusInterface, error) {
	var data string
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Introspectable.Introspect", 0).Store(&data); err != nil {
		return dbusInterface{}, fmt.Errorf("could not introspect broker: %w", err)
	}
	var node introspect.Node
	if err := xml.Unmarshal([]byte(data), &node); err != nil {
		return dbusInterface{}, fmt.Errorf("could not introspect broker: %v", err)
	}

	var supportedInterfaces []dbusInterface
	for _, iface := range node.Interfaces {
		if !strings.HasPrefix(iface.Name, DbusBaseInterface) {
			continue
		}

		// Only authd broker interfaces are relevant for selecting the broker interface version.
		// Warn when one of those interfaces does not satisfy the expected format.
		// The expected format is com.ubuntu.authd.BrokerX, where X is the version number (or empty for the first
		// version).
		version, err := interfaceVersion(iface.Name)
		if err != nil {
			log.Warningf(context.Background(), "Could not parse interface version from %q", iface.Name)
			continue
		}

		if version > LatestAPIVersion {
			log.Warningf(context.Background(), "Ignoring interface %q with version %d higher than latest supported version %d", iface.Name, version, LatestAPIVersion)
			continue
		}

		supportedInterfaces = append(supportedInterfaces, dbusInterface{name: iface.Name, version: uint(version)})
	}

	slices.SortFunc(supportedInterfaces, func(a, b dbusInterface) int {
		if a.version < b.version {
			return -1
		} else if a.version > b.version {
			return 1
		}
		return 0
	})

	if len(supportedInterfaces) == 0 {
		return dbusInterface{}, errors.New("no supported interfaces found")
	}

	return supportedInterfaces[len(supportedInterfaces)-1], nil
}

// interfaceVersion extracts the version number from the broker interface name.
//
// If it is the base interface without a version suffix, it returns 1.
func interfaceVersion(iface string) (int, error) {
	suffix := strings.TrimPrefix(iface, DbusBaseInterface)
	if suffix == iface {
		return 0, fmt.Errorf("interface name %q does not start with expected prefix %q", iface, DbusBaseInterface)
	}

	if suffix == "" {
		return 1, nil
	}

	version, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, fmt.Errorf("invalid interface version suffix %q: %v", suffix, err)
	}

	return version, nil
}

// NewSession calls the corresponding method on the broker bus and returns the session ID and encryption key.
// API v3 and later receive the stable provider ID so the broker can locate its cache directory.
// API v4 also receives the existing Unix name, separately from the provider username.
func (b *dbusBroker) NewSession(ctx context.Context, username, lang, mode, providerID, unixUsername string) (sessionID, encryptionKey string, err error) {
	iface, err := b.resolveInterface(ctx)
	if err != nil {
		return "", "", err
	}

	var call *dbus.Call
	switch {
	case iface.version < providerIDAPIVersion:
		call, err = b.callOnInterface(ctx, iface, "NewSession", username, lang, mode)
	case iface.version == providerIDAPIVersion:
		call, err = b.callOnInterface(ctx, iface, "NewSession", username, lang, mode, providerID)
	default:
		call, err = b.callOnInterface(ctx, iface, "NewSession", username, lang, mode, providerID, unixUsername)
	}
	if err != nil {
		return "", "", err
	}

	if err = call.Store(&sessionID, &encryptionKey); err != nil {
		return "", "", err
	}

	return sessionID, encryptionKey, nil
}

// GetAuthenticationModes calls the corresponding method on the broker bus and returns the authentication modes supported by it.
func (b *dbusBroker) GetAuthenticationModes(ctx context.Context, sessionID string, supportedUILayouts []map[string]string) (authenticationModes []map[string]string, err error) {
	call, err := b.call(ctx, "GetAuthenticationModes", sessionID, supportedUILayouts)
	if err != nil {
		return nil, err
	}
	if err = call.Store(&authenticationModes); err != nil {
		return nil, err
	}

	return authenticationModes, nil
}

// SelectAuthenticationMode calls the corresponding method on the broker bus and returns the UI layout for the selected mode.
func (b *dbusBroker) SelectAuthenticationMode(ctx context.Context, sessionID, authenticationModeName string) (uiLayoutInfo map[string]string, err error) {
	call, err := b.call(ctx, "SelectAuthenticationMode", sessionID, authenticationModeName)
	if err != nil {
		return nil, err
	}
	if err = call.Store(&uiLayoutInfo); err != nil {
		return nil, err
	}

	return uiLayoutInfo, nil
}

// IsAuthenticated calls the corresponding method on the broker bus and returns the user information and access.
func (b *dbusBroker) IsAuthenticated(_ context.Context, sessionID, authenticationData string) (access, data string, err error) {
	// We don’t want to cancel the context when the parent call is cancelled.
	call, err := b.call(context.Background(), "IsAuthenticated", sessionID, authenticationData)
	if err != nil {
		return "", "", err
	}
	if err = call.Store(&access, &data); err != nil {
		return "", "", err
	}

	return access, data, nil
}

// EndSession calls the corresponding method on the broker bus.
func (b *dbusBroker) EndSession(ctx context.Context, sessionID string) (err error) {
	if _, err := b.call(ctx, "EndSession", sessionID); err != nil {
		return err
	}
	return nil
}

// CancelIsAuthenticated calls the corresponding method on the broker bus.
func (b *dbusBroker) CancelIsAuthenticated(ctx context.Context, sessionID string) {
	// We don’t want to cancel the context when the parent call is cancelled.
	if _, err := b.call(context.Background(), "CancelIsAuthenticated", sessionID); err != nil {
		log.Errorf(ctx, "could not cancel IsAuthenticated call for session %q: %v", sessionID, err)
	}
}

// UserPreCheck calls the corresponding method on the broker bus.
func (b *dbusBroker) UserPreCheck(ctx context.Context, username string) (userinfo string, err error) {
	call, err := b.call(ctx, "UserPreCheck", username)
	if err != nil {
		return "", err
	}
	if err = call.Store(&userinfo); err != nil {
		return "", err
	}

	return userinfo, nil
}

// DeleteUser calls the corresponding method on the broker bus to delete broker side user data.
// On API v3 and later, the providerID (stable provider identifier) is passed so the broker can locate the
// provider ID-keyed cache directory even after an email change. Older brokers receive only the username.
func (b *dbusBroker) DeleteUser(ctx context.Context, username, providerID string) error {
	iface, err := b.resolveInterface(ctx)
	if err != nil {
		return err
	}

	if iface.version < providerIDAPIVersion {
		_, err = b.callOnInterface(ctx, iface, "DeleteUser", username)
	} else {
		_, err = b.callOnInterface(ctx, iface, "DeleteUser", username, providerID)
	}
	if err != nil {
		return err
	}

	return nil
}

// resolveInterface returns the broker D-Bus interface to call, detecting and
// caching it on first use. Detection introspects (and thus activates) the
// broker, so it's deferred until a call is actually made rather than done at
// construction time.
func (b *dbusBroker) resolveInterface(ctx context.Context) (dbusInterface, error) {
	b.ifaceMu.Lock()
	defer b.ifaceMu.Unlock()

	obj := b.dbusObject
	var owner string
	if b.bus != nil {
		var err error
		owner, err = b.brokerOwner(ctx)
		if err != nil {
			b.iface = dbusInterface{}
			return dbusInterface{}, b.wrapResolveError(err)
		}
		if b.iface.owner != owner {
			b.iface = dbusInterface{}
		}
		obj = b.bus.Object(owner, obj.Path())
	}

	if b.iface.name != "" {
		return b.iface, nil
	}

	iface, err := getInterface(ctx, obj)
	if err != nil {
		return dbusInterface{}, b.wrapResolveError(err)
	}
	iface.owner = owner
	b.iface = iface
	return iface, nil
}

func (b *dbusBroker) wrapResolveError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return brokerUnavailableError(b.name, err)
}

func (b *dbusBroker) brokerOwner(ctx context.Context) (string, error) {
	var owner string
	bus := b.bus.BusObject()
	name := b.dbusObject.Destination()
	err := bus.CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, name).Store(&owner)
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner" {
		if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.StartServiceByName", 0, name, uint32(0)).Err; err != nil {
			return "", err
		}
		err = bus.CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, name).Store(&owner)
	}
	if err != nil {
		return "", fmt.Errorf("could not determine broker D-Bus owner: %w", err)
	}
	return owner, nil
}

func (b *dbusBroker) requiresStableProviderIDForNewUsers() (bool, error) {
	iface, err := b.resolveInterface(context.Background())
	if err != nil {
		return false, fmt.Errorf("could not determine broker API version: %w", err)
	}
	return iface.version >= providerIDAPIVersion, nil
}

// call is an abstraction over dbus calls to ensure we wrap the returned error to an ErrorToDisplay.
// All wrapped errors will be logged, but not returned to the UI.
func (b *dbusBroker) call(ctx context.Context, method string, args ...interface{}) (*dbus.Call, error) {
	iface, err := b.resolveInterface(ctx)
	if err != nil {
		return nil, err
	}

	return b.callOnInterface(ctx, iface, method, args...)
}

func (b *dbusBroker) callOnInterface(ctx context.Context, iface dbusInterface, method string, args ...interface{}) (*dbus.Call, error) {
	obj := b.dbusObject
	if b.bus != nil && iface.owner != "" {
		obj = b.bus.Object(iface.owner, obj.Path())
	}
	dbusMethod := iface.name + "." + method
	call := obj.CallWithContext(ctx, dbusMethod, 0, args...)
	if err := call.Err; err != nil {
		var dbusError dbus.Error
		if errors.As(err, &dbusError) && dbusError.Name == "com.ubuntu.authd.Canceled" {
			return nil, context.Canceled
		}
		// When the broker isn't running, D-Bus reports it in several ways
		// depending on how far activation got: ServiceUnknown if it has no
		// activation file, Spawn errors or TimedOut if it never came up, and
		// UnknownObject/UnknownInterface/UnknownMethod if it claimed its bus
		// name (so activation succeeded) but exited before exporting its
		// objects — which is what happens when the broker fails to start. None
		// of those raw errors are user-friendly, so replace them all with a
		// message that points at the actual problem.
		if errors.As(err, &dbusError) && brokerUnavailableDBusErrors[dbusError.Name] {
			return nil, brokerUnavailableError(b.name, dbusError)
		}
		return nil, errmessages.NewToDisplayError(err)
	}

	return call, nil
}
