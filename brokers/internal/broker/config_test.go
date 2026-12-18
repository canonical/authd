package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"github.com/canonical/authd/brokers/internal/broker/authmodes"
	"github.com/canonical/authd/brokers/internal/broker/sessionmode"
	"github.com/canonical/authd/brokers/internal/password"
	"github.com/canonical/authd/brokers/internal/providers/google"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/testutils"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/log"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

type configTestProvider struct {
	*testutils.MockProvider
}

func (p *configTestProvider) SupportedOnlineAuthModes() []string {
	return []string{authmodes.Device, authmodes.DeviceQr, authmodes.EntraAuth}
}

var configTypes = map[string]string{
	"valid": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
`,

	"valid+optional": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
force_access_check_with_provider = true
extra_scopes = groups,offline_access, some_other_scope

[users]
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,

	"invalid_boolean_value": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
force_access_check_with_provider = invalid
`,

	"singles": `
[oidc]
issuer = https://ISSUER_URL>
client_id = <CLIENT_ID
`,

	"template": `
[oidc]
issuer = https://<ISSUER_URL>
client_id = <CLIENT_ID>
`,

	"valid+register_device": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[msentraid]
register_device = true
`,

	"valid+flows_disabled": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = false
entra_auth = false
`,

	"valid+one_flow_disabled": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = false
entra_auth = true
`,

	"invalid_device_code_value": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = not-a-bool
`,

	"invalid_entra_auth_value": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
entra_auth = not-a-bool
`,

	"invalid_register_device_value": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[msentraid]
register_device = invalid
`,

	"invalid-ini": `=invalid`,

	"override_template": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
`,

	"overwrite_lower_precedence": `
[oidc]
issuer = https://lower-precedence-issuer.url.com
client_id = lower_precedence_client_id
`,

	"overwrite_higher_precedence": `
[oidc]
issuer = https://higher-precedence-issuer.url.com
`,

	"overwrite_enable_entra_auth": `
[flows]
entra_auth = true
`,
}

func TestParseConfig(t *testing.T) {
	t.Parallel()
	p := &testutils.MockProvider{}
	ignoredFields := map[string]struct{}{"provider": {}, "ownerMutex": {}, "ownerState": {}}

	tests := map[string]struct {
		configType        string
		dropInType        string
		provider          provider
		allowLegacyConfig bool

		wantErr                         bool
		wantErrContainsDropInConfigPath bool
		wantErrContains                 string
	}{
		"Successfully_parse_config_file":                           {},
		"Successfully_parse_config_file_with_optional_values":      {configType: "valid+optional"},
		"Successfully_parse_config_file_with_register_device":      {configType: "valid+register_device"},
		"Successfully_parse_config_file_with_flow_values":          {configType: "valid+one_flow_disabled", provider: &configTestProvider{MockProvider: &testutils.MockProvider{}}},
		"Warns_and_uses_default_for_invalid_device_code_value":     {configType: "invalid_device_code_value", allowLegacyConfig: true},
		"Warns_and_uses_default_for_invalid_entra_auth_flow_value": {configType: "invalid_entra_auth_value", allowLegacyConfig: true},
		"Successfully_parse_config_with_drop_in_files":             {dropInType: "valid"},
		"Successfully_parse_config_with_flow_drop_in_files": {
			configType: "valid+flows_disabled",
			dropInType: "flows",
			provider:   &configTestProvider{MockProvider: &testutils.MockProvider{}},
		},
		"Successfully_parse_config_when_placeholders_are_overridden_by_drop_in": {
			configType: "template",
			dropInType: "override-template",
		},

		"Do_not_fail_if_values_contain_a_single_template_delimiter": {configType: "singles"},

		"Error_if_all_flows_are_disabled":                                                   {configType: "valid+flows_disabled", wantErr: true, wantErrContains: `the "device_code" flow must be enabled`},
		"Error_if_file_does_not_exist":                                                      {configType: "inexistent", wantErr: true},
		"Error_if_file_is_unreadable":                                                       {configType: "unreadable", wantErr: true},
		"Error_if_file_is_not_updated":                                                      {configType: "template", wantErr: true},
		"Error_if_main_config_has_invalid_syntax":                                           {configType: "invalid-ini", wantErr: true},
		"Error_if_drop_in_directory_is_unreadable":                                          {dropInType: "unreadable-dir", wantErr: true},
		"Error_if_drop_in_file_is_unreadable":                                               {dropInType: "unreadable-file", wantErr: true},
		"Error_if_config_contains_invalid_values":                                           {configType: "invalid_boolean_value", wantErr: true},
		"Error_if_config_contains_invalid_device_code_value":                                {configType: "invalid_device_code_value", wantErr: true},
		"Error_if_config_contains_invalid_entra_auth_value":                                 {configType: "invalid_entra_auth_value", wantErr: true},
		"Error_if_config_contains_invalid_register_device_value":                            {configType: "invalid_register_device_value", wantErr: true},
		"Error_if_drop_in_file_is_invalid":                                                  {dropInType: "invalid-ini", wantErr: true, wantErrContainsDropInConfigPath: true},
		"Error_if_drop_in_file_is_not_updated":                                              {dropInType: "template", wantErr: true},
		"Successfully_parse_config_when_drop_in_placeholder_is_overridden_by_later_drop_in": {dropInType: "override-template-later"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			confPath := filepath.Join(t.TempDir(), "broker.conf")

			if tc.configType == "" {
				tc.configType = "valid"
			}
			err := os.WriteFile(confPath, []byte(configTypes[tc.configType]), 0600)
			require.NoError(t, err, "Setup: Failed to write config file")

			switch tc.configType {
			case "inexistent":
				err = os.Remove(confPath)
				require.NoError(t, err, "Setup: Failed to remove config file")
			case "unreadable":
				err = os.Chmod(confPath, 0000)
				require.NoError(t, err, "Setup: Failed to make config file unreadable")
			}

			dropInDir := GetDropInDir(confPath)
			if tc.dropInType != "" {
				err = os.Mkdir(dropInDir, 0700)
				require.NoError(t, err, "Setup: Failed to create drop-in directory")
			}

			switch tc.dropInType {
			case "valid":
				// Create multiple drop-in files to test that they are loaded in the correct order.
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["overwrite_lower_precedence"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
				err = os.WriteFile(filepath.Join(dropInDir, "01-drop-in.conf"), []byte(configTypes["overwrite_higher_precedence"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
				// Create the main config file, to test that the options which are not overwritten by the drop-in files
				// are still present.
				err = os.WriteFile(confPath, []byte(configTypes["valid+optional"]), 0600)
				require.NoError(t, err, "Setup: Failed to write config file")
			case "flows":
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["overwrite_enable_entra_auth"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
			case "unreadable-dir":
				err = os.Chmod(dropInDir, 0000)
				require.NoError(t, err, "Setup: Failed to make drop-in directory unreadable")
			case "unreadable-file":
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["valid"]), 0000)
				require.NoError(t, err, "Setup: Failed to make drop-in file unreadable")
			case "invalid-ini":
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte("=invalid"), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
			case "template":
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["template"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
			case "override-template":
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["override_template"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
			case "override-template-later":
				// 00-drop-in.conf has template placeholders; 01-drop-in.conf overrides them.
				err = os.WriteFile(filepath.Join(dropInDir, "00-drop-in.conf"), []byte(configTypes["template"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
				err = os.WriteFile(filepath.Join(dropInDir, "01-drop-in.conf"), []byte(configTypes["override_template"]), 0600)
				require.NoError(t, err, "Setup: Failed to write drop-in file")
			}

			configProvider := tc.provider
			if configProvider == nil {
				configProvider = p
			}
			cfg, err := parseConfigFromPath(confPath, configProvider, tc.allowLegacyConfig, nil)
			if tc.wantErr {
				require.Error(t, err)
				if tc.wantErrContains != "" {
					require.ErrorContains(t, err, tc.wantErrContains)
				}
				if tc.wantErrContainsDropInConfigPath {
					require.ErrorContains(t, err, filepath.Join(dropInDir, "00-drop-in.conf"))
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, cfg.provider, configProvider)

			outDir := t.TempDir()
			// Write the names and values of all fields in the config to a file. We can't use the json or yaml
			// packages because they can't access unexported fields.
			var fields []string
			val := reflect.ValueOf(&cfg).Elem()
			typ := reflect.TypeOf(&cfg).Elem()
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				if _, ok := ignoredFields[field.Name]; ok {
					continue
				}
				fieldValue := val.Field(i)
				if field.PkgPath != "" {
					//nolint: gosec // We are using unsafe to access unexported fields for testing purposes
					fieldValue = reflect.NewAt(fieldValue.Type(), unsafe.Pointer(fieldValue.UnsafeAddr())).Elem()
				}
				fields = append(fields, fmt.Sprintf("%s=%v", field.Name, fieldValue))
			}
			err = os.WriteFile(filepath.Join(outDir, "config.txt"), []byte(strings.Join(fields, "\n")), 0600)
			require.NoError(t, err)

			golden.CheckOrUpdateFileTree(t, outDir)
		})
	}
}

func TestParseFlowsConfigDefaults(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		registerDevice bool
		omitFlows      bool
		flows          string
		want           flowsConfig
	}{
		"Entra_auth_follows_register_device_when_section_is_omitted": {
			registerDevice: true,
			omitFlows:      true,
			want:           flowsConfig{DeviceAuth: true, EntraAuth: true},
		},
		"Entra_auth_is_disabled_when_register_device_is_disabled": {
			omitFlows: true,
			want:      flowsConfig{DeviceAuth: true, EntraAuth: false},
		},
		"Explicit_false_overrides_register_device": {
			registerDevice: true,
			flows:          "entra_auth = false",
			want:           flowsConfig{DeviceAuth: true, EntraAuth: false},
		},
		"Explicit_true_overrides_register_device": {
			flows: "entra_auth = true",
			want:  flowsConfig{DeviceAuth: true, EntraAuth: true},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			flowsSection := fmt.Sprintf("\n[flows]\n%s", tc.flows)
			if tc.omitFlows {
				flowsSection = ""
			}
			config := fmt.Sprintf(`
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[msentraid]
register_device = %t

%s
`, tc.registerDevice, flowsSection)
			cfg, err := parseConfig(configFile{content: []byte(config)}, nil, &testutils.MockProvider{}, false)
			require.NoError(t, err)
			require.Equal(t, tc.want, cfg.flows)
		})
	}
}

func TestParseFlowsConfigErrorUsesProviderSupportedModes(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"all supported flows disabled": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = false
entra_auth = false
`,
		"unsupported flow enabled": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = false
entra_auth = true
`,
	}

	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := parseConfig(configFile{content: []byte(config)}, nil, google.New(), false)
			require.ErrorContains(t, err, `the "device_code" flow must be enabled`)
		})
	}
}

func TestLegacyConfigValidationWarningsAndFallbacks(t *testing.T) {
	p := &testutils.MockProvider{}
	config := configFile{
		path: "broker.conf",
		content: []byte(`
unsectioned_key = ignored

[oidc]
issuer = https://issuer.url.com
client_id = client_id
force_access_check_with_provider = invalid
unknown_oidc_key = ignored

[msentraid]
register_device = invalid

[users]
allowed_users = ALL
unknown_users_key = ignored

[unknown_section]
some_key = ignored
`),
	}
	dropIns := []configFile{{
		path: "broker.conf.d/10-extra.conf",
		content: []byte(`
[oidc]
unknown_drop_in_key = ignored
force_provider_authentication = invalid

[unknown_drop_in_section]
some_key = ignored

[flows]
device_code = invalid
entra_auth = invalid
`),
	}}

	var warnings []string
	log.SetHandler(func(_ context.Context, level log.Level, format string, args ...interface{}) {
		if level >= log.WarnLevel {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		}
	})
	t.Cleanup(func() {
		log.SetHandler(nil)
	})

	cfg, err := parseConfig(config, dropIns, p, true)
	require.NoError(t, err)
	require.False(t, cfg.forceAccessCheckWithProvider)
	require.False(t, cfg.registerDevice)
	require.Equal(t, flowsConfig{DeviceAuth: true, EntraAuth: false}, cfg.flows)
	require.True(t, cfg.allUsersAllowed)

	unsupportedFlowConfig := `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[flows]
device_code = false
entra_auth = true
`
	_, err = parseConfig(configFile{path: "broker.conf", content: []byte(unsupportedFlowConfig)}, nil, google.New(), true)
	require.ErrorContains(t, err, `the "device_code" flow must be enabled`)

	invalidEntraAuthConfig := `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[msentraid]
register_device = true

[flows]
entra_auth = invalid
`
	cfg, err = parseConfig(configFile{path: "broker.conf", content: []byte(invalidEntraAuthConfig)}, nil, p, true)
	require.NoError(t, err)
	require.Equal(t, flowsConfig{DeviceAuth: true, EntraAuth: true}, cfg.flows)

	warningText := strings.Join(warnings, "\n")
	for _, warning := range []string{
		"keys outside of any section in config file",
		`unknown key "unknown_oidc_key" in section "oidc"`,
		`unknown key "unknown_users_key" in section "users"`,
		`unknown section "unknown_section"`,
		`unknown key "unknown_drop_in_key" in section "oidc"`,
		`unknown section "unknown_drop_in_section"`,
		`error parsing 'force_access_check_with_provider'`,
		`error parsing 'force_provider_authentication'`,
		`error parsing 'register_device'`,
		`error parsing 'device_code' in config file`,
		`error parsing 'entra_auth' in config file`,
	} {
		require.Contains(t, warningText, warning)
	}
}

func TestLegacyConfigModeKeepsPreviouslyFatalErrorsFatal(t *testing.T) {
	t.Parallel()

	p := &testutils.MockProvider{}

	_, err := parseConfig(configFile{path: "broker.conf", content: []byte("=invalid")}, nil, p, true)
	require.ErrorContains(t, err, "error in config file")

	disabledConfig := configTypes["valid+flows_disabled"]
	_, err = parseConfig(configFile{path: "broker.conf", content: []byte(disabledConfig)}, nil, p, true)
	require.ErrorContains(t, err, `the "device_code" flow must be enabled`)

	_, err = parseConfig(configFile{path: "broker.conf", content: []byte(configTypes["template"])}, nil, p, true)
	require.ErrorContains(t, err, "unedited template placeholder")

	missingPath := filepath.Join(t.TempDir(), "missing.conf")
	_, err = parseConfigFromPath(missingPath, p, true, nil)
	require.ErrorContains(t, err, "could not open config file")

	requiredValuePath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(requiredValuePath, []byte(`
[oidc]
issuer = https://issuer.url.com
`), 0600))
	_, err = New(Config{
		ConfigFile:        requiredValuePath,
		DataDir:           t.TempDir(),
		AllowLegacyConfig: true,
	}, 1)
	require.ErrorContains(t, err, "client ID is required and was not provided")
}

func TestStrictValidationAppliesToDropInFiles(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		content string
		wantErr string
	}{
		"unknown section": {
			content: "[future]\nkey = value\n",
			wantErr: `unknown section "future"`,
		},
		"unknown key": {
			content: "[oidc]\nfuture_key = value\n",
			wantErr: `unknown key "future_key"`,
		},
		"invalid boolean": {
			content: "[oidc]\nforce_access_check_with_provider = invalid\n",
			wantErr: "error parsing 'force_access_check_with_provider'",
		},
		"invalid flow boolean": {
			content: "[flows]\ndevice_code = invalid\n",
			wantErr: "error parsing 'device_code'",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := parseConfig(
				configFile{path: "broker.conf", content: []byte(configTypes["valid"])},
				[]configFile{{path: "broker.conf.d/10-extra.conf", content: []byte(tc.content)}},
				&testutils.MockProvider{},
				false,
			)
			require.ErrorContains(t, err, tc.wantErr)
			require.ErrorContains(t, err, "broker.conf.d/10-extra.conf")
		})
	}
}

func TestStrictValidationAggregatesAllViolations(t *testing.T) {
	t.Parallel()

	_, err := parseConfig(
		configFile{
			path: "broker.conf",
			content: []byte(`
outside_key = ignored

[oidc]
issuer = https://issuer.url.com
client_id = client_id
unknown_oidc_key = ignored
force_access_check_with_provider = invalid

[msentraid]
register_device = invalid

[flows]
device_code = invalid
entra_auth = invalid

[future]
some_key = ignored
`),
		},
		[]configFile{{
			path: "broker.conf.d/10-extra.conf",
			content: []byte(`
[oidc]
force_provider_authentication = invalid

[users]
unknown_users_key = ignored
`),
		}},
		&testutils.MockProvider{},
		false,
	)

	require.Error(t, err)
	for _, violation := range []string{
		"keys outside of any section in config file",
		`unknown key "unknown_oidc_key" in section "oidc"`,
		`error parsing 'force_access_check_with_provider'`,
		`error parsing 'register_device'`,
		`error parsing 'device_code'`,
		`error parsing 'entra_auth'`,
		`unknown section "future"`,
		`error parsing 'force_provider_authentication'`,
		`unknown key "unknown_users_key" in section "users"`,
	} {
		require.ErrorContains(t, err, violation)
	}
	require.ErrorContains(t, err, "broker.conf.d/10-extra.conf")
}

func TestParseConfigReportsLegacyViolations(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(configPath, []byte(configTypes["valid"]+"\n[future]\nkey = value\n"), 0600))

	var calls int
	var reported []error
	_, err := parseConfigFromPath(configPath, &testutils.MockProvider{}, true, func(violations []error) {
		calls++
		reported = append(reported, violations...)
	})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Len(t, reported, 1)
	require.ErrorContains(t, reported[0], `unknown section "future"`)
}

func TestNewBrokersParsesConfigOnce(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(configPath, []byte(configTypes["valid"]+"\n[future]\nkey = value\n"), 0600))

	var calls int
	var reported []error
	brokers, err := NewBrokers(Config{
		ConfigFile:        configPath,
		DataDir:           t.TempDir(),
		AllowLegacyConfig: true,
		ReportConfigViolations: func(violations []error) {
			calls++
			reported = append(reported, violations...)
		},
	}, []string{"Broker", "Broker2", "Broker3"})
	require.NoError(t, err)
	require.Len(t, brokers, 3)
	for i, b := range brokers {
		require.Equal(t, uint(i)+1, b.apiVersion)
	}
	require.Equal(t, 1, calls)
	require.Len(t, reported, 1)
	require.ErrorContains(t, reported[0], `unknown section "future"`)

	require.NoError(t, brokers[0].cfg.registerOwner("", "first-user", ""))
	require.Equal(t, "first-user", brokers[0].cfg.owner)
	require.Equal(t, "first-user", brokers[1].cfg.currentOwner(), "the owner state must be shared across brokers")
	require.NoError(t, brokers[1].cfg.registerOwnerIfNeeded("", "second-user", "", false))
	require.Equal(t, "first-user", brokers[1].cfg.currentOwner(),
		"a later registration through another broker must not replace the owner")
}

func (uc *userConfig) registerOwner(cfgPath, userName, providerID string) error {
	uc.ownerMutex.Lock()
	defer uc.ownerMutex.Unlock()

	return uc.registerOwnerLocked(cfgPath, userName, providerID)
}

func TestFinishAuthConcurrentOwnerRename(t *testing.T) {
	t.Parallel()

	p := &testutils.MockProvider{}
	b := Broker{
		cfg: Config{userConfig: userConfig{
			owner:                 "new-owner",
			ownerAllowed:          true,
			firstUserBecomesOwner: true,
			ownerMutex:            &sync.RWMutex{},
			provider:              p,
		}},
		provider: p,
	}
	start := make(chan struct{})
	results := make(chan string, 16)
	for range cap(results) {
		go func() {
			<-start
			access, _ := b.finishAuth(&session{
				username:           "old-owner",
				unixUsername:       "old-owner",
				expectedProviderID: "owner-id",
				isOffline:          true,
			}, &token.AuthCachedInfo{UserInfo: info.User{
				Name:       "new-owner",
				ProviderID: "owner-id",
			}}, true)
			results <- access
		}()
	}
	close(start)
	for range cap(results) {
		require.Equal(t, AuthGranted, <-results)
	}
	require.Equal(t, "provider-id:owner-id", b.cfg.owner)
}

func TestExplicitAllowedUsersFollowProviderName(t *testing.T) {
	t.Parallel()

	const unixName = "original-user@example.com"
	const renamed = "renamed-user@example.com"
	for name, tc := range map[string]struct {
		providerName string
		allowedName  string
		wantAccess   string
	}{
		"Before_rename": {providerName: unixName, allowedName: unixName, wantAccess: AuthGranted},
		"Stale_entry":   {providerName: renamed, allowedName: unixName, wantAccess: AuthDenied},
		"Updated_entry": {providerName: renamed, allowedName: renamed, wantAccess: AuthGranted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := &testutils.MockProvider{}
			b := Broker{
				cfg: Config{userConfig: userConfig{
					allowedUsers: map[string]struct{}{tc.allowedName: {}},
					owner:        "other-owner@example.com", ownerAllowed: true,
					ownerMutex: &sync.RWMutex{}, provider: p,
				}},
				provider: p,
			}
			access, _ := b.finishAuth(&session{
				username: unixName, unixUsername: unixName,
				expectedProviderID: "saved-user-id", isOffline: true,
			}, &token.AuthCachedInfo{UserInfo: info.User{
				Name: tc.providerName, ProviderID: "saved-user-id",
			}}, false)
			require.Equal(t, tc.wantAccess, access)
		})
	}
}

func TestOwnerRegistrationBindsProviderID(t *testing.T) {
	t.Parallel()

	for _, unixName := range []string{"", "existing-unix-name"} {
		t.Run("UnixName="+unixName, func(t *testing.T) {
			t.Parallel()

			p := &testutils.MockProvider{}
			b := Broker{
				cfg: Config{userConfig: userConfig{
					ownerAllowed: true, firstUserBecomesOwner: true,
					ownerMutex: &sync.RWMutex{}, provider: p, ownerExtraGroups: []string{"sudo"},
				}},
				provider: p,
			}
			authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: "provider-name", ProviderID: "provider-id"}}
			access, _ := b.finishAuth(&session{
				username: "provider-name", unixUsername: unixName, expectedProviderID: "provider-id", isOffline: true,
			}, authInfo, false)
			require.Equal(t, AuthGranted, access)
			require.Equal(t, "provider-id:provider-id", b.cfg.owner)
			require.Contains(t, authInfo.UserInfo.Groups, info.Group{Name: "sudo"})
		})
	}
}

func TestConcurrentOwnerRegistrationBindsOneProviderID(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
	p := &testutils.MockProvider{}
	uc, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
	start := make(chan struct{})
	results := make(chan string, 2)
	for _, name := range []string{"first-user", "second-user"} {
		go func() {
			<-start
			access, _ := b.finishAuth(&session{username: name, isOffline: true},
				&token.AuthCachedInfo{UserInfo: info.User{Name: name, ProviderID: name + "-id"}}, false)
			results <- access
		}()
	}
	close(start)
	require.ElementsMatch(t, []string{AuthGranted, AuthDenied}, []string{<-results, <-results})
	reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.Contains(t, []string{"provider-id:first-user-id", "provider-id:second-user-id"}, reloaded.owner)
	require.Equal(t, reloaded.owner, b.cfg.owner)
}

func TestOwnerProviderID(t *testing.T) {
	t.Parallel()

	for _, allAllowed := range []bool{false, true} {
		for _, providerID := range []string{"Owner-ID", "owner-id", "other-id", ""} {
			t.Run(fmt.Sprintf("All=%t/ID=%s", allAllowed, providerID), func(t *testing.T) {
				t.Parallel()

				p := &testutils.MockProvider{}
				uc, err := parseConfig(configFile{content: []byte(configTypes["valid"] +
					"\n[users]\nowner = provider-id:Owner-ID\nowner_extra_groups = sudo\n")}, nil, p, false)
				require.NoError(t, err)
				require.False(t, uc.firstUserBecomesOwner)
				uc.allUsersAllowed = allAllowed
				b := Broker{cfg: Config{userConfig: uc}, provider: p}
				authInfo := &token.AuthCachedInfo{UserInfo: info.User{
					Name: "current-provider-name", ProviderID: providerID,
				}}
				access, _ := b.finishAuth(&session{
					username: "current-provider-name", unixUsername: "unrelated-unix-name", isOffline: true,
				}, authInfo, false)
				isOwner := providerID == "Owner-ID"
				if isOwner || allAllowed {
					require.Equal(t, AuthGranted, access)
				} else {
					require.Equal(t, AuthDenied, access)
				}
				if isOwner {
					require.Contains(t, authInfo.UserInfo.Groups, info.Group{Name: "sudo"})
				} else {
					require.Empty(t, authInfo.UserInfo.Groups)
				}
				require.Equal(t, "provider-id:Owner-ID", b.cfg.owner)
			})
		}
	}

	_, err := parseConfig(configFile{content: []byte(configTypes["valid"] +
		"\n[users]\nowner = provider-id:\n")}, nil, &testutils.MockProvider{}, false)
	require.ErrorContains(t, err, "owner provider ID must not be empty")
}

func TestNameBasedOwnerUsesProviderUsername(t *testing.T) {
	t.Parallel()

	for _, owner := range []string{"unix-name", "current-name"} {
		for _, providerID := range []string{"owner-id", ""} {
			t.Run(owner+"/ID="+providerID, func(t *testing.T) {
				t.Parallel()

				p := &testutils.MockProvider{}
				b := Broker{
					cfg: Config{userConfig: userConfig{
						owner: owner, ownerAllowed: true, ownerExtraGroups: []string{"sudo"},
						ownerMutex: &sync.RWMutex{}, provider: p,
					}},
					provider: p,
				}
				authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: "current-name", ProviderID: providerID}}
				access, _ := b.finishAuth(&session{
					username: "unix-name", unixUsername: "unix-name",
					expectedProviderID: "owner-id", isOffline: true,
				}, authInfo, true)
				if owner == "current-name" && providerID != "" {
					require.Equal(t, AuthGranted, access)
					require.Equal(t, "provider-id:owner-id", b.cfg.owner)
					require.Contains(t, authInfo.UserInfo.Groups, info.Group{Name: "sudo"})
				} else {
					require.Equal(t, AuthDenied, access)
					require.Equal(t, owner, b.cfg.owner)
					require.Empty(t, authInfo.UserInfo.Groups)
				}
			})
		}
	}
}

func TestOwnerBindingPersists(t *testing.T) {
	t.Parallel()

	for _, layout := range []string{"first-user", "main-config", "generated-drop-in", "admin-drop-in", "symlink", "setgid-directory"} {
		t.Run(layout, func(t *testing.T) {
			t.Parallel()

			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
			target := cfgPath
			switch layout {
			case "main-config", "symlink", "setgid-directory":
				require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]+
					"\n[users]\n#home_base_dir = /home\n## 'owner' specifies the owner of the machine\nowner = current-owner\nextra_groups = users\n"), 0600))
				if layout == "symlink" {
					target = cfgPath + ".target"
					require.NoError(t, os.Rename(cfgPath, target))
					require.NoError(t, os.Symlink(target, cfgPath))
				}
			case "first-user", "generated-drop-in", "admin-drop-in":
				if layout == "first-user" {
					target = filepath.Join(GetDropInDir(cfgPath), ownerAutoRegistrationConfigPath)
					break
				}
				require.NoError(t, os.Mkdir(GetDropInDir(cfgPath), 0700))
				target = filepath.Join(GetDropInDir(cfgPath), ownerAutoRegistrationConfigPath)
				require.NoError(t, os.WriteFile(target, []byte("[users]\nowner = previous-owner\n"), 0600))
				if layout == "admin-drop-in" {
					target = filepath.Join(GetDropInDir(cfgPath), "99-owner.conf")
				}
				require.NoError(t, os.WriteFile(target, []byte("[users]\n#home_base_dir = /home\n## 'owner' specifies the owner of the machine\nowner = current-owner\nextra_groups = users\n"), 0600))
			}
			wantMode := os.FileMode(0600)
			var originalInfo os.FileInfo
			if layout != "first-user" {
				wantMode = 0640
				if layout == "setgid-directory" {
					// Stage under a directory that gives new files a group different from the broker's.
					groups, err := os.Getgroups()
					require.NoError(t, err)
					if os.Geteuid() == 0 {
						groups = append(groups, os.Getegid()+1)
					}
					dir := filepath.Dir(target)
					gid := os.Getegid()
					for _, group := range groups {
						if group != os.Getegid() && os.Chown(dir, -1, group) == nil {
							gid = group
							break
						}
					}
					if gid == os.Getegid() {
						t.Skip("cannot set a different group on the config directory")
					}
					require.NoError(t, os.Chown(target, -1, os.Getegid()))
					require.NoError(t, os.Chmod(dir, 0700|os.ModeSetgid))
					dirInfo, err := os.Stat(dir)
					require.NoError(t, err)
					if dirInfo.Mode()&os.ModeSetgid == 0 {
						t.Skip("config directory does not support group inheritance")
					}
					wantMode |= os.ModeSetgid
				}
				require.NoError(t, os.Chmod(target, wantMode))
				var err error
				originalInfo, err = os.Stat(target)
				require.NoError(t, err)
			}
			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
			authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: "current-owner", ProviderID: "Owner-ID"}}
			access, _ := b.finishAuth(&session{
				username: "old-owner", providerID: "Owner-ID", tokenPath: filepath.Join(t.TempDir(), "token.json"),
			}, authInfo, true)
			require.Equal(t, AuthGranted, access)
			require.Equal(t, "provider-id:Owner-ID", b.cfg.owner)
			content, err := os.ReadFile(target)
			require.NoError(t, err)
			require.Contains(t, string(content), "# Owner name when bound: current-owner\n")
			require.Contains(t, string(content), "# The ID below identifies this account at the identity provider.\n")
			require.Contains(t, string(content), "# The same account remains the owner if its name changes.\n")
			if layout != "first-user" {
				require.Contains(t, string(content), "#home_base_dir = /home\n", "commented-out options must survive the binding")
				require.Contains(t, string(content), "## 'owner' specifies the owner of the machine\n", "comment markers must not be rewritten")
			}
			mainContent, err := os.ReadFile(cfgPath)
			require.NoError(t, err)
			require.Contains(t, string(mainContent), "[oidc]\nissuer = https://issuer.url.com\nclient_id = client_id\n")
			fileInfo, err := os.Stat(target)
			require.NoError(t, err)
			require.Equal(t, wantMode, fileInfo.Mode())
			if originalInfo != nil {
				original, ok := originalInfo.Sys().(*syscall.Stat_t)
				require.True(t, ok)
				stat, ok := fileInfo.Sys().(*syscall.Stat_t)
				require.True(t, ok)
				require.Equal(t, original.Uid, stat.Uid)
				require.Equal(t, original.Gid, stat.Gid)
			}
			if layout == "symlink" {
				info, err := os.Lstat(cfgPath)
				require.NoError(t, err)
				require.NotZero(t, info.Mode()&os.ModeSymlink)
			}
			reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			require.Equal(t, "provider-id:Owner-ID", reloaded.owner)
			require.False(t, reloaded.firstUserBecomesOwner)
			if layout != "first-user" {
				require.Equal(t, []string{"users"}, reloaded.extraGroups)
			}
			b.cfg.userConfig = reloaded
			access, _ = b.finishAuth(&session{username: "renamed-again", isOffline: true},
				&token.AuthCachedInfo{UserInfo: info.User{Name: "renamed-again", ProviderID: "Owner-ID"}}, false)
			require.Equal(t, AuthGranted, access)
			after, err := os.ReadFile(target)
			require.NoError(t, err)
			require.Equal(t, content, after, "a later rename must not rewrite the binding or its historical label")
		})
	}
}

func TestOwnerBindingFromLocalAuthentication(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		changePassword bool
		offline        bool
		cachedIDToken  bool
		wantBinding    bool
	}{
		"offline login":              {offline: true},
		"online password change":     {changePassword: true},
		"refresh with cached claims": {cachedIDToken: true},
		"refresh with UserInfo":      {wantBinding: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const owner = "owner"
			const ownerID = "owner-id"
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "broker.conf")
			before := []byte(configTypes["valid"] + "\n[users]\nowner = owner\nowner_extra_groups = sudo\n")
			require.NoError(t, os.WriteFile(cfgPath, before, 0600))
			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)

			b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p, oidcCfg: oidc.Config{ClientID: uc.clientID}}
			s := &session{username: owner, providerID: ownerID, mode: sessionmode.Login, isOffline: tc.offline}
			setCachePaths(s, dir)
			cached := &token.AuthCachedInfo{
				Token:    &oauth2.Token{RefreshToken: "cached"},
				UserInfo: info.User{Name: owner, ProviderID: ownerID},
			}
			if !tc.offline {
				refreshResponse := `{"access_token":"fresh", "token_type":"Bearer", "refresh_token":"rotated"}`
				tokenHandler := testutils.CustomResponseHandler(refreshResponse)
				if tc.changePassword {
					s.mode = sessionmode.ChangePassword
					tokenHandler = testutils.BadRequestHandler()
				}
				issuerURL, cleanup := testutils.StartMockProviderServer("", nil,
					testutils.WithHandler("/token", tokenHandler),
					testutils.WithHandler("/userinfo", testutils.UserInfoHandler(map[string]interface{}{
						"email": owner, "sub": ownerID, "must-have-claim": "present",
					})))
				t.Cleanup(cleanup)
				s.oidcServer, err = oidc.NewProvider(t.Context(), issuerURL)
				require.NoError(t, err)
				s.oauth2Config = oauth2.Config{ClientID: uc.clientID, Endpoint: s.oidcServer.Endpoint()}
				if tc.cachedIDToken {
					cached.RawIDToken, err = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
						"iss": issuerURL, "aud": uc.clientID, "exp": 9999999999,
						"email": owner, "sub": ownerID, "must-have-claim": "present",
					}).SignedString(testutils.MockKey)
					require.NoError(t, err)
				}
			}
			require.NoError(t, token.CacheAuthInfo(s.tokenPath, cached))
			require.NoError(t, password.HashAndStorePassword("old password", s.passwordPath))

			access, data := b.passwordAuth(t.Context(), s, "old password")
			if tc.changePassword {
				require.Equal(t, AuthNext, access, "%v", data)
				access, data = b.newPassword(s, "new password")
			}
			require.Equal(t, AuthGranted, access, "%v", data)
			if tc.changePassword {
				ok, err := password.CheckPassword("new password", s.passwordPath)
				require.NoError(t, err)
				require.True(t, ok)
			}
			if !tc.offline && !tc.changePassword {
				refreshed, err := token.LoadAuthInfo(s.tokenPath)
				require.NoError(t, err)
				require.Equal(t, "rotated", refreshed.Token.RefreshToken)
			}
			msg, ok := data.(userInfoMessage)
			require.True(t, ok)
			require.Contains(t, msg.UserInfo.Groups, info.Group{Name: "sudo"})
			reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			if tc.wantBinding {
				require.Equal(t, ownerProviderIDPrefix+ownerID, reloaded.currentOwner())
			} else {
				require.Equal(t, owner, reloaded.currentOwner())
				after, err := os.ReadFile(cfgPath)
				require.NoError(t, err)
				require.Equal(t, before, after)
			}
		})
	}
}

func TestOwnerBindingPreservesACL(t *testing.T) {
	t.Parallel()

	for _, location := range []string{"original", "staged"} {
		t.Run(location, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "broker.conf")
			before := []byte(configTypes["valid"] + "\n[users]\nowner = owner\n")
			require.NoError(t, os.WriteFile(cfgPath, before, 0600))

			// An extended Linux POSIX ACL with a named user.
			acl := binary.LittleEndian.AppendUint32(nil, 2)
			for _, entry := range []struct {
				tag, perm uint16
				id        uint32
			}{
				{1, 6, ^uint32(0)},  // user::
				{2, 4, 12345},       // user:12345:
				{4, 0, ^uint32(0)},  // group::
				{16, 4, ^uint32(0)}, // mask::
				{32, 0, ^uint32(0)}, // other::
			} {
				acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
				acl = binary.LittleEndian.AppendUint16(acl, entry.perm)
				acl = binary.LittleEndian.AppendUint32(acl, entry.id)
			}
			path, attribute := cfgPath, "system.posix_acl_access"
			if location == "staged" {
				path, attribute = dir, "system.posix_acl_default"
			}
			err := syscall.Setxattr(path, attribute, acl, 0)
			if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOSYS) {
				t.Skip("filesystem does not support POSIX ACLs")
			}
			require.NoError(t, err)
			original, err := os.Stat(cfgPath)
			require.NoError(t, err)

			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
			access, _ := b.finishAuth(&session{
				username: "owner", providerID: "owner-id", tokenPath: filepath.Join(dir, "token.json"),
			}, &token.AuthCachedInfo{UserInfo: info.User{Name: "owner", ProviderID: "owner-id"}}, true)
			require.Equal(t, AuthGranted, access)
			require.Equal(t, "owner", b.cfg.currentOwner())

			after, err := os.ReadFile(cfgPath)
			require.NoError(t, err)
			require.Equal(t, before, after)
			current, err := os.Stat(cfgPath)
			require.NoError(t, err)
			require.True(t, os.SameFile(original, current), "the original config file must not be replaced")
			if location == "original" {
				got := make([]byte, len(acl))
				n, err := syscall.Getxattr(cfgPath, attribute, got)
				require.NoError(t, err)
				require.Equal(t, acl, got[:n])
			}
		})
	}
}

func TestOwnerBindingPreservesLegacyAccess(t *testing.T) {
	t.Parallel()

	for _, failure := range []string{
		"no-provider-id", "identity-mismatch", "unwritable-config",
		"allowed-user-changes", "owner-flag-changes", "all-flag-changes",
		"extra_groups", "owner_extra_groups", "home_base_dir", "ssh_allowed_suffixes_first_auth",
	} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			if failure == "unwritable-config" && os.Geteuid() == 0 {
				t.Skip("requires directory permissions to be enforced")
			}
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "broker.conf")
			ownerName := "owner"
			var interpolatedSetting string
			switch failure {
			case "allowed-user-changes":
				interpolatedSetting = "allowed_users = OWNER,%(owner)s"
			case "owner-flag-changes":
				ownerName = "OWNER"
				interpolatedSetting = "allowed_users = %(owner)s,provider-id:owner-id"
			case "all-flag-changes":
				ownerName = "ALL"
				interpolatedSetting = "allowed_users = %(owner)s,provider-id:owner-id"
			case "extra_groups", "home_base_dir", "ssh_allowed_suffixes_first_auth":
				interpolatedSetting = failure + " = %(owner)s"
			case "owner_extra_groups":
				interpolatedSetting = "owner_extra_groups = sudo,%(owner)s"
			}
			before := []byte(configTypes["valid"] + "\n[users]\nowner = " + ownerName + "\nowner_extra_groups = sudo\n")
			require.NoError(t, os.WriteFile(cfgPath, before, 0600))
			if interpolatedSetting != "" {
				dropInDir := GetDropInDir(cfgPath)
				require.NoError(t, os.Mkdir(dropInDir, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(dropInDir, "99-policy.conf"),
					[]byte("[users]\n"+interpolatedSetting+"\n"), 0600))
			}
			if failure == "unwritable-config" {
				require.NoError(t, os.Chmod(dir, 0500))       //nolint:gosec // Exercise a failed binding write.
				t.Cleanup(func() { _ = os.Chmod(dir, 0700) }) //nolint:gosec // Restore access for cleanup.
			}
			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
			s := &session{username: ownerName, tokenPath: filepath.Join(t.TempDir(), "token.json")}
			authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: ownerName}}
			if failure != "no-provider-id" {
				s.providerID = "owner-id"
				authInfo.UserInfo.ProviderID = "owner-id"
			}
			if failure == "identity-mismatch" {
				authInfo.UserInfo.ProviderID = "different-id"
			}
			access, _ := b.finishAuth(s, authInfo, true)
			if failure == "identity-mismatch" {
				require.Equal(t, AuthDenied, access)
				require.Empty(t, authInfo.UserInfo.Groups)
			} else {
				require.Equal(t, AuthGranted, access)
				require.Contains(t, authInfo.UserInfo.Groups, info.Group{Name: "sudo"})
				if failure == "extra_groups" || failure == "owner_extra_groups" {
					require.Contains(t, authInfo.UserInfo.Groups, info.Group{Name: ownerName})
				}
			}
			require.Equal(t, p.NormalizeUsername(ownerName), b.cfg.owner)
			after, err := os.ReadFile(cfgPath)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestOwnerRegistrationRoundTripsINISpecialValues(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		username   string
		providerID string
		wantOwner  string
	}{
		{name: "provider_id_interpolation", username: "owner@example.com", providerID: "sub-%(client_id)s", wantOwner: "provider-id:sub-%(client_id)s"},
		{name: "provider_id_angle_brackets", username: "owner@example.com", providerID: "sub-<tag>", wantOwner: "provider-id:sub-<tag>"},
		{name: "username_angle_brackets", username: "owner<tag>@example.com", providerID: "", wantOwner: "owner<tag>@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)

			b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
			access, _ := b.finishAuth(&session{username: tc.username, isOffline: true},
				&token.AuthCachedInfo{UserInfo: info.User{Name: tc.username, ProviderID: tc.providerID}}, true)
			require.Equal(t, AuthGranted, access)
			require.Equal(t, tc.wantOwner, b.cfg.currentOwner())

			reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			require.Equal(t, tc.wantOwner, reloaded.currentOwner())
		})
	}
}

func TestLegacyOwnerInterpolation(t *testing.T) {
	t.Parallel()

	p := &testutils.MockProvider{}
	cfgPath := filepath.Join(t.TempDir(), "broker.conf")
	before := []byte(configTypes["valid"] +
		"\n[users]\nowner = alice%(ssh_allowed_suffixes_first_auth)s\nssh_allowed_suffixes_first_auth = @example.com\n")
	require.NoError(t, os.WriteFile(cfgPath, before, 0600))
	uc, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", uc.owner, "legacy owner interpolation must still resolve")

	b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
	authInfo := &token.AuthCachedInfo{UserInfo: info.User{Name: "alice@example.com", ProviderID: "owner-id"}}
	access, _ := b.finishAuth(&session{
		username: "alice@example.com", providerID: "owner-id",
		tokenPath: filepath.Join(t.TempDir(), "token.json"),
	}, authInfo, true)
	require.Equal(t, AuthGranted, access)
	require.Equal(t, ownerProviderIDPrefix+"owner-id", b.cfg.currentOwner())

	reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.Equal(t, ownerProviderIDPrefix+"owner-id", reloaded.currentOwner())
	b.cfg.userConfig = reloaded
	access, _ = b.finishAuth(&session{username: "alice@example.com", providerID: "owner-id"}, authInfo, false)
	require.Equal(t, AuthGranted, access)
}

func TestCommitOwnerConfigFileRejectsStaleMigration(t *testing.T) {
	t.Parallel()

	stage := func(t *testing.T, dir, content string) string {
		t.Helper()
		f, err := os.CreateTemp(dir, "owner-stage-")
		require.NoError(t, err)
		_, err = f.WriteString(content)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		return f.Name()
	}

	t.Run("in_place_edit", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target := filepath.Join(dir, "broker.conf")
		original := []byte("[users]\nowner = old-owner\n")
		require.NoError(t, os.WriteFile(target, original, 0600))
		originalInfo, err := os.Stat(target)
		require.NoError(t, err)

		adminContent := []byte("[users]\nowner = admin-edit\n")
		require.NoError(t, os.WriteFile(target, adminContent, 0600))
		staged := stage(t, dir, "[users]\nowner = bound-owner\n")
		err = commitOwnerConfigFile(staged, target, original, originalInfo)
		require.ErrorContains(t, err, "owner configuration changed before binding")
		got, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, adminContent, got, "administrator edit must survive")
	})

	t.Run("replacement", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target := filepath.Join(dir, "broker.conf")
		original := []byte("[users]\nowner = old-owner\n")
		require.NoError(t, os.WriteFile(target, original, 0600))
		originalInfo, err := os.Stat(target)
		require.NoError(t, err)

		adminContent := []byte("[users]\nowner = admin-replacement\n")
		replacement := filepath.Join(dir, "admin-replacement")
		require.NoError(t, os.WriteFile(replacement, adminContent, 0600))
		require.NoError(t, os.Rename(replacement, target))
		staged := stage(t, dir, "[users]\nowner = bound-owner\n")
		err = commitOwnerConfigFile(staged, target, original, originalInfo)
		require.ErrorContains(t, err, "owner configuration changed before binding")
		got, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, adminContent, got, "administrator replacement must survive")
	})

	t.Run("competing_creation", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target := filepath.Join(dir, "broker.conf")
		adminContent := []byte("[users]\nowner = admin-created\n")
		require.NoError(t, os.WriteFile(target, adminContent, 0600))
		staged := stage(t, dir, "[users]\nowner = bound-owner\n")
		err := commitOwnerConfigFile(staged, target, nil, nil)
		require.ErrorContains(t, err, "owner is already registered on disk")
		got, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, adminContent, got, "competing creation must survive")
	})
}

func TestDeniedUserDoesNotBindExistingOwner(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "broker.conf")
	before := []byte(configTypes["valid"] + "\n[users]\nallowed_users = other-user\nowner = bound-owner\n")
	require.NoError(t, os.WriteFile(cfgPath, before, 0600))
	p := &testutils.MockProvider{}
	uc, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: uc}, provider: p}
	access, _ := b.finishAuth(&session{
		username: "bound-owner", unixUsername: "bound-owner",
		expectedProviderID: "owner-id", isOffline: true,
	}, &token.AuthCachedInfo{UserInfo: info.User{Name: "bound-owner", ProviderID: "owner-id"}}, true)
	require.Equal(t, AuthDenied, access)
	require.Equal(t, "bound-owner", b.cfg.owner)
	after, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.Equal(t, before, after, "a denied user must not rewrite the owner binding")
}

func TestOwnerReassignmentAfterBinding(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
	p := &testutils.MockProvider{}
	uc, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.NoError(t, uc.registerOwner(cfgPath, "old-owner", "old-id"))
	ownerPath := filepath.Join(GetDropInDir(cfgPath), ownerAutoRegistrationConfigPath)
	require.NoError(t, os.WriteFile(ownerPath, []byte("[users]\nowner = new-owner\n"), 0600))

	reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	b := Broker{cfg: Config{ConfigFile: cfgPath, userConfig: reloaded}, provider: p}
	access, _ := b.finishAuth(&session{username: "new-owner", providerID: "new-id", tokenPath: filepath.Join(t.TempDir(), "token.json")},
		&token.AuthCachedInfo{UserInfo: info.User{Name: "new-owner", ProviderID: "new-id"}}, true)
	require.Equal(t, AuthGranted, access)
	reloaded, err = parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.Equal(t, "provider-id:new-id", reloaded.owner)
}

func TestOwnerRegistrationDoesNotOverwriteExplicitlyDisabledOnDiskConfig(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "broker.conf")
	require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
	p := &testutils.MockProvider{}
	uc, err := parseConfigFromPath(cfgPath, p, false, nil)
	require.NoError(t, err)
	require.True(t, uc.shouldRegisterOwner())

	// Administrator disables auto-registration on disk before restarting the broker.
	require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]+"\n[users]\nowner =\n"), 0600))
	err = uc.registerOwner(cfgPath, "first-user", "provider-id-1")
	require.ErrorContains(t, err, "disabled on disk")
	require.NoFileExists(t, filepath.Join(GetDropInDir(cfgPath), ownerAutoRegistrationConfigPath))
}

func TestOwnerRegistrationUpdatesExistingOwnerlessDropIn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		existing string
		kept     []string
	}{
		{name: "empty_file"},
		{name: "comments_only", existing: "# keep this admin comment\n", kept: []string{"# keep this admin comment"}},
		{name: "users_section_without_owner", existing: "# keep this comment\n[users]\n# owner placeholder\n",
			kept: []string{"# keep this comment", "[users]", "# owner placeholder"}},
		{name: "users_section_with_setting", existing: "[users]\nallowed_users = OWNER\n",
			kept: []string{"[users]", "allowed_users = OWNER"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
			dropInDir := GetDropInDir(cfgPath)
			require.NoError(t, os.Mkdir(dropInDir, 0700))
			ownerPath := filepath.Join(dropInDir, ownerAutoRegistrationConfigPath)
			require.NoError(t, os.WriteFile(ownerPath, []byte(tc.existing), 0600))
			//nolint:gosec // G302 /etc/broker config files use group-readable mode 0640.
			require.NoError(t, os.Chmod(ownerPath, 0640))

			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			require.True(t, uc.shouldRegisterOwner())
			require.NoError(t, uc.registerOwner(cfgPath, "first-user", "provider-id-1"))

			got, err := os.ReadFile(ownerPath)
			require.NoError(t, err)
			for _, kept := range tc.kept {
				require.Contains(t, string(got), kept)
			}
			require.Contains(t, string(got), "# Owner name when bound: first-user\n")
			require.Contains(t, string(got), "# The ID below identifies this account at the identity provider.\n")
			require.Contains(t, string(got), `owner = """provider-id:provider-id-1"""`)
			info, err := os.Stat(ownerPath)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0640), info.Mode().Perm())

			reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			require.Equal(t, ownerProviderIDPrefix+"provider-id-1", reloaded.owner)
		})
	}
}

func TestOwnerRegistrationWithProviderIDSurvivesReload(t *testing.T) {
	t.Parallel()

	for _, owner := range []string{"", "old-owner"} {
		t.Run("Owner="+owner, func(t *testing.T) {
			t.Parallel()

			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			config := configTypes["valid"]
			if owner != "" {
				config += "\n[users]\nowner = " + owner + "\n"
			}
			require.NoError(t, os.WriteFile(cfgPath, []byte(config), 0600))
			p := &testutils.MockProvider{}
			uc, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			const providerID = "Case-Sensitive/ID#;`quoted"
			const name = `owner"""#;name`
			require.NoError(t, uc.registerOwner(cfgPath, name, providerID))
			reloaded, err := parseConfigFromPath(cfgPath, p, false, nil)
			require.NoError(t, err)
			require.Equal(t, ownerProviderIDPrefix+providerID, reloaded.owner)
		})
	}
}

var testParseUserConfigTypes = map[string]string{
	"All_are_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = ALL
owner = machine_owner
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Only_owner_is_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = OWNER
owner = machine_owner
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"By_default_only_owner_is_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
owner = machine_owner
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Only_owner_is_allowed_but_is_unset": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Only_owner_is_allowed_but_is_empty": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
owner =
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Users_u1_and_u2_are_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = u1,u2
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Unset_owner_and_u1_is_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = OWNER,u1
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Set_owner_and_u1_is_allowed": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = OWNER,u1
owner = machine_owner
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
	"Support_old_suffixes_key": `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
allowed_users = ALL
owner = machine_owner
home_base_dir = /home
ssh_allowed_suffixes_first_auth = @issuer.url.com
`,
}

func TestParseUserConfig(t *testing.T) {
	t.Parallel()
	p := &testutils.MockProvider{}

	tests := map[string]struct {
		wantAllUsersAllowed       bool
		wantOwnerAllowed          bool
		wantFirstUserBecomesOwner bool
		wantOwner                 string
		wantAllowedUsers          []string
	}{
		"All_are_allowed":                    {wantAllUsersAllowed: true, wantOwner: "machine_owner"},
		"Only_owner_is_allowed":              {wantOwnerAllowed: true, wantOwner: "machine_owner"},
		"By_default_only_owner_is_allowed":   {wantOwnerAllowed: true, wantOwner: "machine_owner"},
		"Only_owner_is_allowed_but_is_unset": {wantOwnerAllowed: true, wantFirstUserBecomesOwner: true},
		"Only_owner_is_allowed_but_is_empty": {wantOwnerAllowed: true},
		"Users_u1_and_u2_are_allowed":        {wantAllowedUsers: []string{"u1", "u2"}},
		"Unset_owner_and_u1_is_allowed": {
			wantOwnerAllowed:          true,
			wantFirstUserBecomesOwner: true,
			wantAllowedUsers:          []string{"u1"},
		},
		"Set_owner_and_u1_is_allowed": {
			wantOwnerAllowed: true,
			wantOwner:        "machine_owner",
			wantAllowedUsers: []string{"u1"},
		},
		"Support_old_suffixes_key": {wantAllUsersAllowed: true, wantOwner: "machine_owner"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			outDir := t.TempDir()
			confPath := filepath.Join(outDir, "broker.conf")

			err := os.WriteFile(confPath, []byte(testParseUserConfigTypes[name]), 0600)
			require.NoError(t, err, "Setup: Failed to write config file")

			dropInDir := GetDropInDir(confPath)
			err = os.Mkdir(dropInDir, 0700)
			require.NoError(t, err, "Setup: Failed to create drop-in directory")

			cfg, err := parseConfigFromPath(confPath, p, false, nil)

			// convert the allowed users array to a map
			allowedUsersMap := map[string]struct{}{}
			for _, k := range tc.wantAllowedUsers {
				allowedUsersMap[k] = struct{}{}
			}

			require.Equal(t, tc.wantAllUsersAllowed, cfg.allUsersAllowed)
			require.Equal(t, tc.wantOwnerAllowed, cfg.ownerAllowed)
			require.Equal(t, tc.wantOwner, cfg.owner)
			require.Equal(t, tc.wantFirstUserBecomesOwner, cfg.firstUserBecomesOwner)
			require.Equal(t, allowedUsersMap, cfg.allowedUsers)

			require.NoError(t, err)
			golden.CheckOrUpdateFileTree(t, outDir)
		})
	}
}

func TestRegisterOwner(t *testing.T) {
	t.Parallel()

	p := &testutils.MockProvider{}
	userName := "owner_name"

	tests := map[string]struct {
		preCreateDropInDir     bool
		dropInDirBlockedByFile bool
		wantErr                string
	}{
		"Drop_in_dir_already_exists": {preCreateDropInDir: true},
		"Drop_in_dir_missing":        {},
		"Drop_in_dir_creation_fails": {dropInDirBlockedByFile: true, wantErr: "failed to create drop-in directory"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			outDir := t.TempDir()
			confPath := filepath.Join(outDir, "broker.conf")

			err := os.WriteFile(confPath, []byte(configTypes["valid"]), 0600)
			require.NoError(t, err, "Setup: Failed to write config file")

			dropInDir := GetDropInDir(confPath)
			if tc.preCreateDropInDir {
				err = os.Mkdir(dropInDir, 0700)
				require.NoError(t, err, "Setup: Failed to create drop-in directory")
			}
			if tc.dropInDirBlockedByFile {
				// Place a regular file where the directory would be created, so MkdirAll fails.
				err = os.WriteFile(dropInDir, []byte{}, 0600)
				require.NoError(t, err, "Setup: Failed to create blocking file")
			}

			cfg := userConfig{firstUserBecomesOwner: true, ownerAllowed: true, provider: p, ownerMutex: &sync.RWMutex{}}
			err = cfg.registerOwner(confPath, userName, "")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)

			require.Equal(t, cfg.owner, userName)
			require.Equal(t, cfg.firstUserBecomesOwner, false)

			golden.CheckOrUpdateFileTree(t, outDir)
		})
	}
}

func TestRegisterOwnerSurvivesReload(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"owner#name", "owner;name", `owner"""name`, "owner`name", `owner\`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
			uc, err := parseConfigFromPath(cfgPath, &testutils.MockProvider{}, false, nil)
			require.NoError(t, err)
			require.NoError(t, uc.registerOwner(cfgPath, name, ""))
			reloaded, err := parseConfigFromPath(cfgPath, uc.provider, false, nil)
			require.NoError(t, err)
			require.Equal(t, name, reloaded.owner)
			require.False(t, reloaded.firstUserBecomesOwner)
		})
	}
}

func TestRegisterOwnerReplacesMultilineDeclaration(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		bom         string
		declaration string
		wantOld     string
	}{
		"quoted_key_multiline":   {declaration: "\"owner\" = \"\"\"old\nowner\"\"\"", wantOld: "old\nowner"},
		"backtick_multiline":     {declaration: "owner = `old\nowner`", wantOld: "old\nowner"},
		"backslash_continuation": {declaration: "owner = old\\\nowner", wantOld: "oldowner"},
		"utf8_bom":               {bom: "\uFEFF", declaration: "owner = old-owner", wantOld: "old-owner"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			const oidc = "\n[oidc]\nissuer = https://issuer.url.com\nclient_id = client_id\n"
			content := tc.bom + "[users]\n# keep this comment\n" + tc.declaration + "\n# keep this comment too\n" + oidc
			require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0600))
			uc, err := parseConfigFromPath(cfgPath, &testutils.MockProvider{}, false, nil)
			require.NoError(t, err)
			require.Equal(t, tc.wantOld, uc.owner)

			require.NoError(t, uc.registerOwner(cfgPath, "new-owner", "new-id"))
			reloaded, err := parseConfigFromPath(cfgPath, uc.provider, false, nil)
			require.NoError(t, err)
			require.Equal(t, ownerProviderIDPrefix+"new-id", reloaded.owner)

			updated, err := os.ReadFile(cfgPath)
			require.NoError(t, err)
			want := tc.bom + "[users]\n# keep this comment\n" +
				"# Owner name when bound: new-owner\n" +
				"# The ID below identifies this account at the identity provider.\n" +
				"# The same account remains the owner if its name changes.\n" +
				"owner = \"\"\"provider-id:new-id\"\"\"\n" +
				"# keep this comment too\n" + oidc
			require.Equal(t, want, string(updated))
		})
	}
}

func TestRegisterOwnerKeepsExistingConfigurationOnFailure(t *testing.T) {
	t.Parallel()

	for _, failure := range []string{"later-drop-in", "unwritable-directory"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			if failure == "unwritable-directory" && os.Geteuid() == 0 {
				t.Skip("requires directory permissions to be enforced")
			}
			cfgPath := filepath.Join(t.TempDir(), "broker.conf")
			require.NoError(t, os.WriteFile(cfgPath, []byte(configTypes["valid"]), 0600))
			uc, err := parseConfigFromPath(cfgPath, &testutils.MockProvider{}, false, nil)
			require.NoError(t, err)
			require.NoError(t, uc.registerOwner(cfgPath, "old-owner", ""))
			dropInDir := GetDropInDir(cfgPath)
			ownerPath := filepath.Join(dropInDir, ownerAutoRegistrationConfigPath)
			before, err := os.ReadFile(ownerPath)
			require.NoError(t, err)
			if failure == "later-drop-in" {
				require.NoError(t, os.WriteFile(filepath.Join(dropInDir, "99-owner.conf"), []byte("[users]\nowner = old-owner\n"), 0600))
			} else {
				require.NoError(t, os.Chmod(dropInDir, 0500))       //nolint:gosec // Exercise a failed owner-file write.
				t.Cleanup(func() { _ = os.Chmod(dropInDir, 0700) }) //nolint:gosec // Restore directory access for cleanup.
			}
			require.Error(t, uc.registerOwner(cfgPath, "new-owner", ""))
			after, err := os.ReadFile(ownerPath)
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, "old-owner", uc.owner)
			reloaded, err := parseConfigFromPath(cfgPath, uc.provider, false, nil)
			require.NoError(t, err)
			require.Equal(t, "old-owner", reloaded.owner)
			require.False(t, reloaded.firstUserBecomesOwner)
		})
	}
}

func TestRegisterOwnerRejectsInvalidChars(t *testing.T) {
	t.Parallel()

	p := &testutils.MockProvider{}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "broker.conf")
	require.NoError(t, os.WriteFile(cfgPath,
		[]byte("[oidc]\nissuer = https://issuer.url.com\nclient_id = client_id\n"), 0600))

	uc := userConfig{provider: p, ownerMutex: &sync.RWMutex{}}

	tests := map[string]struct {
		username string
	}{
		"newline_injection": {username: "attacker@evil.test\nallowed_users = ALL\nowner_extra_groups = sudo"},
		"carriage_return":   {username: "user@x.com\ralert"},
		"nul_byte":          {username: "user@x.com\x00evil"},
		"bell_char":         {username: "user@x.com\x07evil"},
		"escape_char":       {username: "user@x.com\x1bevil"},
		"line_separator":    {username: "user@x.com\u2028evil"},
		"zero_width_space":  {username: "user\u200bname"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := uc.registerOwner(cfgPath, tc.username, "")
			require.ErrorContains(t, err, "invalid characters")
			err = uc.registerOwner(cfgPath, "owner", tc.username)
			require.ErrorContains(t, err, "invalid characters")
		})
	}
}

func TestParseConfigUnknownSettings(t *testing.T) {
	t.Parallel()
	p := &testutils.MockProvider{}

	tests := map[string]struct {
		config  string
		wantErr string
	}{
		"No_error_for_valid_config": {
			config: configTypes["valid"],
		},
		"No_error_for_valid_config_with_optional_values": {
			config: configTypes["valid+optional"],
		},
		"No_error_for_valid_config_with_old_force_provider_authentication_key": {
			config: `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
force_provider_authentication = true
`,
		},
		"Error_for_unknown_section": {
			config: `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[unknown_section]
some_key = some_value
`,
			wantErr: `unknown section "unknown_section" in config file`,
		},
		"Error_for_unknown_key_in_oidc_section": {
			config: `
[oidc]
issuer = https://issuer.url.com
client_id = client_id
unknown_key = some_value
`,
			wantErr: `unknown key "unknown_key" in section "oidc" in config file`,
		},
		"Error_for_unknown_key_in_users_section": {
			config: `
[oidc]
issuer = https://issuer.url.com
client_id = client_id

[users]
unknown_key = some_value
`,
			wantErr: `unknown key "unknown_key" in section "users" in config file`,
		},
		"Error_for_key_outside_any_section": {
			config: `
owner = someuser

[oidc]
issuer = https://issuer.url.com
client_id = client_id
`,
			wantErr: `keys outside of any section in config file`,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			confPath := filepath.Join(t.TempDir(), "broker.conf")
			err := os.WriteFile(confPath, []byte(tc.config), 0600)
			require.NoError(t, err, "Setup: Failed to write config file")

			_, err = parseConfigFromPath(confPath, p, false, nil)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestBrokerConfFilesHaveNoUnknownSettings(t *testing.T) {
	t.Parallel()
	p := &testutils.MockProvider{}

	confFiles := map[string]struct {
		path      string
		wantFlows flowsConfig
	}{
		"google": {
			path:      "../../conf/variants/google/broker.conf",
			wantFlows: defaultFlowsConfig(false),
		},
		"msentraid": {
			path:      "../../conf/variants/msentraid/broker.conf",
			wantFlows: defaultFlowsConfig(false),
		},
		"oidc": {
			path:      "../../conf/variants/oidc/broker.conf",
			wantFlows: defaultFlowsConfig(false),
		},
	}

	for name, tc := range confFiles {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			content, err := os.ReadFile(tc.path)
			require.NoError(t, err, "Setup: Failed to read broker.conf")

			// Replace template placeholders with valid dummy values so that
			// parseConfig does not fail on the placeholder check.
			replaced := strings.NewReplacer(
				"<CLIENT_ID>", "test-client-id",
				"<CLIENT_SECRET>", "test-client-secret",
				"<ISSUER_URL>", "https://example.com",
				"<ISSUER_ID>", "test-issuer-id",
			).Replace(string(content))

			confPath := filepath.Join(t.TempDir(), "broker.conf")
			err = os.WriteFile(confPath, []byte(replaced), 0600)
			require.NoError(t, err, "Setup: Failed to write config file")

			cfg, err := parseConfigFromPath(confPath, p, false, nil)
			require.NoError(t, err, "The %s broker.conf should not have unknown settings", name)
			require.Equal(t, tc.wantFlows, cfg.flows, "The %s broker.conf should use the expected flow defaults", name)
		})
	}
}

func FuzzParseConfig(f *testing.F) {
	p := &testutils.MockProvider{}
	f.Fuzz(func(t *testing.T, a []byte) {
		_, _ = parseConfig(configFile{content: a}, nil, p, false)
	})
}
