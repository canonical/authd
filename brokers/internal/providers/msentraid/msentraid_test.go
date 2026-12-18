//go:build withmsentraid

package msentraid_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/providers/msentraid"
	"github.com/canonical/authd/brokers/internal/providers/msentraid/himmelblau"
	"github.com/canonical/authd/brokers/internal/testutils"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/canonical/authd/internal/testutils/golden"
	"github.com/canonical/authd/log"
	"github.com/golang-jwt/jwt/v5"
	msgraphmodels "github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

var discoveryURLMu sync.RWMutex

func TestNew(t *testing.T) {
	p := msentraid.New()

	require.NotEmpty(t, p, "New should return a non-empty provider")
}

func TestParseUnixID(t *testing.T) {
	t.Parallel()

	// The Graph SDK stores extension property numbers as *float64, and String or
	// Boolean typed properties as *string or *bool. The fixtures use those shapes.
	stringValue := "1001"
	boolValue := true

	tests := map[string]struct {
		value   any
		want    *uint32
		wantErr bool
	}{
		"Nil_pointer":                    {value: (*float64)(nil)},
		"Pointer_to_integer":             {value: new(float64(1001)), want: new(uint32(1001))},
		"Max_int32_is_accepted":          {value: new(float64(math.MaxInt32)), want: new(uint32(math.MaxInt32))},
		"Negative_is_rejected":           {value: new(float64(-1)), wantErr: true},
		"Zero_is_rejected":               {value: new(float64(0)), wantErr: true},
		"Fraction_is_rejected":           {value: new(float64(1001.5)), wantErr: true},
		"Too_large_is_rejected":          {value: new(float64(2147483648)), wantErr: true},
		"Far_too_large_is_rejected":      {value: new(1e100), wantErr: true},
		"Reserved_65534":                 {value: new(float64(65534)), wantErr: true},
		"Reserved_65535":                 {value: new(float64(65535)), wantErr: true},
		"Before_systemd_dynamic_range":   {value: new(float64(61183)), want: new(uint32(61183))},
		"Start_of_systemd_dynamic_range": {value: new(float64(61184)), wantErr: true},
		"End_of_systemd_dynamic_range":   {value: new(float64(65519)), wantErr: true},
		"After_systemd_dynamic_range":    {value: new(float64(65520)), want: new(uint32(65520))},
		"Bare_float64_is_rejected":       {value: float64(1001), wantErr: true},
		"String_property_is_rejected":    {value: &stringValue, wantErr: true},
		"Bool_property_is_rejected":      {value: &boolValue, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := msentraid.ParseUnixID(tc.value)
			if tc.wantErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestProcessSecurityGroupsWithGID(t *testing.T) {
	t.Parallel()

	makeGroup := func(id, name string, gid any) msgraphmodels.Groupable {
		group := msgraphmodels.NewGroup()
		group.SetId(&id)
		group.SetDisplayName(&name)
		securityEnabled := true
		group.SetSecurityEnabled(&securityEnabled)
		group.SetAdditionalData(map[string]any{"extension_gidNumber": gid})
		return group
	}

	t.Run("Valid_remote_and_local_groups", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("remote-id", "Engineering", new(float64(2001))),
			makeGroup("local-id", "linux-sudo", new(float64(9999))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 2)
		require.Equal(t, "engineering", groups[0].Name)
		require.Equal(t, "remote-id", groups[0].UGID)
		require.NotNil(t, groups[0].GID)
		require.Equal(t, uint32(2001), *groups[0].GID)
		require.Equal(t, info.Group{Name: "sudo"}, groups[1])
	})

	t.Run("Conflicting_duplicate_GIDs_are_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("second", "engineering", new(float64(2002))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		require.Nil(t, groups[0].GID)
	})

	t.Run("Equal_GIDs_for_distinct_groups_with_the_same_name_are_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("second", "engineering", new(float64(2001))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Equal(t, []info.Group{{Name: "engineering", UGID: "first"}}, groups)
	})

	t.Run("Same_group_returned_twice_keeps_its_GID", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("first", "Engineering", new(float64(2001))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		require.Equal(t, uint32(2001), *groups[0].GID)
	})

	t.Run("Same_GID_for_different_group_names_is_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("second", "ops", new(float64(2001))),
			makeGroup("third", "staff", new(float64(2003))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 3)
		require.Nil(t, groups[0].GID)
		require.Nil(t, groups[1].GID)
		require.NotNil(t, groups[2].GID)
		require.Equal(t, uint32(2003), *groups[2].GID)
	})

	t.Run("Local_groups_do_not_conflict_with_remote_GIDs", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("local-id", "linux-sudo", new(float64(2001))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 2)
		require.Equal(t, uint32(2001), *groups[0].GID)
		require.Nil(t, groups[1].GID)
	})

	t.Run("Malformed_GID_is_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("remote-id", "Engineering", "2001"),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		require.Nil(t, groups[0].GID)
	})

	t.Run("Missing_GID_is_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("remote-id", "Engineering", nil),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		require.Nil(t, groups[0].GID)
	})

	t.Run("Duplicate_missing_and_valid_GIDs_are_omitted", func(t *testing.T) {
		t.Parallel()

		groups, err := msentraid.ProcessSecurityGroupsWithGID([]msgraphmodels.Groupable{
			makeGroup("first", "Engineering", "not-a-number"),
			makeGroup("second", "engineering", new(float64(2002))),
		}, "extension_gidNumber")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		require.Nil(t, groups[0].GID)
	})
}

func TestGroupSelectFields(t *testing.T) {
	t.Parallel()

	require.Equal(t, []string{"id", "displayName", "securityEnabled", "groupTypes"}, msentraid.GroupSelectFields(""))
	require.Equal(t, []string{"id", "displayName", "securityEnabled", "groupTypes", "extension_abc_gidNumber"}, msentraid.GroupSelectFields("extension_abc_gidNumber"))
}

func TestGraphScopesForUnixAttributes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		config info.UnixAttributeConfig
		want   []string
	}{
		"Groups_only": {
			want: nil,
		},
		"GID_only": {
			config: info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber"},
			want:   nil,
		},
		"UID": {
			config: info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
			want:   []string{"User.Read"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := msentraid.GraphScopesForUnixAttributes(tc.config)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestMissingGraphScope(t *testing.T) {
	t.Parallel()

	requiredScopes := []string{"GroupMember.Read.All", "User.Read"}
	require.Empty(t, msentraid.MissingGraphScope(requiredScopes, requiredScopes))
	require.Equal(
		t,
		"User.Read",
		msentraid.MissingGraphScope([]string{"GroupMember.Read.All"}, requiredScopes),
	)
}

func TestMissingGraphScopeAcceptsUserReadAllForUserRead(t *testing.T) {
	t.Parallel()

	require.Empty(t, msentraid.MissingGraphScope([]string{"User.Read.All"}, []string{"User.Read"}))
	require.Equal(
		t,
		"User.Read",
		msentraid.MissingGraphScope([]string{"GroupMember.Read.All"}, []string{"User.Read"}),
	)
	require.Equal(
		t,
		"User.Read.All",
		msentraid.MissingGraphScope([]string{"User.Read"}, []string{"User.Read.All"}),
	)
}

func TestEnrichUserWithUnixAttributesRequiresUserReadForMandatoryUID(t *testing.T) {
	t.Parallel()

	var userRequests, groupRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/me":
			userRequests.Add(1)
			http.Error(w, "unexpected Graph request", http.StatusInternalServerError)
		case strings.Contains(r.URL.Path, "/me/transitiveMemberOf/graph.group"):
			groupRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"value":[]}`)
		default:
			http.Error(w, "unexpected Graph request", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": "GroupMember.Read.All",
	})
	accessTokenString, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err)

	_, err = msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: accessTokenString},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributePartial)
	require.ErrorContains(t, err, "missing the User.Read permission")
	var displayErr *providerErrors.ForDisplayError
	require.ErrorAs(t, err, &displayErr)
	require.True(t, displayErr.PolicyDenial)
	require.Zero(t, userRequests.Load())
	require.Zero(t, groupRequests.Load())
}

func TestEnrichUserWithUnixAttributesDoesNotLogDeviceRegistrationData(t *testing.T) {
	registrationData := []byte(`{"cert_key":"registration-secret"} trailing`)
	var loggedMessage string
	log.SetLevelHandler(log.NoticeLevel, func(_ context.Context, _ log.Level, format string, args ...interface{}) {
		loggedMessage = fmt.Sprintf(format, args...)
	})
	t.Cleanup(func() {
		log.SetLevelHandler(log.NoticeLevel, nil)
	})

	_, err := msentraid.New().GetGroups(
		context.Background(),
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: "invalid-token"},
		nil,
		registrationData,
		true,
	)
	require.Error(t, err)
	require.Contains(t, loggedMessage, "Could not decode device registration data")
	require.NotContains(t, loggedMessage, "registration-secret")
}

func TestEnrichUserWithUnixAttributesNeedsOnlyGroupScopeForGID(t *testing.T) {
	t.Parallel()

	gid := uint32(2001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
		info.GroupFetchResult{
			Groups: []info.Group{{
				Name: "engineering",
				UGID: "group-id",
				GID:  &gid,
			}},
		},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		nil,
		nil,
		nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber"},
	)
	require.NoError(t, err)
	require.Len(t, got.Groups, 1)
	require.NotNil(t, got.Groups[0].GID)
	require.Equal(t, uint32(2001), *got.Groups[0].GID)
}

func TestEnrichUserWithUnixAttributes(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	var userRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/me":
			userRequests.Add(1)
			if got := r.URL.Query().Get("$select"); got != "extension_uidNumber" {
				rec.Recordf("unexpected $select: %q", got)
				http.Error(w, "unexpected request", http.StatusNotImplemented)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"extension_uidNumber":1001}`)
		default:
			rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
			http.Error(w, "unexpected request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": "GroupMember.Read.All User.Read",
		"oid": "user-id",
	})
	accessTokenString, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err)

	gid := uint32(2001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
		info.GroupFetchResult{Groups: []info.Group{{
			Name: "engineering",
			UGID: "group-id",
			GID:  &gid,
		}}},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: accessTokenString},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{
			UIDAttribute: "extension_uidNumber",
			GIDAttribute: "extension_gidNumber",
		},
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
	require.Len(t, got.Groups, 1)
	require.NotNil(t, got.Groups[0].GID)
	require.Equal(t, uint32(2001), *got.Groups[0].GID)
	require.Equal(t, int32(1), userRequests.Load())
}

func TestEnrichUserWithUnixAttributesRequiredGIDDeniesAmbiguousGroups(t *testing.T) {
	t.Parallel()

	makeGroup := func(id, name string, gid any) msgraphmodels.Groupable {
		group := msgraphmodels.NewGroup()
		group.SetId(&id)
		group.SetDisplayName(&name)
		securityEnabled := true
		group.SetSecurityEnabled(&securityEnabled)
		group.SetAdditionalData(map[string]any{"extension_gidNumber": gid})
		return group
	}

	for name, graphGroups := range map[string][]msgraphmodels.Groupable{
		"Same_name": {
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("second", "Engineering", new(float64(2001))),
		},
		"Same_GID": {
			makeGroup("first", "Engineering", new(float64(2001))),
			makeGroup("second", "Ops", new(float64(2001))),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			groups, err := msentraid.ProcessSecurityGroupsWithGID(graphGroups, "extension_gidNumber")
			require.NoError(t, err)
			got, err := msentraid.New().EnrichUserWithUnixAttributes(
				context.Background(),
				info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
				info.GroupFetchResult{Groups: groups},
				"client-id", "https://issuer.example/tenant/v2.0", nil, nil, nil,
				info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber", GIDRequired: true},
			)
			require.ErrorIs(t, err, info.ErrUnixGIDRequired)
			require.ErrorIs(t, err, info.ErrUnixAttributeMissing)
			for _, group := range got.Groups {
				require.Nil(t, group.GID)
			}
		})
	}
}

func TestEnrichUserWithUnixAttributesKeepsOptionalUIDWhenClientCredentialsUnavailable(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Recordf("unexpected request: %s %s", r.Method, r.URL.String())
		http.Error(w, "temporary failure", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	cachedUID := uint32(1001)
	provider := msentraid.New()
	provider.SetGraphClientSecret("client-secret")
	got, err := provider.EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
		"client-id",
		fmt.Sprintf("%s/tenant-id/v2.0", server.URL),
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
	)
	require.NoError(t, err)
	require.NotEmpty(t, rec.Failures(), "client credentials lookup should be attempted")
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
	require.Equal(t, []info.Group{{Name: "engineering", UGID: "group-id"}}, got.Groups)
}

func TestEnrichUserWithUnixAttributesUsesClientCredentialsWithoutDeviceRegistration(t *testing.T) {
	t.Parallel()

	const (
		clientID     = "client-id"
		clientSecret = "client-secret"
		tenantID     = "tenant-id"
		userOID      = "user-id"
		uidAttribute = "extension_uidNumber"
	)

	tests := map[string]struct {
		required bool
	}{
		"Optional_UID_is_refreshed": {required: false},
		"Required_UID_is_refreshed": {required: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var rec testutils.HandlerRecorder
			var tokenEndpointCalled atomic.Bool
			var graphEndpointCalled atomic.Bool
			var mockServer *httptest.Server
			mockServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/"+tenantID+"/oauth2/v2.0/token":
					tokenEndpointCalled.Store(true)
					if err := r.ParseForm(); err != nil {
						rec.Recordf("failed to parse client credentials form: %v", err)
						http.Error(w, "invalid form", http.StatusBadRequest)
						return
					}
					if got := r.Form.Get("grant_type"); got != "client_credentials" {
						rec.Recordf("unexpected grant_type: %q", got)
					}
					if got := r.Form.Get("client_id"); got != clientID {
						rec.Recordf("unexpected client_id: %q", got)
					}
					if got := r.Form.Get("client_secret"); got != clientSecret {
						rec.Recordf("unexpected client_secret: %q", got)
					}
					if got, want := r.Form.Get("scope"), mockServer.URL+"/.default"; got != want {
						rec.Recordf("unexpected scope: got %q, want %q", got, want)
					}

					appToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
						"exp": time.Now().Add(time.Hour).Unix(),
					})
					appTokenStr, err := appToken.SignedString(testutils.MockKey)
					if err != nil {
						rec.Recordf("failed to sign app token: %v", err)
						http.Error(w, "failed to sign token", http.StatusInternalServerError)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, appTokenStr)

				case r.Method == http.MethodGet && r.URL.Path == "/v1.0/users/"+userOID:
					graphEndpointCalled.Store(true)
					if got := r.URL.Query().Get("$select"); got != uidAttribute {
						rec.Recordf("unexpected $select: %q", got)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprint(w, `{"extension_uidNumber":3001}`)

				default:
					rec.Recordf("unexpected request: %s %s", r.Method, r.URL.String())
					http.Error(w, "unexpected request", http.StatusNotImplemented)
				}
			}))
			t.Cleanup(mockServer.Close)

			provider := msentraid.New()
			provider.SetGraphClientSecret(clientSecret)
			cachedUID := uint32(1001)
			got, err := provider.EnrichUserWithUnixAttributes(
				context.Background(),
				info.User{Name: "alice@example.com", UID: &cachedUID},
				info.GroupFetchResult{},
				clientID,
				fmt.Sprintf("%s/%s/v2.0", mockServer.URL, tenantID),
				&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
				map[string]any{"msgraph_host": mockServer.URL + "/v1.0"},
				nil,
				info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: tc.required},
			)
			require.NoError(t, err)
			require.Empty(t, rec.Failures())
			require.True(t, tokenEndpointCalled.Load(), "client credentials token endpoint should have been called")
			require.True(t, graphEndpointCalled.Load(), "Graph users endpoint should have been called")
			require.NotNil(t, got.UID)
			require.Equal(t, uint32(3001), *got.UID)
		})
	}
}

func TestEnrichUserWithUnixAttributesDeviceRegistrationDoesNotUseClientCredentials(t *testing.T) {
	// Replaces the PRT token exchange function, so it must not run in parallel.
	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.Recordf("unexpected request: %s %s", r.Method, r.URL.String())
		http.Error(w, "unexpected request", http.StatusNotImplemented)
	}))
	t.Cleanup(server.Close)

	var prtCalls atomic.Int32
	restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
		prtCalls.Add(1)
		return "", errors.New("PRT exchange failed")
	})
	t.Cleanup(restore)

	provider := msentraid.New()
	provider.SetGraphClientSecret("client-secret")
	_, err := provider.EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com"},
		info.GroupFetchResult{},
		"client-id",
		fmt.Sprintf("%s/tenant-id/v2.0", server.URL),
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		map[string]any{"msgraph_host": server.URL},
		[]byte("{}"),
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
	)
	require.Error(t, err)
	require.Empty(t, rec.Failures(), "a device-registration token must not fall back to client credentials")
	require.Equal(t, int32(1), prtCalls.Load(), "the PRT exchange should be used for device-registration tokens")
}

func TestEnrichUserWithUnixAttributesRejectsRequiredUIDWithoutUserRead(t *testing.T) {
	t.Parallel()

	_, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		nil,
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
	require.ErrorIs(t, err, info.ErrUnixUIDRequired)
}

func TestEnrichUserWithUnixAttributesClearsNullUID(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/me":
			_, _ = fmt.Fprint(w, `{"extension_uidNumber":null}`)
		default:
			rec.Recordf("unexpected Graph request: %s", r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"scp": "GroupMember.Read.All User.Read"})
	accessTokenString, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err)
	previousUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &previousUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: accessTokenString},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.Nil(t, got.UID)
}

func TestEnrichUserWithUnixAttributesRejectsUnavailableRequiredUID(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"Missing":   `{}`,
		"Null":      `{"extension_uidNumber":null}`,
		"Malformed": `{"extension_uidNumber":"1001"}`,
	}
	for name, userResponse := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var rec testutils.HandlerRecorder
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/me":
					_, _ = fmt.Fprint(w, userResponse)
				default:
					rec.Recordf("unexpected Graph request: %s", r.URL.Path)
					http.Error(w, "unexpected request", http.StatusNotImplemented)
				}
			}))
			t.Cleanup(server.Close)

			accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"scp": "GroupMember.Read.All User.Read"})
			accessTokenString, err := accessToken.SignedString(testutils.MockKey)
			require.NoError(t, err)

			_, err = msentraid.New().EnrichUserWithUnixAttributes(
				context.Background(),
				info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
				info.GroupFetchResult{},
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: accessTokenString},
				map[string]any{"msgraph_host": server.URL},
				nil,
				info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
			)
			require.ErrorIs(t, err, info.ErrUnixAttributePartial)
			require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
			require.ErrorIs(t, err, info.ErrUnixUIDRequired)
			require.ErrorIs(t, err, info.ErrUnixAttributeMissing)
			require.Empty(t, rec.Failures())
		})
	}
}

func TestEnrichUserWithUnixAttributesClearsNullGID(t *testing.T) {
	t.Parallel()

	previousGID := uint32(2001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{
			Name:   "alice@example.com",
			Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &previousGID}},
		},
		info.GroupFetchResult{Groups: []info.Group{{
			Name: "engineering",
			UGID: "group-id",
		}}},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		nil,
		nil,
		nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber"},
	)
	require.NoError(t, err)
	require.Len(t, got.Groups, 1)
	require.Nil(t, got.Groups[0].GID)
}

func unixEnrichmentTokenForTests(t *testing.T, scopes string) string {
	t.Helper()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": scopes,
		"oid": "user-id",
	})
	accessTokenString, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err)
	return accessTokenString
}

func TestEnrichUserWithUnixAttributesKeepsUIDWithoutUserRead(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	var userRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/me":
			userRequests.Add(1)
			_, _ = fmt.Fprint(w, `{"extension_uidNumber":3001}`)
		default:
			rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
			http.Error(w, "unexpected request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)

	// The token has no User.Read scope, so an optional UID keeps its cached value.
	cachedUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
	require.Zero(t, userRequests.Load())
}

func TestEnrichUserWithUnixAttributesKeepsUIDWhenLookupFails(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/me":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error":{"code":"InternalServerError","message":"temporary failure"}}`)
		default:
			rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
			http.Error(w, "unexpected request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)

	cachedUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All User.Read")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
}

func TestEnrichUserWithUnixAttributesKeepsCachedGIDsWhenGIDLookupFails(t *testing.T) {
	t.Parallel()

	cachedGID := uint32(2001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{
			Name:   "alice@example.com",
			Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
		},
		info.GroupFetchResult{
			Groups: []info.Group{
				{Name: "engineering", UGID: "group-id"},
				{Name: "ops", UGID: "new-group-id"},
			},
			GIDAttributeError: errors.New("temporary failure"),
		},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		nil,
		nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber"},
	)
	require.NoError(t, err)
	require.Len(t, got.Groups, 2)
	require.Equal(t, "group-id", got.Groups[0].UGID)
	require.NotNil(t, got.Groups[0].GID)
	require.Equal(t, uint32(2001), *got.Groups[0].GID, "the cached GID of the same group should be kept")
	require.Equal(t, "new-group-id", got.Groups[1].UGID)
	require.Nil(t, got.Groups[1].GID)
}

func TestEnrichUserWithUnixAttributesReportsMissingRequiredGIDAsPartial(t *testing.T) {
	t.Parallel()

	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
		info.GroupFetchResult{Groups: []info.Group{{
			Name: "engineering",
			UGID: "group-id",
		}}},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		nil,
		nil,
		nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber", GIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributePartial)
	require.ErrorIs(t, err, info.ErrUnixGIDRequired)
	require.ErrorIs(t, err, info.ErrUnixAttributeMissing)
	require.Len(t, got.Groups, 1)
	require.Nil(t, got.Groups[0].GID)
}

func TestEnrichUserWithUnixAttributesReportsMandatoryUIDLookupFailureAsPartial(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/me":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error":{"code":"InternalServerError","message":"temporary failure"}}`)
		default:
			rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
			http.Error(w, "unexpected request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)

	cachedUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All User.Read")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributePartial)
	require.NotErrorIs(t, err, info.ErrUnixAttributeMissing)
	require.Empty(t, rec.Failures())
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
}

func TestEnrichUserWithUnixAttributesReportsMandatoryGIDLookupFailureAsPartial(t *testing.T) {
	t.Parallel()

	cachedGID := uint32(2001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{
			Name:   "alice@example.com",
			Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
		},
		info.GroupFetchResult{
			Groups:            []info.Group{{Name: "engineering", UGID: "group-id"}},
			GIDAttributeError: errors.New("temporary failure"),
		},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		nil,
		nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber", GIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributePartial)
	require.ErrorIs(t, err, info.ErrUnixGIDRequired)
	require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
	require.NotErrorIs(t, err, info.ErrUnixAttributeMissing)
	require.Len(t, got.Groups, 1)
	require.NotNil(t, got.Groups[0].GID)
	require.Equal(t, uint32(2001), *got.Groups[0].GID)
}

// The tests below replace the token acquisition, so they must not run in parallel.
func TestEnrichUserWithUnixAttributesReportsMandatoryUIDTokenRefusalAsPartial(t *testing.T) {
	restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, scopes []string) (string, error) {
		if slices.Contains(scopes, "User.Read") {
			return "", errors.New("User.Read token acquisition refused")
		}
		return "", errors.New("unexpected scope request")
	})
	t.Cleanup(restore)

	cachedUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		nil,
		[]byte("{}"),
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: true},
	)
	require.ErrorIs(t, err, info.ErrUnixAttributePartial)
	var retryWithDeviceAuthError *providerErrors.RetryWithDeviceAuthError
	require.False(t, errors.As(err, &retryWithDeviceAuthError), "an unclassified token acquisition failure must not trigger device re-registration")
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
}

// The tests below replace the token acquisition, so they must not run in parallel.
func TestEnrichUserWithUnixAttributesKeepsCachedUIDWhenUserReadTokenUnavailable(t *testing.T) {
	var requestedScopes [][]string
	restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, scopes []string) (string, error) {
		requestedScopes = append(requestedScopes, scopes)
		return "", errors.New("consent required for User.Read")
	})
	t.Cleanup(restore)

	cachedUID := uint32(1001)
	got, err := msentraid.New().EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Name: "alice@example.com", UID: &cachedUID},
		info.GroupFetchResult{},
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		nil,
		[]byte("{}"),
		info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
	)
	require.NoError(t, err)
	require.Equal(t, [][]string{{"User.Read"}}, requestedScopes)
	require.NotNil(t, got.UID)
	require.Equal(t, uint32(1001), *got.UID)
}

// The tests below replace the token acquisition, so they must not run in parallel.
func TestEnrichUserWithUnixAttributesDoesNotRetryDisabledDeviceOrRedirect(t *testing.T) {
	tests := map[string]struct {
		acquireErr error
		wantErr    error
	}{
		"Device_disabled":      {acquireErr: himmelblau.ErrDeviceDisabled, wantErr: providerErrors.ErrDeviceDisabled},
		"Invalid_redirect_URI": {acquireErr: himmelblau.ErrInvalidRedirectURI, wantErr: providerErrors.ErrInvalidRedirectURI},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var calls int
			restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
				calls++
				return "", tc.acquireErr
			})
			t.Cleanup(restore)

			_, err := msentraid.New().EnrichUserWithUnixAttributes(
				context.Background(),
				info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
				info.GroupFetchResult{},
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
				nil,
				[]byte("{}"),
				info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
			)
			require.ErrorIs(t, err, tc.wantErr)
			require.NotErrorIs(t, err, info.ErrUnixAttributePartial)
			require.Equal(t, 1, calls, "a terminal error must not be retried with fewer scopes")
		})
	}
}

func TestNormalizeUsername(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		username string

		wantNormalized string
	}{
		"Shouldnt_change_all_lower_case": {
			username:       "name@email.com",
			wantNormalized: "name@email.com",
		},
		"Should_convert_all_to_lower_case": {
			username:       "NAME@email.com",
			wantNormalized: "name@email.com",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := msentraid.New()
			ret := p.NormalizeUsername(tc.username)
			require.Equal(t, tc.wantNormalized, ret)
		})
	}
}

func TestVerifyUsername(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		requestedUsername string
		authenticatedUser string

		wantErr bool
	}{
		"Success_when_usernames_are_the_same":   {requestedUsername: "foo-bar@example", authenticatedUser: "foo-bar@example"},
		"Success_when_usernames_differ_in_case": {requestedUsername: "foo-bar@example", authenticatedUser: "Foo-Bar@example"},

		"Error_when_usernames_differ": {requestedUsername: "foo@example", authenticatedUser: "bar@foo", wantErr: true},
		"Error_when_requested_username_contains_invalid_characters": {
			requestedUsername: "fóó@example", authenticatedUser: "foo@example", wantErr: true,
		},
		"Error_when_authenticated_username_contains_invalid_characters": {
			requestedUsername: "foo@example", authenticatedUser: "fóó@example", wantErr: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := msentraid.New()

			err := p.VerifyUsername(tc.requestedUsername, tc.authenticatedUser)
			if tc.wantErr {
				require.Error(t, err, "VerifyUsername should return an error")
				return
			}

			require.NoError(t, err, "VerifyUsername should not return an error")
		})
	}
}

func TestGetUserInfo(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		IDToken *testIDToken

		wantErr bool
	}{
		"Successfully_get_user_info": {},

		"Error_when_id_token_is_missing_required_oid_claims": {IDToken: missingOIDClaimIDToken, wantErr: true},
		"Error_when_id_token_claims_are_invalid":             {IDToken: invalidIDToken, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			idToken := validIDToken
			if tc.IDToken != nil {
				idToken = tc.IDToken
			}

			p := msentraid.New()

			got, err := p.GetUserInfo(idToken, false)
			if tc.wantErr {
				require.Error(t, err, "GetUserInfo should return an error")
				return
			}
			require.NoError(t, err, "GetUserInfo should not return an error")

			golden.CheckOrUpdateYAML(t, got)
		})
	}
}

func TestUserInfoFromAccessToken(t *testing.T) {
	t.Parallel()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"oid":  "saved-user-id",
		"upn":  "test-user@email.com",
		"name": "test-user",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	got, err := msentraid.New().UserInfoFromAccessToken(accessTokenStr)
	require.NoError(t, err, "UserInfoFromAccessToken should not return an error")
	require.Equal(t, info.NewUser("test-user@email.com", "", "saved-user-id", "", "test-user", nil), got)
}

func TestRefreshEntraToken(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		refreshHandler http.HandlerFunc
		wantErr        bool
		wantErrSubstr  string
	}{
		"Active_user_refresh_succeeds": {},
		"Disabled_user_returns_AADSTS50057": {
			refreshHandler: disabledRefreshHandler,
			wantErr:        true,
			wantErrSubstr:  "AADSTS50057",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockServer, cleanup := startMockMSServer(t, &mockMSServerConfig{RefreshHandler: tc.refreshHandler})
			t.Cleanup(cleanup)

			got, err := msentraid.New().RefreshEntraToken(
				context.Background(),
				mockServer.URL+"/tenant-id/v2.0",
				"refreshtoken",
			)
			if tc.wantErr {
				require.Error(t, err, "RefreshEntraToken should fail")
				require.Contains(t, err.Error(), tc.wantErrSubstr, "unexpected error from refresh")
				return
			}
			require.NoError(t, err, "RefreshEntraToken should succeed for an active user")
			require.NotEmpty(t, got.AccessToken, "expected a rotated token on success")
			require.Nil(t, got.Extra("preferred_username"), "refresh should not add redundant preferred_username extras")
			require.Nil(t, got.Extra("sub"), "refresh should not add redundant sub extras")
			require.Nil(t, got.Extra("name"), "refresh should not add redundant name extras")
		})
	}
}

func TestGetGroups(t *testing.T) {
	t.Parallel()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")
	token := &oauth2.Token{
		AccessToken:  accessTokenStr,
		RefreshToken: "refreshtoken",
		Expiry:       time.Now().Add(1000 * time.Hour),
	}

	tests := map[string]struct {
		tokenScopes        []string
		providerMetadata   map[string]any
		acquireAccessToken bool

		groupEndpointHandler http.HandlerFunc

		wantErr          bool
		wantPolicyDenial bool
	}{
		"Successfully_get_groups":                               {},
		"Successfully_get_groups_with_local_groups":             {groupEndpointHandler: localGroupHandler},
		"Successfully_get_groups_with_mixed_groups":             {groupEndpointHandler: mixedGroupHandler},
		"Successfully_get_groups_filtering_non_security_groups": {groupEndpointHandler: nonSecurityGroupHandler},
		"Successfully_get_groups_with_acquired_access_token":    {acquireAccessToken: true},

		"Error_when_msgraph_host_is_invalid":             {providerMetadata: map[string]any{"msgraph_host": "invalid"}, wantErr: true},
		"Error_when_token_does_not_have_required_scopes": {tokenScopes: []string{"not the required scopes"}, wantPolicyDenial: true},
		"Error_when_getting_user_groups_fails":           {groupEndpointHandler: errorGroupHandler, wantErr: true},
		"Error_when_group_is_missing_id":                 {groupEndpointHandler: missingIDGroupHandler, wantErr: true},
		"Error_when_group_is_missing_display_name":       {groupEndpointHandler: missingDisplayNameGroupHandler, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tc.tokenScopes == nil {
				tc.tokenScopes = strings.Split(msentraid.AllExpectedScopes(), " ")
			}

			if tc.providerMetadata == nil {
				mockServer, cleanup := startMockMSServer(t, &mockMSServerConfig{
					GroupEndpointHandler: tc.groupEndpointHandler,
				})
				t.Cleanup(cleanup)
				tc.providerMetadata = map[string]any{"msgraph_host": mockServer.URL}
			}

			var deviceRegistrationData []byte
			if tc.acquireAccessToken {
				var cleanup func()
				deviceRegistrationData, cleanup, err = maybeRegisterDevice(t, nil)
				t.Cleanup(cleanup)
				require.NoError(t, err, "maybeRegisterDevice should not return an error")
			}

			p := msentraid.New()
			p.SetTokenScopesForGraphAPI(tc.tokenScopes)

			got, err := p.GetGroups(
				context.Background(),
				"",
				"",
				token,
				tc.providerMetadata,
				deviceRegistrationData,
				tc.acquireAccessToken,
			)
			if tc.wantPolicyDenial {
				var displayErr *providerErrors.ForDisplayError
				require.ErrorAs(t, err, &displayErr)
				require.True(t, displayErr.PolicyDenial)
				return
			}
			if tc.wantErr {
				require.Error(t, err, "GetUserInfo should return an error")
				return
			}
			require.NoError(t, err, "GetUserInfo should not return an error")

			golden.CheckOrUpdateYAML(t, got.Groups)
		})
	}
}

func TestGetGroupsFetchesUnixGIDDataForEnrichment(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/me/transitiveMemberOf/graph.group" {
			rec.Recordf("unexpected path: %s", r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotImplemented)
			return
		}
		fields := strings.Split(r.URL.Query().Get("$select"), ",")
		wantFields := []string{"id", "displayName", "securityEnabled", "groupTypes", "extension_gidNumber"}
		if len(fields) != len(wantFields) {
			rec.Recordf("unexpected $select fields: %v", fields)
			http.Error(w, "unexpected request", http.StatusNotImplemented)
			return
		}
		for _, field := range wantFields {
			if !slices.Contains(fields, field) {
				rec.Recordf("missing $select field %q in %v", field, fields)
				http.Error(w, "unexpected request", http.StatusNotImplemented)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"value":[{"id":"group-id","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":2001}]}`)
	}))
	t.Cleanup(server.Close)

	provider := msentraid.New()
	provider.SetTokenScopesForGraphAPI([]string{"GroupMember.Read.All"})
	provider.SetUnixGIDAttribute("extension_gidNumber")
	result, err := provider.GetGroups(
		context.Background(),
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		false,
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.NoError(t, result.GIDAttributeError)
	require.Len(t, result.Groups, 1)
	require.Equal(t, "engineering", result.Groups[0].Name)
	require.Equal(t, "group-id", result.Groups[0].UGID)
	require.NotNil(t, result.Groups[0].GID)
	require.Equal(t, uint32(2001), *result.Groups[0].GID)
}

func TestGetGroupsFallsBackWhenUnixGIDAttributeCannotBeRead(t *testing.T) {
	t.Parallel()

	var rec testutils.HandlerRecorder
	var selectedAttributeCalls atomic.Int32
	var fallbackCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("$select"), "extension_gidNumber") {
			selectedAttributeCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":{"code":"InvalidRequest","message":"property does not exist"}}`)
			return
		}
		fallbackCalls.Add(1)
		if selectFields := r.URL.Query().Get("$select"); selectFields != "" {
			rec.Recordf("fallback request must not send $select, got %q", selectFields)
			http.Error(w, "unexpected request", http.StatusNotImplemented)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"value":[{"id":"group-id","displayName":"Engineering","securityEnabled":true,"groupTypes":[]},{"id":"other-id","displayName":"engineering","securityEnabled":true,"groupTypes":[]},{"id":"ops-id","displayName":"ops","securityEnabled":true,"groupTypes":[]},{"id":"staff-id","displayName":"staff","securityEnabled":true,"groupTypes":[]}]}`)
	}))
	t.Cleanup(server.Close)

	provider := msentraid.New()
	provider.SetTokenScopesForGraphAPI([]string{"GroupMember.Read.All"})
	provider.SetUnixGIDAttribute("extension_gidNumber")
	result, err := provider.GetGroups(
		context.Background(),
		"client-id",
		"https://issuer.example/tenant/v2.0",
		&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
		map[string]any{"msgraph_host": server.URL},
		nil,
		false,
	)
	require.NoError(t, err)
	require.Empty(t, rec.Failures())
	require.ErrorContains(t, result.GIDAttributeError, "extension_gidNumber")
	require.Equal(t, int32(1), selectedAttributeCalls.Load())
	require.Equal(t, int32(1), fallbackCalls.Load())
	require.Len(t, result.Groups, 4, "distinct groups with the same name must reach enrichment")
	for _, group := range result.Groups {
		require.Nil(t, group.GID)
	}

	cached := func(gid uint32) *uint32 { return &gid }
	got, err := provider.EnrichUserWithUnixAttributes(
		context.Background(),
		info.User{Groups: []info.Group{
			{Name: "engineering", UGID: "group-id", GID: cached(2001)},
			{Name: "ops", UGID: "ops-id", GID: cached(2002)},
			{Name: "staff", UGID: "staff-id", GID: cached(2002)},
		}},
		result,
		"client-id", "https://issuer.example/tenant/v2.0", nil, nil, nil,
		info.UnixAttributeConfig{GIDAttribute: "extension_gidNumber"},
	)
	require.NoError(t, err)
	require.Equal(t, []info.Group{
		{Name: "engineering", UGID: "group-id"},
		{Name: "ops", UGID: "ops-id"},
		{Name: "staff", UGID: "staff-id"},
	}, got.Groups, "ambiguous names and conflicting cached GIDs must not be restored")
}

func TestGetGroupsNormalizesUnixGIDs(t *testing.T) {
	// The warning capture uses the global logger, so this test must not run in parallel.
	var warnings []string
	log.SetLevelHandler(log.WarnLevel, func(_ context.Context, _ log.Level, format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	t.Cleanup(func() {
		log.SetLevelHandler(log.WarnLevel, nil)
	})

	tests := map[string]struct {
		groupsJSON string
		wantGroups []info.Group
	}{
		"A_name_collision_does_not_hide_a_GID_conflict": {
			groupsJSON: `{"value":[
				{"id":"u1","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7},
				{"id":"u2","displayName":"engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":8},
				{"id":"u3","displayName":"Ops","securityEnabled":true,"groupTypes":[],"extension_gidNumber":8}
			]}`,
			wantGroups: []info.Group{
				{Name: "engineering", UGID: "u1"},
				{Name: "ops", UGID: "u3"},
			},
		},
		"Same_group_listed_twice_with_the_same_GID_is_not_a_conflict": {
			groupsJSON: `{"value":[
				{"id":"u1","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7},
				{"id":"u1","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7}
			]}`,
			wantGroups: []info.Group{
				{Name: "engineering", UGID: "u1", GID: new(uint32(7))},
			},
		},
		"Name_collision_without_GID_overlap_keeps_the_first_group_without_GID": {
			groupsJSON: `{"value":[
				{"id":"u1","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7},
				{"id":"u2","displayName":"engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":8}
			]}`,
			wantGroups: []info.Group{
				{Name: "engineering", UGID: "u1"},
			},
		},
		"Three_way_GID_conflict_omits_the_GID_on_all_groups": {
			groupsJSON: `{"value":[
				{"id":"u1","displayName":"Engineering","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7},
				{"id":"u2","displayName":"Ops","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7},
				{"id":"u3","displayName":"Staff","securityEnabled":true,"groupTypes":[],"extension_gidNumber":7}
			]}`,
			wantGroups: []info.Group{
				{Name: "engineering", UGID: "u1"},
				{Name: "ops", UGID: "u2"},
				{Name: "staff", UGID: "u3"},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			warnings = nil
			var rec testutils.HandlerRecorder
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/me/transitiveMemberOf/graph.group" {
					rec.Recordf("unexpected path: %s", r.URL.Path)
					http.Error(w, "unexpected request", http.StatusNotImplemented)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, tc.groupsJSON)
			}))
			t.Cleanup(server.Close)

			provider := msentraid.New()
			provider.SetTokenScopesForGraphAPI([]string{"GroupMember.Read.All"})
			provider.SetUnixGIDAttribute("extension_gidNumber")
			result, err := provider.GetGroups(
				context.Background(),
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
				map[string]any{"msgraph_host": server.URL},
				nil,
				false,
			)
			require.NoError(t, err)
			require.Empty(t, rec.Failures())
			require.NoError(t, result.GIDAttributeError)
			require.Equal(t, tc.wantGroups, result.Groups)

			if name == "A_name_collision_does_not_hide_a_GID_conflict" {
				warningText := strings.Join(warnings, "\n")
				require.Contains(t, warningText, `"engineering" (u2)`)
				require.Contains(t, warningText, `"ops" (u3)`)
			}
		})
	}
}

func TestGetGroupsDoesNotFallBackOnNonBadRequestErrors(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("HTTP_%d", status), func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = fmt.Fprint(w, `{"error":{"code":"Failure","message":"request failed"}}`)
			}))
			t.Cleanup(server.Close)

			provider := msentraid.New()
			provider.SetTokenScopesForGraphAPI([]string{"GroupMember.Read.All"})
			provider.SetUnixGIDAttribute("extension_gidNumber")
			result, err := provider.GetGroups(
				context.Background(),
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
				map[string]any{"msgraph_host": server.URL},
				nil,
				false,
			)
			require.ErrorContains(t, err, "failed to get user groups")
			require.NotContains(t, err.Error(), "could not read Unix GID attribute")
			require.Equal(t, int32(1), calls.Load(), "only an HTTP 400 should trigger the retry without $select")
			require.Empty(t, result.Groups)
			require.NoError(t, result.GIDAttributeError)
		})
	}
}

func TestKeepCachedGIDs(t *testing.T) {
	t.Parallel()

	cachedGID := uint32(2001)
	freshGID := uint32(3001)
	tests := map[string]struct {
		groups []info.Group
		cached []info.Group
		want   []info.Group
	}{
		"Keeps_cached_GID_of_the_same_group": {
			groups: []info.Group{{Name: "engineering", UGID: "group-id"}},
			cached: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
			want:   []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
		},
		"Fresh_GID_is_not_replaced_by_cached_GID": {
			groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &freshGID}},
			cached: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
			want:   []info.Group{{Name: "engineering", UGID: "group-id", GID: &freshGID}},
		},
		"First_cached_GID_of_the_same_group_wins": {
			groups: []info.Group{{Name: "engineering", UGID: "group-id"}},
			cached: []info.Group{
				{Name: "engineering", UGID: "group-id"},
				{Name: "engineering", UGID: "group-id", GID: &cachedGID},
				{Name: "engineering", UGID: "group-id", GID: &freshGID},
			},
			want: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
		},
		"Local_groups_are_not_matched_by_name": {
			groups: []info.Group{{Name: "sudo"}},
			cached: []info.Group{{Name: "sudo", GID: &cachedGID}},
			want:   []info.Group{{Name: "sudo"}},
		},
		"Groups_missing_from_cache_stay_without_GID": {
			groups: []info.Group{{Name: "ops", UGID: "new-group-id"}},
			cached: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}},
			want:   []info.Group{{Name: "ops", UGID: "new-group-id"}},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			msentraid.KeepCachedGIDs(tc.groups, tc.cached)
			require.Equal(t, tc.want, tc.groups)
		})
	}
}

func TestKeepCachedGIDsThenNormalizeGroupGIDs(t *testing.T) {
	t.Parallel()

	cached := func(gid uint32) *uint32 { return &gid }
	groups := []info.Group{
		{Name: "engineering", UGID: "group-id"},
		{Name: "engineering", UGID: "other-id"},
		{Name: "ops", UGID: "ops-id"},
		{Name: "staff", UGID: "staff-id"},
	}
	msentraid.KeepCachedGIDs(groups, []info.Group{
		{Name: "engineering", UGID: "group-id", GID: cached(2001)},
		{Name: "ops", UGID: "ops-id", GID: cached(2002)},
		{Name: "staff", UGID: "staff-id", GID: cached(2002)},
	})
	got := msentraid.NormalizeGroupGIDs(groups)
	require.Equal(t, []info.Group{
		{Name: "engineering", UGID: "group-id"},
		{Name: "ops", UGID: "ops-id"},
		{Name: "staff", UGID: "staff-id"},
	}, got)
}

func TestEnrichUserWithUnixAttributesWithoutScpClaim(t *testing.T) {
	t.Parallel()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"oid": "user-id"})
	accessTokenString, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err)

	t.Run("reads_the_UID_without_the_precheck", func(t *testing.T) {
		t.Parallel()

		var rec testutils.HandlerRecorder
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/me" {
				rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
				http.Error(w, "unexpected request", http.StatusNotImplemented)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"extension_uidNumber":3001}`)
		}))
		t.Cleanup(server.Close)

		got, err := msentraid.New().EnrichUserWithUnixAttributes(
			context.Background(),
			info.NewUser("alice@example.com", "/home/alice", "user-id", "", "Alice", nil),
			info.GroupFetchResult{},
			"client-id",
			"https://issuer.example/tenant/v2.0",
			&oauth2.Token{AccessToken: accessTokenString},
			map[string]any{"msgraph_host": server.URL},
			nil,
			info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber"},
		)
		require.NoError(t, err)
		require.Empty(t, rec.Failures())
		require.NotNil(t, got.UID)
		require.Equal(t, uint32(3001), *got.UID)
	})

	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("lookup_403_required=%t", required), func(t *testing.T) {
			t.Parallel()

			var rec testutils.HandlerRecorder
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/me" {
					rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
					http.Error(w, "unexpected request", http.StatusNotImplemented)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"error":{"code":"Authorization_RequestDenied","message":"insufficient privileges"}}`)
			}))
			t.Cleanup(server.Close)

			cachedUID := uint32(1001)
			freshGID := uint32(2001)
			got, err := msentraid.New().EnrichUserWithUnixAttributes(
				context.Background(),
				info.User{Name: "alice@example.com", UID: &cachedUID},
				info.GroupFetchResult{Groups: []info.Group{{Name: "fresh-group", UGID: "fresh-group-id", GID: &freshGID}}},
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: accessTokenString},
				map[string]any{"msgraph_host": server.URL},
				nil,
				info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: required},
			)
			require.Empty(t, rec.Failures())
			if required {
				require.ErrorIs(t, err, info.ErrUnixAttributePartial)
				require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
				require.ErrorIs(t, err, info.ErrUnixUIDRequired)
				require.NotErrorIs(t, err, info.ErrUnixAttributeMissing)
			} else {
				require.NoError(t, err)
			}
			require.NotNil(t, got.UID)
			require.Equal(t, uint32(1001), *got.UID)
			require.Equal(t, []info.Group{{Name: "fresh-group", UGID: "fresh-group-id", GID: &freshGID}}, got.Groups)
		})
	}
}

func TestEnrichUserWithUnixAttributesContextCancellation(t *testing.T) {
	// The token acquisition override and handler logger are global, so this test must not run in parallel.
	var warnings []string
	log.SetLevelHandler(log.WarnLevel, func(_ context.Context, _ log.Level, format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	t.Cleanup(func() {
		log.SetLevelHandler(log.WarnLevel, nil)
	})
	clearWarnings := func() {
		warnings = []string{}
	}
	checkNoWarning := func(t *testing.T) {
		t.Helper()
		require.NotContains(t, strings.Join(warnings, "\n"), "keeping the cached value")
	}

	t.Run("cancelled_during_token_acquisition", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
				clearWarnings()
				ctx, cancel := context.WithCancel(context.Background())
				restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
					cancel()
					return "", context.Canceled
				})
				t.Cleanup(restore)

				cachedUID := uint32(1001)
				got, err := msentraid.New().EnrichUserWithUnixAttributes(
					ctx,
					info.User{Name: "alice@example.com", UID: &cachedUID},
					info.GroupFetchResult{},
					"client-id",
					"https://issuer.example/tenant/v2.0",
					&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
					nil,
					[]byte("{}"),
					info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: required},
				)
				require.ErrorIs(t, err, context.Canceled)
				require.Equal(t, info.User{}, got)
				checkNoWarning(t)
				require.False(t, errors.Is(err, info.ErrUnixAttributePartial))
			})
		}
	})

	t.Run("cancelled_during_lookup", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
				clearWarnings()
				ctx, cancel := context.WithCancel(context.Background())
				var rec testutils.HandlerRecorder
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/me" {
						rec.Recordf("unexpected Graph request: %s %s", r.Method, r.URL.String())
						http.Error(w, "unexpected request", http.StatusNotImplemented)
						return
					}
					cancel()
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = fmt.Fprint(w, `{"error":{"code":"InternalServerError","message":"temporary failure"}}`)
				}))
				t.Cleanup(server.Close)

				cachedUID := uint32(1001)
				got, err := msentraid.New().EnrichUserWithUnixAttributes(
					ctx,
					info.User{Name: "alice@example.com", UID: &cachedUID},
					info.GroupFetchResult{},
					"client-id",
					"https://issuer.example/tenant/v2.0",
					&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All User.Read")},
					map[string]any{"msgraph_host": server.URL},
					nil,
					info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: required},
				)
				require.ErrorIs(t, err, context.Canceled)
				require.Equal(t, info.User{}, got)
				checkNoWarning(t)
				require.Empty(t, rec.Failures())
			})
		}
	})

	t.Run("client_timeout_with_live_context_is_an_ordinary_failure", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
				clearWarnings()
				restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
					return "", context.DeadlineExceeded
				})
				t.Cleanup(restore)

				cachedUID := uint32(1001)
				got, err := msentraid.New().EnrichUserWithUnixAttributes(
					context.Background(),
					info.User{Name: "alice@example.com", UID: &cachedUID},
					info.GroupFetchResult{},
					"client-id",
					"https://issuer.example/tenant/v2.0",
					&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
					nil,
					[]byte("{}"),
					info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: required},
				)
				if required {
					require.ErrorIs(t, err, info.ErrUnixAttributePartial)
					require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
					require.ErrorIs(t, err, info.ErrUnixUIDRequired)
					require.NotErrorIs(t, err, info.ErrUnixAttributeMissing)
				} else {
					require.NoError(t, err)
				}
				require.NotNil(t, got.UID)
				require.Equal(t, uint32(1001), *got.UID)
			})
		}
	})
}

func TestEnrichUserWithUnixAttributesRetryWithDeviceAuthError(t *testing.T) {
	// The token acquisition override is global, so this test must not run in parallel.
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
				return "", himmelblau.ErrDeviceAuthenticationFailed
			})
			t.Cleanup(restore)

			cachedUID := uint32(1001)
			got, err := msentraid.New().EnrichUserWithUnixAttributes(
				context.Background(),
				info.User{Name: "alice@example.com", UID: &cachedUID},
				info.GroupFetchResult{},
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: unixEnrichmentTokenForTests(t, "GroupMember.Read.All")},
				nil,
				[]byte("{}"),
				info.UnixAttributeConfig{UIDAttribute: "extension_uidNumber", UIDRequired: required},
			)
			if required {
				require.ErrorIs(t, err, info.ErrUnixAttributePartial)
				require.ErrorIs(t, err, info.ErrUnixAttributeRequired)
				require.ErrorIs(t, err, info.ErrUnixUIDRequired)
				require.NotErrorIs(t, err, info.ErrUnixAttributeMissing)
				var retryErr *providerErrors.RetryWithDeviceAuthError
				require.ErrorAs(t, err, &retryErr)
			} else {
				require.NoError(t, err)
			}
			require.NotNil(t, got.UID)
			require.Equal(t, uint32(1001), *got.UID)
		})
	}
}

func TestGetGroupsUsesCurrentTokenWhenAlreadyGraphCapable(t *testing.T) {
	t.Parallel()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": "GroupMember.Read.All User.Read",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	token := &oauth2.Token{
		AccessToken:  accessTokenStr,
		RefreshToken: "refreshtoken",
		Expiry:       time.Now().Add(1000 * time.Hour),
	}

	mockServer, cleanup := startMockMSServer(t, nil)
	t.Cleanup(cleanup)

	p := msentraid.New()

	got, err := p.GetGroups(
		context.Background(),
		"",
		"",
		token,
		map[string]any{"msgraph_host": mockServer.URL},
		nil,
		true,
	)
	require.NoError(t, err, "GetGroups should use the current token when it already has Graph scopes")
	require.ElementsMatch(t, []info.Group{
		{Name: "group1", UGID: "id1"},
		{Name: "group2", UGID: "id2"},
	}, got.Groups)
}

func TestGetGroupsUsesClientCredentialsFallback(t *testing.T) {
	t.Parallel()

	mockServer, cleanup := startMockMSServer(t, nil)
	t.Cleanup(cleanup)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"oid": "00000000-0000-0000-0000-000000000000",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	token := &oauth2.Token{
		AccessToken:  accessTokenStr,
		RefreshToken: "refreshtoken",
		Expiry:       time.Now().Add(1000 * time.Hour),
	}

	p := msentraid.New()
	p.SetGraphClientSecret("client-secret")

	got, err := p.GetGroups(
		context.Background(),
		"client-id",
		mockServer.URL+"/tenant-id/v2.0",
		token,
		map[string]any{"msgraph_host": mockServer.URL},
		nil,
		false,
	)
	require.NoError(t, err, "GetGroups should fall back to client credentials when the delegated token lacks Graph scope")
	require.ElementsMatch(t, []info.Group{
		{Name: "group1", UGID: "id1"},
		{Name: "group2", UGID: "id2"},
	}, got.Groups)
}

func TestGetGroupsDeviceRegistrationTokenDoesNotUseClientCredentials(t *testing.T) {
	t.Parallel()

	mockServer, cleanup := startMockMSServer(t, nil)
	t.Cleanup(cleanup)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"oid": "00000000-0000-0000-0000-000000000000",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	token := &oauth2.Token{
		AccessToken:  accessTokenStr,
		RefreshToken: "refreshtoken",
		Expiry:       time.Now().Add(1000 * time.Hour),
	}

	p := msentraid.New()
	p.SetGraphClientSecret("client-secret")

	// needsAccessTokenForGraphAPI=true marks a device-registration token, which
	// must be exchanged via the PRT path (strategy 2) rather than the app-only
	// client-credentials path, even when a client secret is configured. With no
	// device registration data the PRT path fails, but it must NOT silently fall
	// through to client credentials (which would otherwise succeed here).
	_, err = p.GetGroups(
		context.Background(),
		"client-id",
		mockServer.URL+"/tenant-id/v2.0",
		token,
		map[string]any{"msgraph_host": mockServer.URL},
		nil,
		true,
	)
	require.Error(t, err, "GetGroups must not use client credentials for a device-registration token")
	require.Contains(t, err.Error(), "device registration",
		"GetGroups should fail on the device-registration token-exchange path, not client credentials")
}

func TestGetGroupsInvalidTokenWithClientCredentialsReturnsError(t *testing.T) {
	t.Parallel()

	mockServer, cleanup := startMockMSServer(t, nil)
	t.Cleanup(cleanup)

	token := &oauth2.Token{AccessToken: "invalid-token"}

	p := msentraid.New()
	p.SetGraphClientSecret("client-secret")

	_, err := p.GetGroups(
		context.Background(),
		"client-id",
		mockServer.URL+"/tenant-id/v2.0",
		token,
		map[string]any{"msgraph_host": mockServer.URL},
		nil,
		false,
	)
	require.Error(t, err, "GetGroups should return an error instead of panicking on invalid delegated tokens")
}

// TestClassifyGraphTokenAcquisitionError verifies the #1721 regression
// boundary at the classification level. Only a positively confirmed
// device-authentication failure (AADSTS50155) must be classified as a
// RetryWithDeviceAuthError. Every other error must not be, including
// ErrMissingClientCredentials (AADSTS7000218), any other himmelblau error
// (unknown or future AADSTS codes) and any other acquisition failure.
// Otherwise the broker would clear the cached device registration data and
// force a new Entra device enrollment, even though the registration itself
// was never confirmed invalid.
func TestClassifyGraphTokenAcquisitionError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err error

		wantRetryWithDeviceAuth bool
		wantForDisplay          bool
		wantDeviceDisabled      bool
	}{
		"Device_disabled_denies_login": {
			err:                himmelblau.ErrDeviceDisabled,
			wantDeviceDisabled: true,
		},
		"Invalid_redirect_URI_is_displayed_to_the_user": {
			err:            himmelblau.ErrInvalidRedirectURI,
			wantForDisplay: true,
		},
		"Device_authentication_failed_retries_with_device_auth": {
			err:                     himmelblau.ErrDeviceAuthenticationFailed,
			wantRetryWithDeviceAuth: true,
		},
		"Missing_client_credentials_is_a_plain_error": {
			err: himmelblau.ErrMissingClientCredentials,
		},
		"Unclassified_token_acquisition_error_is_a_plain_error": {
			err: errors.New("unclassified token acquisition error"),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := msentraid.ClassifyGraphTokenAcquisitionError(tc.err)
			require.Error(t, got, "classifyGraphTokenAcquisitionError should always return an error for a non-nil input")

			var retryWithDeviceAuthErr *providerErrors.RetryWithDeviceAuthError
			require.Equal(t, tc.wantRetryWithDeviceAuth, errors.As(got, &retryWithDeviceAuthErr),
				"unexpected RetryWithDeviceAuthError classification")

			var forDisplayErr *providerErrors.ForDisplayError
			require.Equal(t, tc.wantForDisplay, errors.As(got, &forDisplayErr),
				"unexpected ForDisplayError classification")

			require.Equal(t, tc.wantDeviceDisabled, errors.Is(got, providerErrors.ErrDeviceDisabled),
				"unexpected ErrDeviceDisabled classification")
		})
	}
}

func TestAcquireGraphAccessTokenWithRetry(t *testing.T) {
	t.Parallel()

	otherErr := errors.New("token endpoint unavailable")
	tests := map[string]struct {
		errs          []error
		tokens        []string
		wantToken     string
		wantErr       error
		wantCalls     int
		retryInterval time.Duration
		retryTimeout  time.Duration
		cancelOnCall  int
		cancelBefore  bool
		cancelAfter   time.Duration
	}{
		"Transient_device_authentication_failure_retries_until_success": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed, himmelblau.ErrDeviceAuthenticationFailed, nil},
			tokens:        []string{"", "", "access-token"},
			wantToken:     "access-token",
			wantCalls:     3,
			retryInterval: 0,
			retryTimeout:  time.Second,
		},
		"Persistent_device_authentication_failure_is_returned": {
			errs:      []error{himmelblau.ErrDeviceAuthenticationFailed},
			wantErr:   himmelblau.ErrDeviceAuthenticationFailed,
			wantCalls: 3,
			// Non-coincident deadlines: retries at 0/2/4 ms and the timeout at
			// 5 ms, so the retry and timeout timers never become due together.
			retryInterval: 2 * time.Millisecond,
			retryTimeout:  5 * time.Millisecond,
		},
		"Retry_result_with_other_error_is_not_destructive": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed, otherErr},
			wantErr:       otherErr,
			wantCalls:     2,
			retryInterval: 0,
			retryTimeout:  time.Second,
		},
		"Other_errors_are_not_retried": {
			errs:      []error{otherErr},
			wantErr:   otherErr,
			wantCalls: 1,
			// A short interval makes this case fail loudly if the helper ever
			// starts retrying every error instead of only AADSTS50155.
			retryInterval: time.Millisecond,
			retryTimeout:  time.Second,
		},
		"Cancelled_request_is_not_retried": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed},
			wantErr:       context.Canceled,
			wantCalls:     1,
			retryInterval: time.Second,
			retryTimeout:  time.Second,
			cancelOnCall:  1,
		},
		"Token_returned_after_cancellation_is_rejected": {
			errs:          []error{nil},
			tokens:        []string{"access-token"},
			wantErr:       context.Canceled,
			wantCalls:     1,
			retryInterval: time.Second,
			retryTimeout:  time.Second,
			cancelOnCall:  1,
		},
		"Retry_token_returned_after_cancellation_is_rejected": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed, nil},
			tokens:        []string{"", "access-token"},
			wantErr:       context.Canceled,
			wantCalls:     2,
			retryInterval: 0,
			retryTimeout:  time.Second,
			cancelOnCall:  2,
		},
		"Already_cancelled_request_does_not_acquire_a_token": {
			errs:          []error{nil},
			tokens:        []string{"access-token"},
			wantErr:       context.Canceled,
			retryInterval: time.Second,
			retryTimeout:  time.Second,
			cancelBefore:  true,
		},
		"Cancelled_during_the_retry_delay_is_not_retried": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed},
			wantErr:       context.Canceled,
			wantCalls:     1,
			retryInterval: time.Hour,
			retryTimeout:  time.Hour,
			cancelAfter:   time.Minute,
		},
		"Retry_and_timeout_due_together_do_not_start_another_exchange": {
			errs:          []error{himmelblau.ErrDeviceAuthenticationFailed},
			wantErr:       himmelblau.ErrDeviceAuthenticationFailed,
			wantCalls:     1,
			retryInterval: 5 * time.Millisecond,
			retryTimeout:  5 * time.Millisecond,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				if tc.cancelBefore {
					cancel()
				}
				// synctest advances the fake clock, so a cancellation during the
				// retry delay does not make the test wait.
				if tc.cancelAfter != 0 {
					time.AfterFunc(tc.cancelAfter, cancel)
				}

				calls := 0
				gotToken, gotErr := msentraid.AcquireGraphAccessTokenWithRetry(ctx, func() (string, error) {
					calls++
					if calls == tc.cancelOnCall {
						cancel()
					}
					token := ""
					if calls <= len(tc.tokens) {
						token = tc.tokens[calls-1]
					}
					err := tc.errs[min(calls-1, len(tc.errs)-1)]
					return token, err
				}, tc.retryInterval, tc.retryTimeout)

				if tc.wantErr != nil {
					require.ErrorIs(t, gotErr, tc.wantErr)
				} else {
					require.NoError(t, gotErr)
				}
				require.Equal(t, tc.wantToken, gotToken)
				require.Equal(t, tc.wantCalls, calls)
			})
		})
	}
}

func TestGetGroupsRetriesTransientDeviceAuthenticationFailure(t *testing.T) {
	t.Parallel()

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": "User.Read",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	graphAccessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"scp": "GroupMember.Read.All",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	graphAccessTokenStr, err := graphAccessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign Graph access token")

	mockServer, cleanup := startMockMSServer(t, nil)
	t.Cleanup(cleanup)

	var acquireCalls atomic.Int32
	p := msentraid.New()
	p.SetTokenScopesForGraphAPI([]string{"GroupMember.Read.All"})
	// No retry delay: the retry timing is tested under synctest in
	// TestAcquireGraphAccessTokenWithRetry, so this test must not wait.
	p.SetGraphTokenAcquisitionRetryForTests(0, time.Second)
	p.SetGraphAccessTokenAcquirerForTests(func(
		context.Context,
		string,
		string,
		*oauth2.Token,
		himmelblau.DeviceRegistrationData,
	) (string, error) {
		if acquireCalls.Add(1) < 3 {
			return "", himmelblau.ErrDeviceAuthenticationFailed
		}
		return graphAccessTokenStr, nil
	})

	deviceRegistrationData, err := json.Marshal(himmelblau.DeviceRegistrationData{})
	require.NoError(t, err)

	got, err := p.GetGroups(
		context.Background(),
		"client-id",
		"tenant-id",
		&oauth2.Token{AccessToken: accessTokenStr, RefreshToken: "refresh-token"},
		map[string]any{"msgraph_host": mockServer.URL},
		deviceRegistrationData,
		true,
	)
	require.NoError(t, err, "GetGroups should retry transient device authentication failures")
	require.Equal(t, int32(3), acquireCalls.Load(), "Graph token acquisition should be retried until it succeeds")
	require.ElementsMatch(t, []info.Group{
		{Name: "group1", UGID: "id1"},
		{Name: "group2", UGID: "id2"},
	}, got.Groups)
}

func TestGetGroupsClientCredentialsUsesConfiguredIssuerAndGraphHosts(t *testing.T) {
	t.Parallel()

	const (
		clientID     = "client-id"
		clientSecret = "client-secret"
		tenantID     = "tenant-id"
		userOID      = "user-oid"
	)

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"oid": userOID,
		"scp": "User.Read",
	})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")

	var tokenEndpointCalled atomic.Bool
	var graphEndpointCalled atomic.Bool
	var mockServer *httptest.Server
	mockServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/"+tenantID+"/oauth2/v2.0/token":
			tokenEndpointCalled.Store(true)
			require.NoError(t, r.ParseForm(), "failed to parse client credentials form")
			require.Equal(t, "client_credentials", r.Form.Get("grant_type"))
			require.Equal(t, clientID, r.Form.Get("client_id"))
			require.Equal(t, clientSecret, r.Form.Get("client_secret"))
			require.Equal(t, mockServer.URL+"/.default", r.Form.Get("scope"))

			appToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()})
			appTokenStr, err := appToken.SignedString(testutils.MockKey)
			require.NoError(t, err, "failed to sign app token")

			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, appTokenStr)

		case r.Method == http.MethodGet &&
			strings.Contains(r.URL.Path, "/users/"+userOID+"/") &&
			strings.Contains(r.URL.Path, "/transitiveMemberOf/") &&
			strings.HasSuffix(r.URL.Path, "graph.group"):
			graphEndpointCalled.Store(true)
			simpleGroupHandler(w, r)

		default:
			require.Fail(t, "unexpected request", "method=%s path=%s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(mockServer.Close)

	p := msentraid.New()
	p.SetGraphClientSecret(clientSecret)

	got, err := p.GetGroups(
		context.Background(),
		clientID,
		fmt.Sprintf("%s/%s/v2.0", mockServer.URL, tenantID),
		&oauth2.Token{AccessToken: accessTokenStr},
		map[string]any{"msgraph_host": mockServer.URL + "/v1.0"},
		nil,
		false,
	)
	require.NoError(t, err, "GetGroups should use client credentials against configured hosts")
	require.True(t, tokenEndpointCalled.Load(), "client credentials token endpoint should have been called")
	require.True(t, graphEndpointCalled.Load(), "Graph users endpoint should have been called")
	require.ElementsMatch(t, []info.Group{
		{Name: "group1", UGID: "id1"},
		{Name: "group2", UGID: "id2"},
	}, got.Groups)
}

func TestIsTokenForDeviceRegistration(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		deviceRegistrationData []byte

		want bool
	}{
		"True_when_device_registration_data_is_present": {deviceRegistrationData: []byte("device-registration-data"), want: true},
		"False_when_device_registration_data_is_absent": {deviceRegistrationData: nil, want: false},
		"False_when_device_registration_data_is_empty":  {deviceRegistrationData: []byte{}, want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := msentraid.New()
			got := p.IsTokenForDeviceRegistration(&token.AuthCachedInfo{DeviceRegistrationData: tc.deviceRegistrationData})

			require.Equal(t, tc.want, got, "IsTokenForDeviceRegistration should return the expected value")
		})
	}
}

func TestMaybeRegisterDevice(t *testing.T) {
	t.Parallel()

	registrationData, err := json.Marshal(&himmelblau.DeviceRegistrationData{
		DeviceID:      "test-device-id",
		CertKey:       []byte("test-cert-key"),
		TransportKey:  []byte("test-transport-key"),
		AuthValue:     "test-auth-value",
		TPMMachineKey: []byte("test-tpm-machine-key"),
	})
	require.NoError(t, err, "Failed to marshal device registration data")

	type args = maybeRegisterDeviceArgs

	tests := map[string]struct {
		args

		wantErr bool
	}{
		"Successfully_registers_device":       {},
		"Reuses_existing_device_registration": {args: args{oldData: registrationData}},

		"Error_when_username_does_not_have_a_domain": {args: args{username: "userwithoutdomain"}, wantErr: true},
		"Error_when_discover_url_is_invalid_format":  {args: args{discoveryURL: "invalid-url"}, wantErr: true},
		"Error_when_discover_url_is_unreachable":     {args: args{discoveryURL: "http://invalid-url"}, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			registrationData, cleanup, err := maybeRegisterDevice(t, &tc.args)
			t.Cleanup(cleanup)
			if tc.wantErr {
				require.Error(t, err, "MaybeRegisterDevice should return an error")
				return
			}
			require.NoError(t, err, "MaybeRegisterDevice should not return an error")

			if tc.oldData != nil {
				require.Equal(t, tc.oldData, registrationData, "MaybeRegisterDevice should return the existing registration data")
			}

			// We don't compare the registration data with a golden file, because it differs every time due to the
			// generated keys. Instead, we just check that it's not empty.
			require.NotEmpty(t, registrationData, "MaybeRegisterDevice should return non-empty registration data")
		})
	}
}

type maybeRegisterDeviceArgs struct {
	username     string
	oldData      []byte
	discoveryURL string
}

func maybeRegisterDevice(
	t *testing.T,
	args *maybeRegisterDeviceArgs,
) ([]byte, func(), error) {
	// Start the mock MS server (or reuse the existing one)
	ensureMockMSServerForDeviceRegistration(t)
	mockServer := mockMSServerForDeviceRegistration

	if args == nil {
		args = &maybeRegisterDeviceArgs{}
	}

	if args.discoveryURL == "" {
		args.discoveryURL = mockServer.URL
	}

	if args.username == "" {
		args.username = "user@example.com"
	}

	// Make libhimmelblau use the mock MS server. These settings are global,
	// so test case which need different settings must not run in parallel.
	if args.discoveryURL == "" {
		// We don't need to set the environment variable, just ensure no other test is modifying it while we run.
		discoveryURLMu.RLock()
		defer discoveryURLMu.RUnlock()
	} else {
		// Set the environment variable for the duration of the test.
		discoveryURLMu.Lock()
		oldValue := os.Getenv("HIMMELBLAU_DISCOVERY_URL")
		err := os.Setenv("HIMMELBLAU_DISCOVERY_URL", args.discoveryURL)
		require.NoError(t, err, "Failed to set HIMMELBLAU_DISCOVERY_URL environment variable")
		defer func() {
			err := os.Setenv("HIMMELBLAU_DISCOVERY_URL", oldValue)
			discoveryURLMu.Unlock()
			require.NoError(t, err, "Failed to unset HIMMELBLAU_DISCOVERY_URL environment variable")
		}()
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{})
	accessTokenStr, err := accessToken.SignedString(testutils.MockKey)
	require.NoError(t, err, "Failed to sign access token")
	token := &oauth2.Token{
		AccessToken:  accessTokenStr,
		RefreshToken: "refreshtoken",
		Expiry:       time.Now().Add(1000 * time.Hour),
	}

	tenantID := "8de88d99-6d0f-44d7-a8a5-925b012e5940"
	issuerURL := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenantID)

	p := msentraid.New()

	return p.MaybeRegisterDevice(
		context.Background(),
		token,
		args.username,
		issuerURL,
		args.oldData,
	)
}

func TestUnixAttributeEnrichmentContract(t *testing.T) {
	// This test replaces the token acquisition function, so it must not run in parallel.
	const (
		uidAttribute = "extension_uidNumber"
		gidAttribute = "extension_gidNumber"
	)
	cachedUID := uint32(1000)
	cachedGID := uint32(2001)

	type contractOutcome struct {
		wantErr             bool
		partial             bool
		required            bool
		uidRequired         bool
		gidRequired         bool
		missing             bool
		forDisplay          bool
		policyDenial        bool
		deviceDisabled      bool
		invalidRedirectURI  bool
		retryWithDeviceAuth bool
		contextCanceled     bool
		wantUID             *uint32
		wantGroups          []info.Group
		wantEmptyUser       bool
	}

	userForCase := func(userResponse string, statusCode int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/me" {
				http.Error(w, "unexpected Graph request", http.StatusNotImplemented)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(statusCode)
			_, _ = fmt.Fprint(w, userResponse)
		}
	}

	withServer := func(t *testing.T, handler http.HandlerFunc) map[string]any {
		t.Helper()
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		return map[string]any{"msgraph_host": server.URL}
	}

	tests := map[string]struct {
		config        info.UnixAttributeConfig
		user          info.User
		groups        info.GroupFetchResult
		tokenScopes   string
		userResponse  string
		userStatus    int
		registration  []byte
		acquireErr    error
		cancelContext bool

		want contractOutcome
	}{
		"UID_read": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{"extension_uidNumber":1001}`,
			userStatus:   http.StatusOK,
			want:         contractOutcome{wantUID: new(uint32(1001))},
		},
		"UID_missing_optional": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{}`,
			userStatus:   http.StatusOK,
			want:         contractOutcome{wantUID: nil},
		},
		"UID_missing_required": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: true},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{}`,
			userStatus:   http.StatusOK,
			want:         contractOutcome{wantErr: true, partial: true, required: true, uidRequired: true, missing: true, wantUID: nil},
		},
		"UID_invalid_required": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: true},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{"extension_uidNumber":-1}`,
			userStatus:   http.StatusOK,
			want:         contractOutcome{wantErr: true, partial: true, required: true, uidRequired: true, missing: true, wantUID: nil},
		},
		"UID_unreadable_optional": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{"error":{"code":"InternalServerError","message":"temporary failure"}}`,
			userStatus:   http.StatusInternalServerError,
			want:         contractOutcome{wantUID: &cachedUID},
		},
		"UID_unreadable_required": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: true},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All User.Read",
			userResponse: `{"error":{"code":"InternalServerError","message":"temporary failure"}}`,
			userStatus:   http.StatusInternalServerError,
			want:         contractOutcome{wantErr: true, partial: true, required: true, uidRequired: true, wantUID: &cachedUID},
		},
		"UID_required_without_UserRead": {
			config:      info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: true},
			user:        info.User{UID: &cachedUID},
			tokenScopes: "GroupMember.Read.All",
			want:        contractOutcome{wantErr: true, partial: true, required: true, uidRequired: true, forDisplay: true, policyDenial: true, wantUID: &cachedUID},
		},
		"GID_read": {
			config: info.UnixAttributeConfig{GIDAttribute: gidAttribute},
			groups: info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}}},
			want:   contractOutcome{wantGroups: []info.Group{{Name: "engineering", UGID: "group-id", GID: new(uint32(2001))}}},
		},
		"GID_missing_optional": {
			config: info.UnixAttributeConfig{GIDAttribute: gidAttribute},
			user:   info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
			groups: info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
			want:   contractOutcome{wantGroups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
		},
		"GID_missing_required": {
			config: info.UnixAttributeConfig{GIDAttribute: gidAttribute, GIDRequired: true},
			user:   info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
			groups: info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
			want:   contractOutcome{wantErr: true, partial: true, required: true, gidRequired: true, missing: true, wantGroups: []info.Group{{Name: "engineering", UGID: "group-id"}}},
		},
		"GID_unreadable_optional": {
			config: info.UnixAttributeConfig{GIDAttribute: gidAttribute},
			user:   info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
			groups: info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}, GIDAttributeError: errors.New("temporary failure")},
			want:   contractOutcome{wantGroups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
		},
		"GID_unreadable_required": {
			config: info.UnixAttributeConfig{GIDAttribute: gidAttribute, GIDRequired: true},
			user:   info.User{Groups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
			groups: info.GroupFetchResult{Groups: []info.Group{{Name: "engineering", UGID: "group-id"}}, GIDAttributeError: errors.New("temporary failure")},
			want:   contractOutcome{wantErr: true, partial: true, required: true, gidRequired: true, wantGroups: []info.Group{{Name: "engineering", UGID: "group-id", GID: &cachedGID}}},
		},
		"device_disabled_is_bare": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			tokenScopes:  "GroupMember.Read.All",
			registration: []byte("{}"),
			acquireErr:   himmelblau.ErrDeviceDisabled,
			want:         contractOutcome{wantErr: true, deviceDisabled: true, wantEmptyUser: true},
		},
		"invalid_redirect_is_bare_for_display": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			tokenScopes:  "GroupMember.Read.All",
			registration: []byte("{}"),
			acquireErr:   himmelblau.ErrInvalidRedirectURI,
			want:         contractOutcome{wantErr: true, forDisplay: true, invalidRedirectURI: true, wantEmptyUser: true},
		},
		"context_cancellation_is_bare": {
			config:        info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			cancelContext: true,
			want:          contractOutcome{wantErr: true, contextCanceled: true, wantEmptyUser: true},
		},
		"UID_retry_with_device_auth_required": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute, UIDRequired: true},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All",
			registration: []byte("{}"),
			acquireErr:   himmelblau.ErrDeviceAuthenticationFailed,
			want:         contractOutcome{wantErr: true, partial: true, required: true, uidRequired: true, retryWithDeviceAuth: true, wantUID: &cachedUID},
		},
		"UID_retry_with_device_auth_optional": {
			config:       info.UnixAttributeConfig{UIDAttribute: uidAttribute},
			user:         info.User{UID: &cachedUID},
			tokenScopes:  "GroupMember.Read.All",
			registration: []byte("{}"),
			acquireErr:   himmelblau.ErrDeviceAuthenticationFailed,
			want:         contractOutcome{wantUID: &cachedUID},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tokenScopes := tc.tokenScopes
			if tokenScopes == "" {
				tokenScopes = "GroupMember.Read.All User.Read"
			}
			tokenString := unixEnrichmentTokenForTests(t, tokenScopes)
			var providerMetadata map[string]any
			if tc.userResponse != "" || tc.userStatus != 0 {
				userStatus := tc.userStatus
				if userStatus == 0 {
					userStatus = http.StatusOK
				}
				providerMetadata = withServer(t, userForCase(tc.userResponse, userStatus))
			}
			if tc.acquireErr != nil {
				restore := msentraid.SetAcquireAccessTokenForGraphAPI(func(_ context.Context, _ string, _ string, _ *oauth2.Token, _ himmelblau.DeviceRegistrationData, _ []string) (string, error) {
					return "", tc.acquireErr
				})
				t.Cleanup(restore)
			}
			ctx := context.Background()
			if tc.cancelContext {
				cancelCtx, cancel := context.WithCancel(context.Background())
				cancel()
				ctx = cancelCtx
			}

			got, err := msentraid.New().EnrichUserWithUnixAttributes(
				ctx,
				tc.user,
				tc.groups,
				"client-id",
				"https://issuer.example/tenant/v2.0",
				&oauth2.Token{AccessToken: tokenString},
				providerMetadata,
				tc.registration,
				tc.config,
			)

			require.Equal(t, tc.want.wantErr, err != nil)
			if tc.want.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want.partial, errors.Is(err, info.ErrUnixAttributePartial))
			require.Equal(t, tc.want.required, errors.Is(err, info.ErrUnixAttributeRequired))
			require.Equal(t, tc.want.uidRequired, errors.Is(err, info.ErrUnixUIDRequired))
			require.Equal(t, tc.want.gidRequired, errors.Is(err, info.ErrUnixGIDRequired))
			require.Equal(t, tc.want.missing, errors.Is(err, info.ErrUnixAttributeMissing))
			require.Equal(t, tc.want.deviceDisabled, errors.Is(err, providerErrors.ErrDeviceDisabled))
			require.Equal(t, tc.want.invalidRedirectURI, errors.Is(err, providerErrors.ErrInvalidRedirectURI))
			require.Equal(t, tc.want.contextCanceled, errors.Is(err, context.Canceled))

			var retryErr *providerErrors.RetryWithDeviceAuthError
			require.Equal(t, tc.want.retryWithDeviceAuth, errors.As(err, &retryErr))
			var displayErr *providerErrors.ForDisplayError
			require.Equal(t, tc.want.forDisplay, errors.As(err, &displayErr))
			if tc.want.forDisplay {
				require.Equal(t, tc.want.policyDenial, displayErr.PolicyDenial)
			}

			if tc.want.wantEmptyUser {
				require.Equal(t, info.User{}, got)
			}
			if !tc.want.wantEmptyUser {
				require.Equal(t, tc.want.wantUID, got.UID)
				if tc.want.wantGroups != nil || len(tc.groups.Groups) > 0 {
					require.Equal(t, tc.want.wantGroups, got.Groups)
				}
			}
		})
	}
}

func TestIsTokenExpiredError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		errorCode        string
		errorDescription string

		wantExpired bool
	}{
		"AADSTS50078_mfa_session_expired":              {errorCode: "invalid_grant", errorDescription: "AADSTS50078: Presented multi-factor authentication has expired due to policies configured by your administrator.", wantExpired: true},
		"AADSTS50089_flow_token_expired":               {errorCode: "invalid_grant", errorDescription: "AADSTS50089: Flow token has expired. User needs to reauthenticate.", wantExpired: true},
		"AADSTS50173_token_expired":                    {errorCode: "invalid_grant", errorDescription: "AADSTS50173: The provided grant has expired", wantExpired: true},
		"AADSTS70008_token_expired_due_to_inactivity":  {errorCode: "invalid_grant", errorDescription: "AADSTS70008: The refresh token has expired due to inactivity.", wantExpired: true},
		"AADSTS70043_token_expired":                    {errorCode: "invalid_grant", errorDescription: "AADSTS70043: The refresh token has expired or is invalid", wantExpired: true},
		"AADSTS700082_token_expired_due_to_inactivity": {errorCode: "invalid_grant", errorDescription: "AADSTS700082: The refresh token has expired due to inactivity.", wantExpired: true},

		"AADSTS50057_user_disabled": {errorCode: "invalid_grant", errorDescription: "AADSTS50057: The user account is disabled.", wantExpired: false},
		"Other_invalid_grant":       {errorCode: "invalid_grant", errorDescription: "AADSTS65001: The user or administrator has not consented to use the application.", wantExpired: false},
		"Non_invalid_grant_error":   {errorCode: "access_denied", errorDescription: "AADSTS50173: The provided grant has expired", wantExpired: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := msentraid.New()
			err := &oauth2.RetrieveError{
				ErrorCode:        tc.errorCode,
				ErrorDescription: tc.errorDescription,
			}
			got := p.IsTokenExpiredError(err)
			require.Equal(t, tc.wantExpired, got, "IsTokenExpiredError returned unexpected result")
		})
	}
}

func TestMain(m *testing.M) {
	log.SetLevel(log.DebugLevel)

	m.Run()
}
