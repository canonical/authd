package genericprovider_test

import (
	"encoding/json"
	"fmt"
	"testing"

	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/genericprovider"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestGetUserInfo(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		claims           map[string]interface{}
		wantUser         info.User
		wantErr          bool
		wantMissingClaim string
		wantForDisplay   bool
		wantErrIs        error
	}{
		"Successfully_get_user_info_with_all_fields": {
			claims: map[string]interface{}{
				"sub":            "sub123",
				"email":          "user@example.com",
				"email_verified": true,
				"home":           "/home/user",
				"shell":          "/bin/bash",
				"name":           "Test User",
			},
			wantUser: info.NewUser("user@example.com", "/home/user", "sub123", "/bin/bash", "Test User", nil),
		},
		"Successfully_get_user_info_with_minimal_fields": {
			claims: map[string]interface{}{
				"sub":            "sub123",
				"email":          "user@example.com",
				"email_verified": true,
			},
			wantUser: info.NewUser("user@example.com", "", "sub123", "", "", nil),
		},

		"Error_when_sub_is_missing": {
			claims: map[string]interface{}{
				"email":          "user@example.com",
				"email_verified": false,
			},
			wantErr: true,
		},
		"Error_when_email_is_missing": {
			claims: map[string]interface{}{
				"sub": "sub123",
			},
			wantErr: true,
		},
		"Error_when_email_verified_is_missing": {
			claims: map[string]interface{}{
				"sub":   "sub123",
				"email": "user@example.com",
			},
			wantErr:          true,
			wantMissingClaim: "email_verified",
			wantForDisplay:   true,
			wantErrIs:        providerErrors.ErrEmailNotVerified,
		},
		"Error_when_email_is_not_verified": {
			claims: map[string]interface{}{
				"email":          "user@example.com",
				"sub":            "sub123",
				"email_verified": false,
			},
			wantErr:        true,
			wantForDisplay: true,
			wantErrIs:      providerErrors.ErrEmailNotVerified,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := genericprovider.New()
			mockToken := &mockIDToken{claims: tc.claims}

			user, err := p.GetUserInfo(mockToken, false)
			t.Logf("GetUserInfo error: %v", err)

			if tc.wantErr {
				require.Error(t, err)
				if tc.wantMissingClaim != "" {
					var missingClaimErr *providerErrors.MissingClaimError
					require.ErrorAs(t, err, &missingClaimErr)
					require.Equal(t, tc.wantMissingClaim, missingClaimErr.Claim)
				}
				if tc.wantForDisplay {
					var forDisplayErr *providerErrors.ForDisplayError
					require.ErrorAs(t, err, &forDisplayErr)
				}
				if tc.wantErrIs != nil {
					require.ErrorIs(t, err, tc.wantErrIs)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantUser, user)
		})
	}
}

type mockIDToken struct {
	claims map[string]interface{}
}

func (m *mockIDToken) Claims(v interface{}) error {
	data, err := json.Marshal(m.claims)
	if err != nil {
		return fmt.Errorf("failed to marshal claims: %v", err)
	}

	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("failed to unmarshal claims: %v", err)
	}

	return nil
}

func TestIsTokenExpiredError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		errorCode        string
		errorDescription string

		wantExpired bool
	}{
		"Keycloak_session_not_active":         {errorCode: "invalid_grant", errorDescription: "Session not active", wantExpired: true},
		"Keycloak_offline_session_not_active": {errorCode: "invalid_grant", errorDescription: "Offline session not active", wantExpired: true},
		"Keycloak_token_not_active":           {errorCode: "invalid_grant", errorDescription: "Token is not active", wantExpired: true},
		"Keycloak_stale_token":                {errorCode: "invalid_grant", errorDescription: "Stale token", wantExpired: true},
		"Okta_refresh_token_expired":          {errorCode: "invalid_grant", errorDescription: "The refresh token is invalid or expired.", wantExpired: true},

		"Non_invalid_grant_error":           {errorCode: "access_denied", errorDescription: "Session not active", wantExpired: false},
		"Keycloak_user_disabled":            {errorCode: "invalid_grant", errorDescription: "User disabled", wantExpired: false},
		"Unknown_invalid_grant_description": {errorCode: "invalid_grant", errorDescription: "The user has not consented to the application.", wantExpired: false},
		"Empty_description":                 {errorCode: "invalid_grant", errorDescription: "", wantExpired: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := genericprovider.New()
			err := &oauth2.RetrieveError{
				ErrorCode:        tc.errorCode,
				ErrorDescription: tc.errorDescription,
			}
			got := p.IsTokenExpiredError(err)
			require.Equal(t, tc.wantExpired, got, "IsTokenExpiredError returned unexpected result")
		})
	}
}
