// Package token provides functions to save and load tokens from disk.
package token

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/canonical/authd/brokers/internal/providers/info"
	"golang.org/x/oauth2"
)

// AuthCachedInfo represents the token that will be saved on disk for offline authentication.
type AuthCachedInfo struct {
	Token                  *oauth2.Token
	ExtraFields            map[string]interface{}
	RawIDToken             string
	ProviderMetadata       map[string]interface{}
	UserInfo               info.User
	DeviceRegistrationData []byte
	// DeviceRegistrationDataObtainedAt stores the Unix timestamp of the fresh
	// device registration data, and is cleared once a group lookup succeeds with
	// it. Entra can need time to replicate a new device, so a confirmed
	// device-authentication failure inside the replication window keeps the data
	// instead of discarding it.
	DeviceRegistrationDataObtainedAt int64 `json:",omitempty"`
	DeviceIsDisabled                 bool
	UserIsDisabled                   bool
	// UnixAttributeNames are the attribute names that the Unix IDs in UserInfo
	// were read from. A nil value means that the names are unknown, so the
	// cached Unix IDs cannot be trusted.
	UnixAttributeNames *UnixAttributeNames `json:",omitempty"`
	// ObtainedViaEntraAuth is set when the token was obtained through the
	// entra_auth flow. On a returning login it selects the refresh path:
	// these tokens are refreshed as the Microsoft Broker App (public client, no
	// client_secret) for the liveness/revocation check, rather than via the OIDC
	// app refresh used by device-auth tokens.
	ObtainedViaEntraAuth bool
}

// UnixAttributeNames are the Entra extension attribute names for the Unix UID and GID.
type UnixAttributeNames struct {
	UID string `json:",omitempty"`
	GID string `json:",omitempty"`
}

// NewAuthCachedInfo creates a new AuthCachedInfo. It sets the provided token and rawIDToken and the provider-specific
// extra fields which should be stored persistently.
func NewAuthCachedInfo(token *oauth2.Token, rawIDToken string, extraFields map[string]interface{}) *AuthCachedInfo {
	return &AuthCachedInfo{
		Token:       token,
		RawIDToken:  rawIDToken,
		ExtraFields: extraFields,
	}
}

// CacheAuthInfo saves the token to the given path.
func CacheAuthInfo(path string, token *AuthCachedInfo) (err error) {
	jsonData, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("could not marshal token: %v", err)
	}

	// Create issuer specific cache directory if it doesn't exist.
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("could not create token directory: %v", err)
	}

	if err = os.WriteFile(path, jsonData, 0600); err != nil {
		return fmt.Errorf("could not save token: %v", err)
	}

	return nil
}

// LoadAuthInfo reads the token from the given path.
func LoadAuthInfo(path string) (*AuthCachedInfo, error) {
	jsonData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read token: %w", err)
	}
	return ParseAuthInfo(jsonData)
}

// ParseAuthInfo decodes a token from its JSON content.
func ParseAuthInfo(jsonData []byte) (*AuthCachedInfo, error) {
	var cachedInfo AuthCachedInfo
	if err := json.Unmarshal(jsonData, &cachedInfo); err != nil {
		return nil, fmt.Errorf("could not unmarshal token: %w", err)
	}
	if cachedInfo.Token == nil {
		return nil, fmt.Errorf("could not unmarshal token: missing OAuth token")
	}
	// Set the extra fields of the token.
	if cachedInfo.ExtraFields != nil {
		cachedInfo.Token = cachedInfo.Token.WithExtra(cachedInfo.ExtraFields)
	}

	return &cachedInfo, nil
}
