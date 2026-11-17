//go:build withmsentraid

// Package msentraid is the Microsoft Entra ID specific extension.
package msentraid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/canonical/authd/brokers/internal/broker/authmodes"
	"github.com/canonical/authd/brokers/internal/consts"
	providerErrors "github.com/canonical/authd/brokers/internal/providers/errors"
	"github.com/canonical/authd/brokers/internal/providers/info"
	"github.com/canonical/authd/brokers/internal/providers/msentraid/himmelblau"
	"github.com/canonical/authd/brokers/internal/token"
	"github.com/canonical/authd/log"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/k0kubun/pp"
	msgraphsdk "github.com/microsoftgraph/msgraph-sdk-go"
	msgraphauth "github.com/microsoftgraph/msgraph-sdk-go-core/authentication"
	msgraphmodels "github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/microsoftgraph/msgraph-sdk-go/models/odataerrors"
	msgraphusers "github.com/microsoftgraph/msgraph-sdk-go/users"
	"golang.org/x/oauth2"
)

func init() {
	pp.ColoringEnabled = false
}

const (
	localGroupPrefix             = "linux-"
	defaultMSGraphHost           = "graph.microsoft.com"
	msgraphAPIVersion            = "v1.0"
	graphGroupMemberReadAllScope = "GroupMember.Read.All"
	graphUserReadScope           = "User.Read"
)

type graphAccessTokenAcquirer func(
	ctx context.Context,
	clientID string,
	tenantID string,
	token *oauth2.Token,
	data himmelblau.DeviceRegistrationData,
) (string, error)

// Provider is the Microsoft Entra ID provider implementation.
type Provider struct {
	expectedScopes []string

	// graphTokenAcquisitionRetryInterval is how often a failed AADSTS50155
	// exchange is retried, and graphTokenAcquisitionRetryTimeout bounds the
	// whole retry window. Tests shorten both with the setter in export_test.go.
	graphTokenAcquisitionRetryInterval time.Duration
	graphTokenAcquisitionRetryTimeout  time.Duration

	// Used in tests to replace the cgo-backed Graph token exchange.
	graphAccessTokenAcquirerForTests graphAccessTokenAcquirer

	// graphClientSecret, when non-empty, enables the app-only (client credentials)
	// path for group and Unix UID lookups. The secret belongs to the same client_id
	// configured in [oidc]; the app must have the GroupMember.Read.All (for groups)
	// and User.Read.All (for Unix UIDs) *Application* permissions admin-consented in
	// Entra. Populated by SetGraphClientSecret after parsing config.
	graphClientSecret string

	// Used as the token scopes of the access token for the Microsoft Graph API in tests.
	tokenScopesForGraphAPI []string

	// unixGIDAttribute is the configured Graph extension attribute that holds
	// a group's Unix GID. Set once at startup and never changed afterwards.
	unixGIDAttribute string
}

// SetGraphClientSecret stores the OIDC app's client secret so that GetGroups and
// EnrichUserWithUnixAttributes can fall back to the app-only (client credentials)
// Graph API path when the user's delegated token lacks the required Graph scope.
func (p *Provider) SetGraphClientSecret(secret string) {
	p.graphClientSecret = secret
}

// SetUnixGIDAttribute stores the Graph extension attribute that holds a group's
// Unix GID. It is set once at startup and used by GetGroups.
func (p *Provider) SetUnixGIDAttribute(attribute string) {
	p.unixGIDAttribute = attribute
}

const (
	// graphTokenAcquisitionRetryIntervalDefault is how often to retry AADSTS50155.
	graphTokenAcquisitionRetryIntervalDefault = time.Second
	// graphTokenAcquisitionRetryTimeoutDefault bounds retries while Entra
	// replicates a freshly registered device (see himmelblau-idm/himmelblau#113).
	graphTokenAcquisitionRetryTimeoutDefault = 10 * time.Second
)

// New returns a new MSEntraID provider.
func New() *Provider {
	return &Provider{
		expectedScopes:                     append(consts.DefaultScopes, "GroupMember.Read.All", "User.Read"),
		graphTokenAcquisitionRetryInterval: graphTokenAcquisitionRetryIntervalDefault,
		graphTokenAcquisitionRetryTimeout:  graphTokenAcquisitionRetryTimeoutDefault,
	}
}

// AdditionalScopes returns the generic scopes required by the EntraID provider.
func (p *Provider) AdditionalScopes() []string {
	return []string{oidc.ScopeOfflineAccess, "GroupMember.Read.All", "User.Read"}
}

// DisplayName returns the display name of the provider.
func (p *Provider) DisplayName() string {
	return "Microsoft Entra ID"
}

// AuthOptions returns the generic auth options required by the EntraID provider.
func (p *Provider) AuthOptions() []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{}
}

func (p *Provider) getTokenScopes(token *jwt.Token) ([]string, error) {
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("failed to cast token claims to MapClaims: %v", token.Claims)
	}
	scopesStr, ok := claims["scp"].(string)
	if !ok {
		return nil, fmt.Errorf("failed to cast scp claim to string: %v", claims["scp"])
	}
	return strings.Split(scopesStr, " "), nil
}

// GetExtraFields returns the extra fields of the token which should be stored persistently.
func (p *Provider) GetExtraFields(token *oauth2.Token) map[string]interface{} {
	return map[string]interface{}{
		"scope": token.Extra("scope"),
		"scp":   token.Extra("scp"),
	}
}

// GetMetadata returns relevant metadata about the provider.
func (p *Provider) GetMetadata(provider *oidc.Provider) (map[string]interface{}, error) {
	var claims struct {
		MSGraphHost string `json:"msgraph_host"`
	}

	if err := provider.Claims(&claims); err != nil {
		return nil, fmt.Errorf("failed to get provider claims: %v", err)
	}

	return map[string]interface{}{
		"msgraph_host": fmt.Sprintf("https://%s/%s", claims.MSGraphHost, msgraphAPIVersion),
	}, nil
}

// GetUserInfo returns the user info from the provided Claimer.
func (p *Provider) GetUserInfo(claimer info.Claimer, _ bool) (info.User, error) {
	var err error

	userClaims, err := p.userClaims(claimer)
	if err != nil {
		return info.User{}, err
	}

	// Use oid as the stable identifier: Entra ID's sub is pairwise per application
	// (it changes if the app registration changes), while oid is stable across all
	// apps within a tenant.
	stableID := userClaims.Oid
	if stableID == "" {
		return info.User{}, fmt.Errorf("oid claim is missing from the ID token")
	}

	return info.NewUser(
		userClaims.PreferredUserName,
		userClaims.Home,
		stableID,
		userClaims.Shell,
		userClaims.Gecos,
		nil,
	), nil
}

// UserInfoFromAccessToken extracts user info from an Entra access token's
// claims without verifying the signature. Access tokens use oid/upn-style claims
// rather than the OIDC preferred_username/sub pair that GetUserInfo expects, so
// remap them first and then reuse the standard GetUserInfo path.
func (p *Provider) UserInfoFromAccessToken(accessToken string) (info.User, error) {
	parsed, _, err := new(jwt.Parser).ParseUnverified(accessToken, jwt.MapClaims{})
	if err != nil {
		return info.User{}, fmt.Errorf("failed to parse access token claims: %w", err)
	}

	rawClaims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return info.User{}, errors.New("failed to cast access token claims to MapClaims")
	}
	if oid, _ := rawClaims["oid"].(string); oid != "" {
		rawClaims["sub"] = oid
	}
	if upn, _ := rawClaims["upn"].(string); upn != "" {
		rawClaims["preferred_username"] = upn
	} else if email, _ := rawClaims["email"].(string); email != "" {
		rawClaims["preferred_username"] = email
	}

	return p.GetUserInfo(tokenClaimer(rawClaims), false)
}

// GetGroups retrieves the groups the user is a member of via the Microsoft Graph API.
//
// There are three ways the groups can be resolved, tried in this order:
//
//  1. Client credentials (app-only): used when a [oidc] client_secret is
//     configured and the current token does not already carry the
//     GroupMember.Read.All scope. This is the path that makes the
//     entra_auth flow work *without* device registration: the
//     delegated token issued by the Microsoft Broker App during native MFA
//     cannot be exchanged for a Graph-scoped delegated token for our OIDC app
//     (the FOCI scope wall — see below), so we fall back to an
//     application-level token. It requires the app registration to hold the
//     GroupMember.Read.All *Application* permission with tenant admin consent.
//     Trade-off: an app-only token reflects the directory's group membership,
//     not the user's delegated session, so a per-user session revocation is not
//     observed at this step (the MFA challenge itself is the live per-user
//     check).
//  2. Device-registration token exchange: used when needsAccessTokenForGraphAPI
//     is set (the cached token was obtained via device registration). The PRT is
//     exchanged for a Graph-scoped access token.
//  3. The current delegated token directly, when it already carries
//     GroupMember.Read.All.
//
// FOCI scope wall: FOCI (Family of Client IDs) is the Microsoft mechanism by
// which a set of first-party apps — including the Microsoft Broker App that the
// native MFA flow authenticates as — share a single "family" refresh token. A
// family refresh token can only be redeemed for other apps in that family, not
// for an arbitrary third-party app such as our customer-registered OIDC app.
// Crossing from the broker to a delegated, Graph-scoped token for our OIDC app
// requires a Primary Refresh Token (PRT), which only exists once the device is
// registered. So without device registration there is no PRT, the broker's
// delegated token is walled off from our app's Graph scope, and strategy 1
// (the app-only token) is the only way to resolve groups.
//
// Strategy 1 is what lets register_device=false deployments resolve groups; if
// the project later decides to require register_device=true for the MFA flow,
// the client_secret path (and SetGraphClientSecret/GraphClientSecretSetter) can
// be dropped in favour of strategy 2 alone.
func (p *Provider) GetGroups(
	ctx context.Context,
	clientID string,
	issuerURL string,
	token *oauth2.Token,
	providerMetadata map[string]interface{},
	deviceRegistrationDataJSON []byte,
	needsAccessTokenForGraphAPI bool,
) (info.GroupFetchResult, error) {
	accessTokenStr := token.AccessToken
	accessTokenHasGraphScope := false
	// Parse early to check whether the token already carries the required graph scope.
	accessToken, _, parseErr := new(jwt.Parser).ParseUnverified(accessTokenStr, jwt.MapClaims{})
	if parseErr == nil {
		if scopes, scopeErr := p.getTokenScopes(accessToken); scopeErr == nil {
			accessTokenHasGraphScope = slices.Contains(scopes, graphGroupMemberReadAllScope)
		}
	}

	// If a client secret is configured and the token lacks the Graph scope, use
	// the app-only (client credentials) path instead of the delegated-token path.
	// This bypasses the FOCI scope wall that prevents third-party apps from
	// exchanging MFA tokens for Graph-scoped delegated tokens.
	//
	// Exclude tokens that need device-registration token exchange
	// (needsAccessTokenForGraphAPI): those have a PRT that can be exchanged for a
	// Graph-scoped token (strategy 2), which preserves the user's delegated
	// session semantics. This keeps register_device=true logins — both
	// device-code and entra_auth — on the PRT path even when a client_secret
	// is configured, so only entra_auth-without-device-registration tokens
	// take the app-only path.
	if p.graphClientSecret != "" && !accessTokenHasGraphScope && !needsAccessTokenForGraphAPI {
		if parseErr != nil {
			return info.GroupFetchResult{}, fmt.Errorf("failed to parse access token for client credentials group lookup: %w", parseErr)
		}
		oid, oidErr := p.getOIDFromToken(accessToken)
		if oidErr != nil {
			log.Noticef(ctx, "Could not extract OID from access token for client credentials path, falling back: %v", oidErr)
		} else {
			host := resolveMSGraphHost(providerMetadata)
			// Make the path switch observable: this resolves groups from the
			// directory's view of the user via an app-only token, NOT the user's
			// delegated session, so per-user session/account-status revocation is
			// not reflected here (see the GetGroups doc comment).
			log.Infof(ctx, "Resolving groups for OID %s via app-only client credentials (delegated token lacks GroupMember.Read.All)", oid)
			return p.fetchUserGroupsByClientCredentials(ctx, clientID, issuerURL, oid, host)
		}
	}

	if needsAccessTokenForGraphAPI && !accessTokenHasGraphScope {
		var data himmelblau.DeviceRegistrationData
		err := json.Unmarshal(deviceRegistrationDataJSON, &data)
		if err != nil {
			log.Noticef(ctx, "Could not decode device registration data: %v", err)
			return info.GroupFetchResult{}, fmt.Errorf("failed to unmarshal device registration data: %v", err)
		}

		tenantID := tenantID(issuerURL)
		accessTokenStr, err = acquireGraphAccessTokenWithRetry(ctx, func() (string, error) {
			return p.acquireGraphAccessToken(ctx, clientID, tenantID, token, data)
		}, p.graphTokenAcquisitionRetryInterval, p.graphTokenAcquisitionRetryTimeout)
		if err != nil {
			return info.GroupFetchResult{}, classifyGraphTokenAcquisitionError(err)
		}

		// Re-parse the newly acquired token.
		accessToken, _, parseErr = new(jwt.Parser).ParseUnverified(accessTokenStr, jwt.MapClaims{})
	}
	// Decode this Graph token's claims without verifying its signature. Authd uses
	// them for group lookup, not user identity; Microsoft Graph validates the
	// bearer token when the request reaches the API.
	if parseErr != nil {
		return info.GroupFetchResult{}, fmt.Errorf("failed to parse access token: %w", parseErr)
	}

	msgraphHost := resolveMSGraphHost(providerMetadata)

	return p.fetchUserGroups(ctx, accessToken, msgraphHost)
}

func (p *Provider) acquireGraphAccessToken(
	ctx context.Context,
	clientID string,
	tenantID string,
	token *oauth2.Token,
	data himmelblau.DeviceRegistrationData,
) (string, error) {
	if p.graphAccessTokenAcquirerForTests != nil {
		return p.graphAccessTokenAcquirerForTests(ctx, clientID, tenantID, token, data)
	}
	return acquireAccessTokenForGraphAPI(ctx, clientID, tenantID, token, data, []string{graphGroupMemberReadAllScope})
}

// acquireGraphAccessTokenWithRetry retries AADSTS50155 until the retry timeout
// expires so a single device-authentication failure does not immediately
// trigger re-enrollment. Retries are delayed to allow replication and are
// cancelled with the request.
func acquireGraphAccessTokenWithRetry(
	ctx context.Context,
	acquire func() (string, error),
	retryInterval time.Duration,
	retryTimeout time.Duration,
) (string, error) {
	var deadline time.Time
	for {
		// The exchange itself cannot be interrupted, so never start one for a
		// cancelled request and reject a token that arrives after cancellation.
		if err := ctx.Err(); err != nil {
			return "", err
		}
		accessToken, err := acquire()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if !errors.Is(err, himmelblau.ErrDeviceAuthenticationFailed) {
			return accessToken, err
		}

		if deadline.IsZero() {
			deadline = time.Now().Add(retryTimeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(min(retryInterval, time.Until(deadline))):
		}
		// The timeout wins over a retry that is due at the same time.
		if !time.Now().Before(deadline) {
			return accessToken, err
		}
	}
}

// classifyGraphTokenAcquisitionError maps a himmelblau Graph token acquisition
// error (from AcquireAccessTokenForGraphAPI) to the error the broker should see.
//
// Only ErrDeviceAuthenticationFailed (exact AADSTS50155, see the caveats
// documented on that error) is evidence that the device registration itself is
// invalid, so it is the only error mapped to RetryWithDeviceAuthError: the
// broker then discards the cached registration and forces device re-enrollment.
// Every other error, including ErrMissingClientCredentials (AADSTS7000218, an
// Entra app-configuration error) and unrecognized failures, is returned as a
// plain error, so the broker keeps the cached registration and falls back to
// cached groups instead of assuming the registration is stale.
func classifyGraphTokenAcquisitionError(err error) error {
	if errors.Is(err, himmelblau.ErrDeviceDisabled) {
		return fmt.Errorf("%w: %w", providerErrors.ErrDeviceDisabled, err)
	}
	if errors.Is(err, himmelblau.ErrInvalidRedirectURI) {
		msg := "Token acquisition failed: The app is misconfigured in Microsoft Entra (the redirect URI is missing or invalid). Please contact your administrator."
		return &providerErrors.ForDisplayError{Message: msg, Err: fmt.Errorf("%w: %w", providerErrors.ErrInvalidRedirectURI, err)}
	}
	wrapped := fmt.Errorf("failed to acquire access token for Microsoft Graph API: %w", err)
	if errors.Is(err, himmelblau.ErrDeviceAuthenticationFailed) {
		return &providerErrors.RetryWithDeviceAuthError{Err: wrapped}
	}
	return wrapped
}

// resolveMSGraphHost resolves the Microsoft Graph API host URL from provider metadata,
// falling back to the default public endpoint when metadata is absent or malformed.
func resolveMSGraphHost(providerMetadata map[string]interface{}) string {
	if providerMetadata["msgraph_host"] == nil {
		return fmt.Sprintf("https://%s/%s", defaultMSGraphHost, msgraphAPIVersion)
	}
	msgraphHost, ok := providerMetadata["msgraph_host"].(string)
	if !ok {
		return fmt.Sprintf("https://%s/%s", defaultMSGraphHost, msgraphAPIVersion)
	}
	// Handle the case that the provider metadata only contains the host without the protocol and API version,
	// as was the case before 5fc98520c45294ffb85bb27a81929e2ec1b89fcb. This fixes #858.
	if !strings.Contains(msgraphHost, "://") {
		msgraphHost = fmt.Sprintf("https://%s/%s", msgraphHost, msgraphAPIVersion)
	}
	return msgraphHost
}

type claims struct {
	PreferredUserName string `json:"preferred_username"`
	// Oid is the Object ID — the stable, cross-application identifier for a user
	// within an Entra ID tenant.
	Oid   string `json:"oid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
	Gecos string `json:"name"`
}

// tokenClaimer implements info.Claimer for a JWT MapClaims map,
// allowing access-token claims to be fed through the standard GetUserInfo path.
type tokenClaimer jwt.MapClaims

func (tc tokenClaimer) Claims(v any) error {
	b, err := json.Marshal(jwt.MapClaims(tc))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// userClaims returns the user claims parsed from the ID token.
func (p *Provider) userClaims(idToken info.Claimer) (claims, error) {
	var userClaims claims
	if err := idToken.Claims(&userClaims); err != nil {
		return claims{}, fmt.Errorf("failed to get ID token claims: %v", err)
	}
	return userClaims, nil
}

// newGraphServiceClient builds a Microsoft Graph client that authenticates with
// the given parsed JWT against the resolved Graph host.
func newGraphServiceClient(token *jwt.Token, msgraphHost string) (*msgraphsdk.GraphServiceClient, error) {
	cred := azureTokenCredential{token: token}
	auth, err := msgraphauth.NewAzureIdentityAuthenticationProvider(cred)
	if err != nil {
		return nil, fmt.Errorf("failed to create AzureIdentityAuthenticationProvider: %w", err)
	}

	adapter, err := msgraphsdk.NewGraphRequestAdapter(auth)
	if err != nil {
		return nil, fmt.Errorf("failed to create GraphRequestAdapter: %w", err)
	}
	adapter.SetBaseUrl(msgraphHost)

	return msgraphsdk.NewGraphServiceClient(adapter), nil
}

// fetchUserGroupsByClientCredentials acquires an application-level Graph API token
// via client credentials and fetches groups for the given user OID. It is used
// when the delegated token lacks GroupMember.Read.All (e.g., native Entra MFA flow).
func (p *Provider) fetchUserGroupsByClientCredentials(ctx context.Context, clientID, issuerURL, userOID, msgraphHost string) (info.GroupFetchResult, error) {
	log.Debugf(ctx, "Getting user groups via client credentials for OID %s", userOID)

	appTokenStr, err := acquireClientCredentialsToken(ctx, issuerURL, clientID, p.graphClientSecret, msgraphHost)
	if err != nil {
		return info.GroupFetchResult{}, fmt.Errorf("failed to acquire client credentials token for Graph API: %w", err)
	}

	appToken, _, err := new(jwt.Parser).ParseUnverified(appTokenStr, jwt.MapClaims{})
	if err != nil {
		return info.GroupFetchResult{}, fmt.Errorf("failed to parse client credentials token: %w", err)
	}

	client, err := newGraphServiceClient(appToken, msgraphHost)
	if err != nil {
		return info.GroupFetchResult{}, err
	}

	return fetchAndProcessSecurityGroups(p.unixGIDAttribute, func(fields []string) ([]msgraphmodels.Groupable, error) {
		return getSecurityGroupsByUserIDWithSelect(ctx, client, userOID, fields)
	})
}

// getOIDFromToken extracts the object ID (oid claim) from a parsed JWT token.
func (p *Provider) getOIDFromToken(token *jwt.Token) (string, error) {
	if token == nil {
		return "", errors.New("access token is nil")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", errors.New("failed to cast token claims to MapClaims")
	}
	oid, ok := claims["oid"].(string)
	if !ok || oid == "" {
		return "", errors.New("oid claim not found or empty in access token")
	}
	return oid, nil
}

// acquireClientCredentialsToken obtains an application-level access token for
// the resolved Microsoft Graph host using the OAuth2 client credentials flow.
func acquireClientCredentialsToken(ctx context.Context, issuerURL, clientID, clientSecret, msgraphHost string) (string, error) {
	tokenURL, err := clientCredentialsTokenURL(issuerURL)
	if err != nil {
		return "", err
	}
	scope, err := graphDefaultScope(msgraphHost)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", scope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to build client credentials request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("client credentials token request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("client credentials token request returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var result struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("failed to decode token response: %w", err)
	}
	if result.Error != "" {
		return "", fmt.Errorf("client credentials token error %q: %s", result.Error, result.ErrorDescription)
	}
	if result.AccessToken == "" {
		return "", errors.New("empty access_token in client credentials response")
	}
	return result.AccessToken, nil
}

func clientCredentialsTokenURL(issuerURL string) (string, error) {
	issuer, err := url.Parse(issuerURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse issuer URL: %w", err)
	}
	if issuer.Scheme == "" || issuer.Host == "" {
		return "", fmt.Errorf("issuer URL %q must include a scheme and host", issuerURL)
	}

	tid := tenantID(issuerURL)
	if tid == "" {
		return "", fmt.Errorf("tenant ID not found in issuer URL %q", issuerURL)
	}

	baseURL := (&url.URL{Scheme: issuer.Scheme, Host: issuer.Host}).String()
	tokenURL, err := url.JoinPath(baseURL, url.PathEscape(tid), "oauth2", "v2.0", "token")
	if err != nil {
		return "", fmt.Errorf("failed to construct client credentials token URL: %w", err)
	}

	return tokenURL, nil
}

func graphDefaultScope(msgraphHost string) (string, error) {
	graphURL, err := url.Parse(msgraphHost)
	if err != nil {
		return "", fmt.Errorf("failed to parse Microsoft Graph host: %w", err)
	}
	if graphURL.Scheme == "" || graphURL.Host == "" {
		return "", fmt.Errorf("the Microsoft Graph host %q must include a scheme and host", msgraphHost)
	}

	return (&url.URL{Scheme: graphURL.Scheme, Host: graphURL.Host, Path: ".default"}).String(), nil
}

// fetchUserGroups accesses the Microsoft Graph API to get the groups the user is a member of.
func (p *Provider) fetchUserGroups(ctx context.Context, token *jwt.Token, msgraphHost string) (info.GroupFetchResult, error) {
	log.Debug(context.Background(), "Getting user groups from Microsoft Graph API")

	var err error
	scopes := p.tokenScopesForGraphAPI

	if scopes == nil {
		scopes, err = p.getTokenScopes(token)
		if err != nil {
			return info.GroupFetchResult{}, err
		}
	}

	// Check if the token has the GroupMember.Read.All scope
	if !slices.Contains(scopes, graphGroupMemberReadAllScope) {
		msg := "Error: the Microsoft Entra ID app is missing the GroupMember.Read.All permission"
		return info.GroupFetchResult{}, &providerErrors.ForDisplayError{Message: msg, PolicyDenial: true}
	}

	client, err := newGraphServiceClient(token, msgraphHost)
	if err != nil {
		return info.GroupFetchResult{}, err
	}

	return fetchAndProcessSecurityGroups(p.unixGIDAttribute, func(fields []string) ([]msgraphmodels.Groupable, error) {
		return getSecurityGroupsWithSelect(ctx, client, fields)
	})
}

func fetchAndProcessSecurityGroups(
	unixGIDAttribute string,
	fetch func(fields []string) ([]msgraphmodels.Groupable, error),
) (info.GroupFetchResult, error) {
	var fields []string
	if unixGIDAttribute != "" {
		fields = groupSelectFields(unixGIDAttribute)
	}

	graphGroups, err := fetch(fields)
	if err != nil && unixGIDAttribute != "" && isHTTPBadRequest(err) {
		gidAttributeErr := fmt.Errorf("could not read Unix GID attribute %q: %w", unixGIDAttribute, err)
		graphGroups, err = fetch(nil)
		if err != nil {
			return info.GroupFetchResult{}, errors.Join(gidAttributeErr, err)
		}

		// Keep distinct groups with the same name until the cached GIDs are restored,
		// so that enrichment can apply the same ambiguity rules as a successful lookup.
		groups, processErr := processSecurityGroupsForUnixAttributeEnrichment(graphGroups, "")
		if processErr != nil {
			return info.GroupFetchResult{}, errors.Join(gidAttributeErr, processErr)
		}
		return info.GroupFetchResult{Groups: groups, GIDAttributeError: gidAttributeErr}, nil
	}
	if err != nil {
		return info.GroupFetchResult{}, err
	}

	var groups []info.Group
	if unixGIDAttribute == "" {
		groups, err = processSecurityGroups(graphGroups)
	} else {
		groups, err = processSecurityGroupsForUnixAttributeEnrichment(graphGroups, unixGIDAttribute)
		if err == nil {
			groups = normalizeGroupGIDs(groups)
		}
	}
	if err != nil {
		return info.GroupFetchResult{}, err
	}
	return info.GroupFetchResult{Groups: groups}, nil
}

// isHTTPBadRequest reports whether err is a Microsoft Graph error response with
// status 400. Graph returns 400 for an unknown property in $select.
func isHTTPBadRequest(err error) bool {
	var odataErr *odataerrors.ODataError
	if errors.As(err, &odataErr) {
		return odataErr.GetStatusCode() == http.StatusBadRequest
	}
	var responseErr *azcore.ResponseError
	if errors.As(err, &responseErr) {
		return responseErr.StatusCode == http.StatusBadRequest
	}
	return false
}

// processSecurityGroups converts Graph API groups into the internal
// representation, deduplicating and normalising names.
func processSecurityGroups(graphGroups []msgraphmodels.Groupable) ([]info.Group, error) {
	groups, err := processSecurityGroupsForUnixAttributeEnrichment(graphGroups, "")
	if err != nil {
		return nil, err
	}
	return deduplicateSecurityGroups(groups), nil
}

// processSecurityGroupsWithGID is used by tests to process Graph groups and their Unix GIDs.
func processSecurityGroupsWithGID(graphGroups []msgraphmodels.Groupable, gidAttribute string) ([]info.Group, error) {
	groups, err := processSecurityGroupsForUnixAttributeEnrichment(graphGroups, gidAttribute)
	if err != nil {
		return nil, err
	}
	return normalizeGroupGIDs(groups), nil
}

// processSecurityGroupsForUnixAttributeEnrichment normalises Graph groups and
// parses the configured Unix GID attribute into each remote group.
func processSecurityGroupsForUnixAttributeEnrichment(graphGroups []msgraphmodels.Groupable, gidAttribute string) ([]info.Group, error) {
	var groups []info.Group
	for _, msGroup := range graphGroups {
		var group info.Group

		idPtr := msGroup.GetId()
		if idPtr == nil {
			log.Warning(context.Background(), pp.Sprintf("Could not get ID for group: %v", msGroup))
			return nil, errors.New("could not get group id")
		}
		id := *idPtr

		msGroupNamePtr := msGroup.GetDisplayName()
		if msGroupNamePtr == nil {
			log.Warning(context.Background(), pp.Sprintf("Could not get display name for group object (ID: %s): %v", id, msGroup))
			return nil, errors.New("could not get group name")
		}
		msGroupName := *msGroupNamePtr

		// Microsoft groups are case-insensitive, see https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules
		normalizedName := strings.ToLower(msGroupName)
		group.Name = normalizedName

		isLocalGroup := strings.HasPrefix(group.Name, localGroupPrefix)
		if isLocalGroup {
			group.Name = strings.TrimPrefix(group.Name, localGroupPrefix)
		}

		// Don't set the UGID for local groups, because that's how the user manager differentiates between local and
		// remote groups.
		if !isLocalGroup {
			group.UGID = id
		}

		if !isLocalGroup && gidAttribute != "" {
			gid, err := parseConfiguredUnixID(msGroup.GetAdditionalData(), gidAttribute, fmt.Sprintf("group %q", group.Name), false)
			if err != nil {
				log.Warningf(context.Background(), "Could not parse Unix GID attribute %q for group %q: %v", gidAttribute, group.Name, err)
			} else {
				group.GID = gid
			}
		}
		groups = append(groups, group)
	}

	return groups, nil
}

// normalizeGroupGIDs omits conflicting GIDs on the full group list before
// deduplicating names, so a group hidden by a name collision cannot hide a GID
// conflict.
func normalizeGroupGIDs(groups []info.Group) []info.Group {
	return deduplicateSecurityGroups(omitConflictingGIDs(groups))
}

// keepCachedGIDs sets the GID of each group that has none to the cached GID of
// the group with the same UGID.
func keepCachedGIDs(groups, cached []info.Group) {
	// The first cached GID of a UGID wins.
	cachedGIDs := make(map[string]uint32, len(cached))
	for _, c := range cached {
		if c.UGID == "" || c.GID == nil {
			continue
		}
		if _, ok := cachedGIDs[c.UGID]; !ok {
			cachedGIDs[c.UGID] = *c.GID
		}
	}

	for i := range groups {
		if groups[i].UGID == "" || groups[i].GID != nil {
			continue
		}
		if gid, ok := cachedGIDs[groups[i].UGID]; ok {
			groups[i].GID = &gid
		}
	}
}

// omitConflictingGIDs removes the GID of every remote group that shares it with
// a different remote group. Two entries with the same UGID are not a conflict.
// The administrator must give each group its own GID.
func omitConflictingGIDs(groups []info.Group) []info.Group {
	groupsByGID := make(map[uint32][]int)
	for i, group := range groups {
		if group.UGID == "" || group.GID == nil {
			continue
		}
		groupsByGID[*group.GID] = append(groupsByGID[*group.GID], i)
	}

	for gid, indexes := range groupsByGID {
		distinctUGIDs := make(map[string]struct{}, len(indexes))
		for _, i := range indexes {
			distinctUGIDs[groups[i].UGID] = struct{}{}
		}
		if len(distinctUGIDs) < 2 {
			continue
		}
		var names []string
		for _, i := range indexes {
			names = append(names, fmt.Sprintf("%q (%s)", groups[i].Name, groups[i].UGID))
		}
		log.Warningf(context.Background(), "GID %d is assigned to multiple groups: %s; omitting the GID. Give each group its own GID", gid, strings.Join(names, ", "))
		for _, i := range indexes {
			groups[i].GID = nil
		}
	}
	return groups
}

func deduplicateSecurityGroups(groups []info.Group) []info.Group {
	deduplicated := make([]info.Group, 0, len(groups))
	groupIndexes := make(map[string]int)
	for _, group := range groups {
		duplicateKey := "remote:" + group.Name
		if group.UGID == "" {
			duplicateKey = "local:" + group.Name
		}
		if previousIndex, ok := groupIndexes[duplicateKey]; ok {
			previous := &deduplicated[previousIndex]
			if group.UGID != "" && previous.UGID != group.UGID {
				log.Warningf(context.Background(), "Distinct Microsoft Graph groups %q and %q use the name %q; omitting the GID. Rename one of the groups", previous.UGID, group.UGID, group.Name)
				previous.GID = nil
			} else if group.UGID != "" && previous.GID != nil && group.GID != nil && *previous.GID != *group.GID {
				log.Warningf(context.Background(), "The Microsoft Graph API returned duplicate group name %q with conflicting GIDs %d and %d; omitting the GID", group.Name, *previous.GID, *group.GID)
				previous.GID = nil
			} else if group.UGID != "" && (previous.GID == nil) != (group.GID == nil) {
				log.Warningf(context.Background(), "The Microsoft Graph API returned duplicate group name %q with inconsistent Unix GID data; omitting the GID", group.Name)
				previous.GID = nil
			} else {
				log.Warningf(context.Background(), "The Microsoft Graph API returned the group %q multiple times, ignoring the duplicate", group.Name)
			}
			continue
		}
		deduplicated = append(deduplicated, group)
		groupIndexes[duplicateKey] = len(deduplicated) - 1
	}
	return deduplicated
}

func groupSelectFields(gidAttribute string) []string {
	fields := []string{"id", "displayName", "securityEnabled", "groupTypes"}
	if gidAttribute != "" {
		fields = append(fields, gidAttribute)
	}
	return fields
}

func removeNonSecurityGroups(groups []msgraphmodels.Groupable) []msgraphmodels.Groupable {
	var securityGroups []msgraphmodels.Groupable
	for _, group := range groups {
		if !isSecurityGroup(group) {
			var s string
			if groupNamePtr := group.GetDisplayName(); groupNamePtr != nil {
				s = *groupNamePtr
			} else if description := group.GetDescription(); description != nil {
				s = *description
			} else if uniqueName := group.GetUniqueName(); uniqueName != nil {
				s = *uniqueName
			}
			if s == "" {
				log.Debugf(context.Background(), "Removing unnamed non-security group")
			} else {
				log.Debugf(context.Background(), "Removing non-security group %s", s)
			}
			continue
		}
		securityGroups = append(securityGroups, group)
	}
	return securityGroups
}

// collectSecurityGroups walks a paged Microsoft Graph group query to completion
// and returns the security groups. getPage fetches the first page when nextLink
// is empty, and the page at nextLink otherwise; a nil page (no response) is
// treated as "user is not a member of any group". logContext is appended to the
// debug log line (e.g. " for user <id>").
func collectSecurityGroups(logContext string, getPage func(nextLink string) ([]msgraphmodels.Groupable, *string, error)) ([]msgraphmodels.Groupable, error) {
	groups, nextLink, err := getPage("")
	if err != nil {
		return nil, err
	}
	for nextLink != nil {
		var page []msgraphmodels.Groupable
		page, nextLink, err = getPage(*nextLink)
		if err != nil {
			return nil, err
		}
		groups = append(groups, page...)
	}

	// Remove the groups which are not security groups (but for example Microsoft 365 groups, which can be created
	// by non-admin users).
	groups = removeNonSecurityGroups(groups)

	var groupNames []string
	for _, group := range groups {
		if groupNamePtr := group.GetDisplayName(); groupNamePtr != nil {
			groupNames = append(groupNames, *groupNamePtr)
		}
	}
	log.Debugf(context.Background(), "Got groups%s: %s", logContext, strings.Join(groupNames, ", "))

	return groups, nil
}

func getSecurityGroupsWithSelect(ctx context.Context, client *msgraphsdk.GraphServiceClient, selectFields []string) ([]msgraphmodels.Groupable, error) {
	requestBuilder := client.Me().TransitiveMemberOf().GraphGroup()
	return collectSecurityGroups("", func(nextLink string) ([]msgraphmodels.Groupable, *string, error) {
		rb := requestBuilder
		var requestConfiguration *msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetRequestConfiguration
		if nextLink != "" {
			rb = requestBuilder.WithUrl(nextLink)
		} else if len(selectFields) > 0 {
			requestConfiguration = &msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetRequestConfiguration{
				QueryParameters: &msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetQueryParameters{Select: selectFields},
			}
		}
		result, err := rb.Get(ctx, requestConfiguration)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to get user groups: %w", err)
		}
		if result == nil {
			log.Debug(context.Background(), "Got nil response from Microsoft Graph API for user's groups, assuming that user is not a member of any group.")
			return nil, nil, nil
		}
		return result.GetValue(), result.GetOdataNextLink(), nil
	})
}

func getSecurityGroupsByUserIDWithSelect(ctx context.Context, client *msgraphsdk.GraphServiceClient, userID string, selectFields []string) ([]msgraphmodels.Groupable, error) {
	requestBuilder := client.Users().ByUserId(userID).TransitiveMemberOf().GraphGroup()
	return collectSecurityGroups(fmt.Sprintf(" for user %s", userID), func(nextLink string) ([]msgraphmodels.Groupable, *string, error) {
		rb := requestBuilder
		var requestConfiguration *msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetRequestConfiguration
		if nextLink != "" {
			rb = requestBuilder.WithUrl(nextLink)
		} else if len(selectFields) > 0 {
			requestConfiguration = &msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetRequestConfiguration{
				QueryParameters: &msgraphusers.ItemTransitiveMemberOfGraphGroupRequestBuilderGetQueryParameters{Select: selectFields},
			}
		}
		result, err := rb.Get(ctx, requestConfiguration)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to get user groups by user ID: %w", err)
		}
		if result == nil {
			log.Debug(context.Background(), "Got nil response from Microsoft Graph API for user's groups, assuming that user is not a member of any group.")
			return nil, nil, nil
		}
		return result.GetValue(), result.GetOdataNextLink(), nil
	})
}

func isSecurityGroup(group msgraphmodels.Groupable) bool {
	// A group is a security group if the `securityEnabled` property is true and the `groupTypes` property does not
	// contain "Unified".
	securityEnabledPtr := group.GetSecurityEnabled()
	if securityEnabledPtr == nil || !*securityEnabledPtr {
		return false
	}

	return !slices.Contains(group.GetGroupTypes(), "Unified")
}

// NormalizeUsername parses a username into a normalized version.
func (p *Provider) NormalizeUsername(username string) string {
	// Microsoft Entra usernames are case-insensitive. We can safely use strings.ToLower here without worrying about
	// different Unicode characters that fold to the same lowercase letter, because the Microsoft Entra username policy
	// (which we check in VerifyUsername) ensures that the username only contains ASCII characters.
	return strings.ToLower(username)
}

// SupportedOnlineAuthModes returns the authentication modes supported by the
// provider that require a connection to Entra ID.
func (p *Provider) SupportedOnlineAuthModes() []string {
	return []string{authmodes.EntraAuth, authmodes.Device, authmodes.DeviceQr}
}

// unmarshalOptionalDeviceRegistrationData decodes JSON device-registration data
// when present. Returns nil (and no error) when raw is empty.
func unmarshalOptionalDeviceRegistrationData(raw []byte) (*himmelblau.DeviceRegistrationData, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	data := &himmelblau.DeviceRegistrationData{}
	if err := json.Unmarshal(raw, data); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device registration data: %v", err)
	}
	return data, nil
}

// InitiateEntraAuth starts the Entra password/passwordless + MFA flow.
func (p *Provider) InitiateEntraAuth(
	ctx context.Context,
	clientID string,
	issuerURL string,
	username, password string,
	deviceRegistrationData []byte,
	withDeviceScope bool,
	authOpts ...himmelblau.AuthOption,
) (*himmelblau.MFAFlowState, *himmelblau.MFAChallengeInfo, error) {
	tid := tenantID(issuerURL)

	data, err := unmarshalOptionalDeviceRegistrationData(deviceRegistrationData)
	if err != nil {
		return nil, nil, err
	}

	return himmelblau.InitiateMFAFlow(ctx, clientID, tid, data, username, password, withDeviceScope, authOpts...)
}

// AcquireTokenByMFAFlow completes the MFA challenge.
func (p *Provider) AcquireTokenByMFAFlow(
	ctx context.Context,
	clientID string,
	issuerURL string,
	username string,
	flow *himmelblau.MFAFlowState,
	authData string,
	pollAttempt int,
	deviceRegistrationData []byte,
) (*oauth2.Token, error) {
	tid := tenantID(issuerURL)

	data, err := unmarshalOptionalDeviceRegistrationData(deviceRegistrationData)
	if err != nil {
		return nil, err
	}

	return himmelblau.AcquireTokenByMFAFlow(ctx, clientID, tid, data, username, flow, authData, pollAttempt)
}

// RefreshEntraToken refreshes the cached Entra auth-flow refresh
// token as the Microsoft Broker app (a public client, no client_secret) for basic
// scopes only, to re-verify the account on a returning login. The Broker app is the
// client that issued the family refresh token during the MFA flow; the configured
// OIDC app cannot redeem it. Basic scopes (never Microsoft Graph) avoid the
// Broker-app↔Graph preauthorization wall (AADSTS65002), so this works for any
// register_device setting. A failure is returned as the underlying
// *oauth2.RetrieveError so the broker can classify it exactly like the device-auth
// refresh.
func (p *Provider) RefreshEntraToken(ctx context.Context, issuerURL, refreshToken string) (*oauth2.Token, error) {
	tokenURL, err := clientCredentialsTokenURL(issuerURL)
	if err != nil {
		return nil, fmt.Errorf("could not build token URL for Entra auth refresh: %w", err)
	}

	cfg := oauth2.Config{
		ClientID: consts.MicrosoftBrokerAppID,
		Scopes:   []string{"openid", "profile", "offline_access"},
		Endpoint: oauth2.Endpoint{TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}

	tok, err := cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, err
	}

	return tok, nil
}

// VerifyUsername checks if the authenticated username matches the requested username and that both are valid.
func (p *Provider) VerifyUsername(requestedUsername, authenticatedUsername string) error {
	if p.NormalizeUsername(requestedUsername) != p.NormalizeUsername(authenticatedUsername) {
		msg := fmt.Sprintf("Authentication failure: requested username %q does not match the authenticated username %q", requestedUsername, authenticatedUsername)
		return &providerErrors.ForDisplayError{Message: msg}
	}

	// Check that the usernames only contain the characters allowed by the Microsoft Entra username policy
	// https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#username-policies
	usernameRegexp := regexp.MustCompile(`^[a-zA-Z0-9'.\-_!#^~@]+$`)
	if !usernameRegexp.MatchString(authenticatedUsername) {
		// If this error occurs, we should investigate and probably relax the username policy, so we ask the user
		// explicitly to report this error.
		msg := fmt.Sprintf("Authentication failure: the authenticated username %q contains invalid characters. Please report this error on https://github.com/canonical/authd/issues", authenticatedUsername)
		return &providerErrors.ForDisplayError{Message: msg}
	}
	if !usernameRegexp.MatchString(requestedUsername) {
		msg := fmt.Sprintf("Authentication failure: requested username %q contains invalid characters", requestedUsername)
		return &providerErrors.ForDisplayError{Message: msg}
	}

	return nil
}

// IsTokenForDeviceRegistration reports whether the cached token carries
// device-registration data. The entra_auth flow issues tokens under the
// Microsoft Broker App ID too, so the App ID alone cannot distinguish a
// device-registration token; the presence of device-registration data can.
func (p *Provider) IsTokenForDeviceRegistration(authInfo *token.AuthCachedInfo) bool {
	return len(authInfo.DeviceRegistrationData) > 0
}

// MaybeRegisterDevice checks if the device is already registered and registers it if not.
func (p *Provider) MaybeRegisterDevice(
	ctx context.Context,
	token *oauth2.Token,
	username string,
	issuerURL string,
	jsonData []byte,
) (registrationData []byte, cleanup func(), err error) {
	nop := func() {}

	// Check if the device is already registered
	if len(jsonData) > 0 {
		var data himmelblau.DeviceRegistrationData
		if err := json.Unmarshal(jsonData, &data); err != nil {
			log.Noticef(ctx, "Could not decode device registration data: %v", err)
			return nil, nil, fmt.Errorf("failed to unmarshal device registration data: %v", err)
		}
		if data.IsValid() {
			return jsonData, nop, nil
		}
	}

	nameParts := strings.Split(username, "@")
	if len(nameParts) != 2 {
		return nil, nop, fmt.Errorf("invalid username format: %s, expected format is 'username@domain'", username)
	}
	domain := nameParts[1]

	data, cleanup, err := himmelblau.RegisterDevice(ctx, token, tenantID(issuerURL), domain)
	if err != nil {
		return nil, nop, err
	}

	// Ensure that the cleanup function is called if we return an error.
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	jsonData, err = json.Marshal(data)
	if err != nil {
		return nil, nop, fmt.Errorf("failed to marshal device registration data: %v", err)
	}

	return jsonData, cleanup, nil
}

// tenantID extracts the tenant ID from a Microsoft Entra ID issuer URL.
// For example, given: https://login.microsoftonline.com/8de88d99-6d0f-44d7-a8a5-925b012e5940/v2.0
// it returns: 8de88d99-6d0f-44d7-a8a5-925b012e5940.
func tenantID(issuerURL string) string {
	if issuer, err := url.Parse(issuerURL); err == nil {
		issuerPath := strings.Trim(issuer.Path, "/")
		if issuerPath != "" {
			return strings.Split(issuerPath, "/")[0]
		}
	}

	return strings.Split(strings.TrimPrefix(issuerURL, "https://login.microsoftonline.com/"), "/")[0]
}

type azureTokenCredential struct {
	token *jwt.Token
}

// GetToken creates an azcore.AccessToken from an oauth2.Token.
func (c azureTokenCredential) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	claims, ok := c.token.Claims.(jwt.MapClaims)
	if !ok {
		return azcore.AccessToken{}, fmt.Errorf("failed to cast token claims to MapClaims: %v", c.token.Claims)
	}
	expiresOn, ok := claims["exp"].(float64)
	if !ok {
		return azcore.AccessToken{}, fmt.Errorf("failed to cast token expiration to float64: %v", claims["exp"])
	}

	return azcore.AccessToken{
		Token:     c.token.Raw,
		ExpiresOn: time.Unix(int64(expiresOn), 0),
	}, nil
}

// IsTokenExpiredError returns true if the reason for the error is that the refresh token is expired.
func (p *Provider) IsTokenExpiredError(err *oauth2.RetrieveError) bool {
	if err.ErrorCode != "invalid_grant" {
		return false
	}

	expiredPrefixes := []string{
		"AADSTS50078:",  // MFA session expired due to sign-in frequency (Conditional Access)
		"AADSTS50089:",  // refresh token expired or revoked by user or admin
		"AADSTS50173:",  // grant revoked (password change/reset)
		"AADSTS70008:",  // refresh token expired due to inactivity (legacy code for AADSTS700082)
		"AADSTS70043:",  // refresh token expired due to sign-in frequency (Conditional Access)
		"AADSTS700082:", // refresh token expired due to inactivity
	}

	return slices.ContainsFunc(expiredPrefixes, func(prefix string) bool {
		return strings.HasPrefix(err.ErrorDescription, prefix)
	})
}

// IsUserDisabledError returns true if the reason for the error is that the user is disabled.
func (p *Provider) IsUserDisabledError(err *oauth2.RetrieveError) bool {
	return err.ErrorCode == "invalid_grant" && strings.HasPrefix(err.ErrorDescription, "AADSTS50057:")
}
