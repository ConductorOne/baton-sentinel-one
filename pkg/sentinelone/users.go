package sentinelone

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// userURL returns the URL of a single console user: {baseUrl}/users/{userID}.
func (c *Client) userURL(userID string) (string, error) {
	if userID == "" {
		return "", fmt.Errorf("baton-sentinel-one: user ID is required")
	}
	rawURL, err := url.JoinPath(c.baseUrl, usersEndpoint, url.PathEscape(userID))
	if err != nil {
		return "", fmt.Errorf("baton-sentinel-one: failed to build user URL: %w", err)
	}
	return rawURL, nil
}

// serviceUserURL returns the URL of a single service user: {baseUrl}/service-users/{userID}.
func (c *Client) serviceUserURL(userID string) (string, error) {
	if userID == "" {
		return "", fmt.Errorf("baton-sentinel-one: service user ID is required")
	}
	rawURL, err := url.JoinPath(c.baseUrl, serviceUsersEndpoint, url.PathEscape(userID))
	if err != nil {
		return "", fmt.Errorf("baton-sentinel-one: failed to build service user URL: %w", err)
	}
	return rawURL, nil
}

// GetUser returns a single console user, bypassing the GET cache.
// GET /users/{id}; the token's user needs a role that can view users at the user's scope.
// A 404 may mean the user is outside the token's scope rather than gone.
func (c *Client) GetUser(ctx context.Context, userID string) (*User, error) {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return nil, err
	}

	var res singleResponse[User]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, nil, uhttp.WithNoCache()); err != nil {
		return nil, err
	}
	if res.Data.ID == "" {
		return nil, fmt.Errorf("baton-sentinel-one: get user %s: response has no user", userID)
	}

	return &res.Data, nil
}

// GetServiceUser returns a single service user, bypassing the GET cache.
// GET /service-users/{id}; the token's user needs a role that can view service users.
func (c *Client) GetServiceUser(ctx context.Context, userID string) (*ServiceUser, error) {
	rawURL, err := c.serviceUserURL(userID)
	if err != nil {
		return nil, err
	}

	var res singleResponse[ServiceUser]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, nil, uhttp.WithNoCache()); err != nil {
		return nil, err
	}
	if res.Data.ID == "" {
		return nil, fmt.Errorf("baton-sentinel-one: get service user %s: response has no service user", userID)
	}

	return &res.Data, nil
}

// FindUserByEmail returns the user whose email matches exactly (case-insensitive), or nil if none does.
// GET /users?email=...; the token's user needs a role that can view users. The GET cache is bypassed.
func (c *Client) FindUserByEmail(ctx context.Context, email string) (*User, error) {
	rawURL, err := url.JoinPath(c.baseUrl, usersEndpoint)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: find user by email: failed to build URL: %w", err)
	}

	page := ""
	for {
		params := ParamsMap{"email": email}
		if page != "" {
			params["cursor"] = page
		}

		var res Response[User]
		if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, createParams(params), uhttp.WithNoCache()); err != nil {
			return nil, err
		}

		// The email filter is not confirmed to be an exact match, so compare locally.
		for i := range res.Data {
			if strings.EqualFold(res.Data[i].Email, email) {
				return &res.Data[i], nil
			}
		}

		if res.Pagination.NextCursor == "" {
			return nil, nil
		}
		if res.Pagination.NextCursor == page {
			return nil, uhttp.WrapErrors(codes.Internal, "baton-sentinel-one: find user by email: API returned the same cursor twice")
		}
		page = res.Pagination.NextCursor
	}
}

// CreateUser creates a console user. SentinelOne emails them an invitation only if Onboarding and SMTP are set up.
// POST /users; the token's user needs the Admin role at the new user's scope or above.
// The response may carry no user, in which case the returned user has an empty ID.
func (c *Client) CreateUser(ctx context.Context, user CreateUserRequest) (*User, error) {
	rawURL, err := url.JoinPath(c.baseUrl, usersEndpoint)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: create user: failed to build URL: %w", err)
	}

	var res singleResponse[User]
	body := dataEnvelope[CreateUserRequest]{Data: user}
	if err := c.doWrite(ctx, http.MethodPost, rawURL, body, &res); err != nil {
		return nil, err
	}

	return &res.Data, nil
}

// retryableConflict turns a 409 on a role update, meaning the user's roles changed in the meantime,
// into Unavailable, so the SDK retries with the user's current roles.
func retryableConflict(err error) error {
	if status.Code(err) != codes.AlreadyExists {
		return err
	}
	return uhttp.WrapErrors(codes.Unavailable, "the user's roles changed during the update", err)
}

// UpdateUserScopeRoles replaces the user's whole scopeRoles list. scope is the user's current scope, which the API requires.
// PUT /users/{id}; the token's user needs the Admin role at the scopes being changed.
func (c *Client) UpdateUserScopeRoles(ctx context.Context, userID, scope string, scopeRoles []ScopeRoleAssignment) error {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return err
	}

	var res ErrorResponse
	body := dataEnvelope[UpdateUserRequest]{Data: UpdateUserRequest{Scope: scope, ScopeRoles: scopeRoles}}
	return retryableConflict(c.doWrite(ctx, http.MethodPut, rawURL, body, &res))
}

// UpdateServiceUserScopeRoles replaces the service user's whole scopeRoles list.
// PUT /service-users/{id}; the token's user needs a role that can edit service users.
func (c *Client) UpdateServiceUserScopeRoles(ctx context.Context, userID, scope string, scopeRoles []ScopeRoleAssignment) error {
	rawURL, err := c.serviceUserURL(userID)
	if err != nil {
		return err
	}

	var res ErrorResponse
	body := dataEnvelope[UpdateUserRequest]{Data: UpdateUserRequest{Scope: scope, ScopeRoles: scopeRoles}}
	return retryableConflict(c.doWrite(ctx, http.MethodPut, rawURL, body, &res))
}

// DeleteUser deletes a console user.
// DELETE /users/{id}; the token's user needs the Admin role at the user's scope or above.
// A 2xx response that reports success=false is returned as an error.
func (c *Client) DeleteUser(ctx context.Context, userID string) error {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return err
	}

	var res singleResponse[deleteResult]
	if err := c.doWrite(ctx, http.MethodDelete, rawURL, nil, &res); err != nil {
		return err
	}
	if res.Data.Success != nil && !*res.Data.Success {
		return uhttp.WrapErrors(codes.Internal, fmt.Sprintf("baton-sentinel-one: delete user %s: API reported success=false", userID))
	}

	return nil
}
