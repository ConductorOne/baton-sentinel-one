package sentinelone

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
)

// dataEnvelope wraps write request bodies.
// UNVERIFIED (Phase 0 Q1): the {"data": {...}} wrapper for writes is not confirmed.
type dataEnvelope[T any] struct {
	Data T `json:"data"`
}

// UNVERIFIED (Phase 0 Q1): single-object responses are assumed to use the {"data": {...}} envelope.
type singleResponse[T any] struct {
	ErrorResponse
	Data T `json:"data"`
}

// noCache bypasses the uhttp GET cache, required for read-modify-write of scopeRoles.
func noCache() uhttp.RequestOption {
	return uhttp.WithHeader("Cache-Control", "no-cache")
}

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

// GetUser returns a single console user.
// UNVERIFIED (Phase 0 Q9): a 404 may mean "outside the token's scope" rather than "gone".
func (c *Client) GetUser(ctx context.Context, userID string) (*User, error) {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return nil, err
	}

	var res singleResponse[User]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, nil, noCache()); err != nil {
		return nil, err
	}
	if res.Data.ID == "" {
		return nil, fmt.Errorf("baton-sentinel-one: get user %s: response has no user", userID)
	}

	return &res.Data, nil
}

// FindUserByEmail returns the user whose email matches exactly (case-insensitive), or nil if none does.
func (c *Client) FindUserByEmail(ctx context.Context, email string) (*User, error) {
	rawURL, err := url.JoinPath(c.baseUrl, usersEndpoint)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: find user by email: failed to build URL: %w", err)
	}

	page := ""
	for {
		params := ParamsMap{"email": email, "limit": "1000"}
		if page != "" {
			params["cursor"] = page
		}

		var res Response[User]
		if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, createParams(params), noCache()); err != nil {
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

// CreateUser creates a console user.
// UNVERIFIED (Phase 0 Q1): the request body shape and the invite-email behaviour are not confirmed.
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

// UpdateUserScopeRoles sends the user's full scopeRoles list.
// UNVERIFIED (Phase 0 Q3): PUT is assumed to replace, not merge, scopeRoles.
func (c *Client) UpdateUserScopeRoles(ctx context.Context, userID string, scopeRoles []ScopeRoleAssignment) error {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return err
	}

	var res ErrorResponse
	body := dataEnvelope[UpdateUserRequest]{Data: UpdateUserRequest{ScopeRoles: scopeRoles}}
	return c.doWrite(ctx, http.MethodPut, rawURL, body, &res)
}

// DeleteUser deletes a console user.
func (c *Client) DeleteUser(ctx context.Context, userID string) error {
	rawURL, err := c.userURL(userID)
	if err != nil {
		return err
	}

	var res ErrorResponse
	return c.doWrite(ctx, http.MethodDelete, rawURL, nil, &res)
}
