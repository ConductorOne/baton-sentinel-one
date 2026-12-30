package sentinelone

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
)

type Client struct {
	httpClient *uhttp.BaseHttpClient
	token      string
	baseUrl    string
}

type ParamsMap map[string]string

type PaginationResponse struct {
	Pagination struct {
		TotalItems int    `json:"totalItems"`
		NextCursor string `json:"nextCursor"`
	} `json:"pagination"`
}

type Error struct {
	Code   int    `json:"code"`
	Detail string `json:"detail"`
	Title  string `json:"title"`
}

type ErrorResponse struct {
	Errors []Error `json:"errors"`
}

func (e *ErrorResponse) apiErrors() []Error {
	return e.Errors
}

// Message implements uhttp.ErrorResponse so non-2xx bodies surface the API error detail.
func (e *ErrorResponse) Message() string {
	if len(e.Errors) == 0 {
		return ""
	}
	first := e.Errors[0]
	return fmt.Sprintf("code=%d title=%s detail=%s", first.Code, first.Title, first.Detail)
}

type apiErrorChecker interface {
	apiErrors() []Error
}

// handleJSONErrors checks for API-level errors returned in a HTTP 200 response body.
// SentinelOne sometimes returns errors as a JSON array rather than using HTTP error status codes.
func handleJSONErrors(res interface{}) error {
	checker, ok := res.(apiErrorChecker)
	if !ok {
		return nil
	}
	// Only the first error is returned; additional errors are noted in the message.
	errs := checker.apiErrors()
	if len(errs) == 0 {
		return nil
	}
	first := errs[0]
	msg := fmt.Sprintf("baton-sentinel-one: %s", first.Detail)
	if extra := len(errs) - 1; extra > 0 {
		msg = fmt.Sprintf("%s (+%d more errors)", msg, extra)
	}
	return uhttp.WrapErrors(
		grpcCodeFromSentinelOneError(first.Code),
		msg,
		fmt.Errorf("code=%d title=%s", first.Code, first.Title),
	)
}

func grpcCodeFromSentinelOneError(code int) codes.Code {
	// SentinelOne error codes encode the HTTP status in the leading digits
	// (e.g. 4010010 → 401, 4030050 → 403). Dividing by 10000 extracts it.
	// The full error code list is only in the authenticated management console Swagger UI
	// at https://<console>/web/api/v2.1 — there is no public page that documents this scheme.
	// Third-party references that show real observed codes:
	//   - LogicHub (4030010 example): https://help.logichub.com/docs/sentinelone
	//   - XSOAR community (4010010 example): https://live.paloaltonetworks.com/t5/cortex-xsoar-discussions/problems-with-sentinelone-v2-integration-401/td-p/515694
	//   - vradchenko PowerShell module (4000040 example): https://github.com/vradchenko/PowerShell-SentinelOne/blob/main/SentinelOne.ps1#L852
	// Known codes: 4010010 = Authentication Failed, 4030010 = Insufficient permissions.
	return uhttp.GrpcCodeFromHTTPStatus(code / 10000)
}

type Response[T any] struct {
	PaginationResponse
	ErrorResponse
	Data []T `json:"data"`
}

const (
	usersEndpoint        = "users"
	serviceUsersEndpoint = "service-users"
	accountsEndpoint     = "accounts"
	sitesEndpoint        = "sites"
	rolesEndpoint        = "rbac/roles"
)

const (
	limitParam = "limit"
	// defaultPageSize is half the API maximum of 1000, because user rows carry all their scopeRoles and can be large.
	defaultPageSize = "500"
)

func NewClient(httpClient *http.Client, baseUrl, token string) *Client {
	return &Client{
		httpClient: uhttp.NewBaseHttpClient(httpClient),
		token:      token,
		baseUrl:    baseUrl,
	}
}

// GetUsers returns a list of all users.
func (c *Client) GetUsers(ctx context.Context, params ParamsMap) ([]User, string, error) {
	var queryParams url.Values
	if params != nil {
		queryParams = createParams(params)
	}

	rawURL, err := url.JoinPath(c.baseUrl, usersEndpoint)
	if err != nil {
		return nil, "", fmt.Errorf("baton-sentinel-one: get users: failed to build URL: %w", err)
	}

	var res Response[User]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, queryParams); err != nil {
		return nil, "", err
	}

	if res.Pagination.NextCursor != "" {
		return res.Data, res.Pagination.NextCursor, nil
	}

	return res.Data, "", nil
}

// GetServiceUsers returns a list of all service users.
func (c *Client) GetServiceUsers(ctx context.Context, params ParamsMap) ([]ServiceUser, string, error) {
	var queryParams url.Values
	if params != nil {
		queryParams = createParams(params)
	}

	rawURL, err := url.JoinPath(c.baseUrl, serviceUsersEndpoint)
	if err != nil {
		return nil, "", fmt.Errorf("baton-sentinel-one: get service users: failed to build URL: %w", err)
	}

	var res Response[ServiceUser]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, queryParams); err != nil {
		return nil, "", err
	}

	if res.Pagination.NextCursor != "" {
		return res.Data, res.Pagination.NextCursor, nil
	}

	return res.Data, "", nil
}

// GetAccounts returns a list of all accounts.
func (c *Client) GetAccounts(ctx context.Context, params ParamsMap) ([]Account, string, error) {
	var queryParams url.Values
	if params != nil {
		queryParams = createParams(params)
	}

	rawURL, err := url.JoinPath(c.baseUrl, accountsEndpoint)
	if err != nil {
		return nil, "", fmt.Errorf("baton-sentinel-one: get accounts: failed to build URL: %w", err)
	}

	var res Response[Account]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, queryParams); err != nil {
		return nil, "", err
	}

	if res.Pagination.NextCursor != "" {
		return res.Data, res.Pagination.NextCursor, nil
	}

	return res.Data, "", nil
}

// GetSites returns a list of all sites.
func (c *Client) GetSites(ctx context.Context, params ParamsMap) ([]Site, string, error) {
	var queryParams url.Values
	if params != nil {
		queryParams = createParams(params)
	}

	var res struct {
		PaginationResponse
		ErrorResponse
		Data struct {
			Sites []Site `json:"sites"`
		} `json:"data"`
	}
	rawURL, err := url.JoinPath(c.baseUrl, sitesEndpoint)
	if err != nil {
		return nil, "", fmt.Errorf("baton-sentinel-one: get sites: failed to build URL: %w", err)
	}
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, queryParams); err != nil {
		return nil, "", err
	}

	if res.Pagination.NextCursor != "" {
		return res.Data.Sites, res.Pagination.NextCursor, nil
	}

	return res.Data.Sites, "", nil
}

// GetPredefinedRoles returns a list of all predefined roles.
func (c *Client) GetPredefinedRoles(ctx context.Context, params ParamsMap, opts ...uhttp.RequestOption) ([]Role, string, error) {
	var queryParams url.Values
	if params != nil {
		queryParams = createParams(params)
	}

	rawURL, err := url.JoinPath(c.baseUrl, rolesEndpoint)
	if err != nil {
		return nil, "", fmt.Errorf("baton-sentinel-one: get predefined roles: failed to build URL: %w", err)
	}

	var res Response[Role]
	if err := c.doRequest(ctx, http.MethodGet, rawURL, nil, &res, queryParams, opts...); err != nil {
		return nil, "", err
	}

	if res.Pagination.NextCursor != "" {
		return res.Data, res.Pagination.NextCursor, nil
	}

	return res.Data, "", nil
}

// FindPredefinedRole returns the SentinelOne-provided role with that exact name, or nil if there is none.
// GET /rbac/roles?name=...&predefinedRole=true; the token's user needs a role that can view roles.
// The GET cache is bypassed, so an outdated or empty answer is never reused.
func (c *Client) FindPredefinedRole(ctx context.Context, name string) (*Role, error) {
	roles, _, err := c.GetPredefinedRoles(ctx, ParamsMap{"name": name, "predefinedRole": "true", "limit": "1000"}, uhttp.WithNoCache())
	if err != nil {
		return nil, err
	}

	// Check locally too, so a custom role with the same name is never returned.
	for i := range roles {
		if roles[i].PredefinedRole && roles[i].Name == name && roles[i].ID != "" {
			return &roles[i], nil
		}
	}
	return nil, nil
}

func createParams(params ParamsMap) url.Values {
	urlParams := url.Values{}

	for k, v := range params {
		urlParams.Add(k, v)
	}

	// Without a limit the API returns small pages, which multiplies the calls per sync.
	if !urlParams.Has(limitParam) {
		urlParams.Set(limitParam, defaultPageSize)
	}

	// this will speed up the execution time.
	urlParams.Add("skipCount", "true")

	return urlParams
}

// doRequest performs a request and decodes the JSON body into res.
//
// Error handling has two paths depending on what the API returns:
//   - Non-2xx HTTP status (e.g. 401, 403): uhttp intercepts it and returns a gRPC error
//     derived from the HTTP status code.
//   - HTTP 200 with errors in the JSON body: uhttp returns no error, so handleJSONErrors
//     checks the decoded response for API-level errors and maps them to gRPC codes.
func (c *Client) doRequest(
	ctx context.Context,
	method string,
	rawURL string,
	body interface{},
	res interface{},
	queryParams url.Values,
	extraOpts ...uhttp.RequestOption,
) error {
	return c.send(ctx, method, rawURL, body, res, uhttp.WithJSONResponse, queryParams, extraOpts...)
}

// doWrite is doRequest for write calls whose success body the connector does not need.
// A 204 or an empty 2xx body is accepted; a non-empty body is still decoded so errors
// returned in an HTTP 200 body are still caught.
func (c *Client) doWrite(ctx context.Context, method string, rawURL string, body interface{}, res interface{}) error {
	return c.send(ctx, method, rawURL, body, res, withOptionalJSONResponse, nil)
}

// withOptionalJSONResponse decodes the body like uhttp.WithJSONResponse, except that it accepts
// a 204 or an empty body. uhttp.WithJSONResponse fails on both when given a non-nil target.
func withOptionalJSONResponse(res interface{}) uhttp.DoOption {
	decode := uhttp.WithJSONResponse(res)
	return func(resp *uhttp.WrapperResponse) error {
		if resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(resp.Body)) == 0 {
			return nil
		}
		return decode(resp)
	}
}

// send builds and performs the request, decodes a 2xx body with decoder, and maps non-2xx
// statuses and errors returned in a 200 body to gRPC codes.
func (c *Client) send(
	ctx context.Context,
	method string,
	rawURL string,
	body interface{},
	res interface{},
	decoder func(interface{}) uhttp.DoOption,
	queryParams url.Values,
	extraOpts ...uhttp.RequestOption,
) error {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("baton-sentinel-one: failed to parse URL: %w", err)
	}
	if queryParams != nil {
		parsedURL.RawQuery = queryParams.Encode()
	}

	reqOpts := []uhttp.RequestOption{
		uhttp.WithAcceptJSONHeader(),
		uhttp.WithHeader("Authorization", fmt.Sprintf("ApiToken %s", c.token)),
	}
	if body != nil {
		reqOpts = append(reqOpts, uhttp.WithJSONBody(body))
	}
	reqOpts = append(reqOpts, extraOpts...)

	req, err := c.httpClient.NewRequest(ctx, method, parsedURL, reqOpts...)
	if err != nil {
		return fmt.Errorf("baton-sentinel-one: failed to build request: %w", err)
	}

	var errRes ErrorResponse
	doOpts := []uhttp.DoOption{uhttp.WithErrorResponse(&errRes)}
	if res != nil {
		doOpts = append(doOpts, decoder(res))
	}

	rawResp, err := c.httpClient.Do(req, doOpts...)
	if rawResp != nil {
		defer rawResp.Body.Close()
	}
	if err != nil {
		return fmt.Errorf("baton-sentinel-one: %s %s failed: %w", method, parsedURL.Path, err)
	}

	if err := handleJSONErrors(res); err != nil {
		if method == http.MethodGet {
			clearCachedError(ctx)
		}
		return err
	}

	return nil
}

// clearCachedError drops the GET cache after an error returned in an HTTP 200 body.
// uhttp caches every 200 for an hour, so the SDK's retries, which have no limit during a sync,
// would keep reading the same error after the API recovered. uhttp can't drop a single entry.
func clearCachedError(ctx context.Context) {
	if err := uhttp.ClearCaches(ctx); err != nil {
		ctxzap.Extract(ctx).Debug("baton-sentinel-one: failed to clear the HTTP cache after an API error", zap.Error(err))
	}
}
