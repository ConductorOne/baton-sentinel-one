package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

var (
	_ connectorbuilder.ResourceSyncerV2         = (*userResourceType)(nil)
	_ connectorbuilder.AccountManagerLimited    = (*userResourceType)(nil)
	_ connectorbuilder.ResourceDeleterV2Limited = (*userResourceType)(nil)
)

const (
	accountFieldEmail     = "email"
	accountFieldFullName  = "full_name"
	accountFieldScopeType = "scope_type"
	accountFieldScopeID   = "scope_id"
	accountFieldRoleID    = "role_id"
)

type userResourceType struct {
	resourceType *v2.ResourceType
	client       *sentinelone.Client
}

func (u *userResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return u.resourceType
}

// Create a new connector resource for a SentinelOne user.
func userResource(user *sentinelone.User, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	firstName, lastName := splitFullName(user.FullName)

	profile := map[string]interface{}{
		"first_name": firstName,
		"last_name":  lastName,
		"login":      user.Email,
		"user_id":    user.ID,
	}

	// isActive may be absent from the response; without it users stay enabled.
	userStatus := v2.Status_RESOURCE_STATUS_ENABLED
	if user.IsActive != nil && !*user.IsActive {
		userStatus = v2.Status_RESOURCE_STATUS_DISABLED
	}

	userTraitOptions := []rs.UserTraitOption{
		rs.WithEmail(user.Email, true),
	}

	ret, err := rs.NewUserResource(
		user.FullName,
		resourceTypeUser,
		user.ID,
		userTraitOptions,
		rs.WithResourceProfile(profile),
		rs.WithResourceStatus(userStatus, ""),
		rs.WithParentResourceID(parentResourceID),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

// List emits account-scoped users under each account they belong to, and every other user once at the top level:
// tenant- and site-scoped users, and account-scoped users with no account in GET /accounts, which would be dropped otherwise.
func (u *userResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	bag, page, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeUser.Id})
	if err != nil {
		return nil, nil, err
	}

	params := sentinelone.ParamsMap{cursor: page}
	if parentId != nil {
		params[accountsFilter] = parentId.Resource
	}

	users, nextCursor, err := u.client.GetUsers(ctx, params)
	if err != nil {
		return nil, nil, err
	}

	pageToken, err := bag.NextToken(nextCursor)
	if err != nil {
		return nil, nil, err
	}

	accounts, err := accountsForTopLevel(ctx, u.client, parentId)
	if err != nil {
		return nil, nil, err
	}

	var rv []*v2.Resource
	for _, user := range users {
		if !belongsToListParent(user.Scope, user.ScopeRoles, parentId, accounts) {
			continue
		}
		userCopy := user
		ur, err := userResource(&userCopy, parentId)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, ur)
	}

	return rv, &rs.SyncOpResults{NextPageToken: pageToken}, nil
}

// accountsForTopLevel returns the IDs of the accounts the API lists, which only the top-level List needs.
func accountsForTopLevel(ctx context.Context, client *sentinelone.Client, parentID *v2.ResourceId) (map[string]bool, error) {
	if parentID != nil {
		return nil, nil
	}
	ids := make(map[string]bool)
	page := ""
	for {
		// Same request as the account List, so the pages come from the GET cache.
		accounts, next, err := client.GetAccounts(ctx, sentinelone.ParamsMap{cursor: page})
		if err != nil {
			return nil, err
		}
		for _, account := range accounts {
			ids[account.ID] = true
		}
		if next == "" {
			return ids, nil
		}
		if next == page {
			return nil, uhttp.WrapErrors(codes.Internal, "baton-sentinel-one: list accounts: API returned the same cursor twice")
		}
		page = next
	}
}

// belongsToListParent reports whether a principal is listed under the given parent: account-scoped principals under
// their accounts, all others at the top level. An account-scoped principal goes to the top level only when none of its
// accounts is listed. Emitting it in both places would make its parent depend on which page the SDK saves last.
func belongsToListParent(scope string, scopeRoles []sentinelone.Role, parentID *v2.ResourceId, accounts map[string]bool) bool {
	if parentID != nil {
		return scope == resourceTypeAccount.Id
	}
	if scope != resourceTypeAccount.Id {
		return true
	}
	return !slices.ContainsFunc(scopeRoles, func(r sentinelone.Role) bool { return accounts[r.ID] })
}

func (u *userResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, &rs.SyncOpResults{}, nil
}

func (u *userResourceType) Grants(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, &rs.SyncOpResults{}, nil
}

func (u *userResourceType) CreateAccountCapabilityDetails(_ context.Context) (*v2.CredentialDetailsAccountProvisioning, annotations.Annotations, error) {
	return v2.CredentialDetailsAccountProvisioning_builder{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD,
	}.Build(), nil, nil
}

type newAccountInput struct {
	email     string
	fullName  string
	scopeType string
	scopeID   string
	roleID    string
}

func parseNewAccountInput(accountInfo *v2.AccountInfo) (*newAccountInput, error) {
	profile := accountInfo.GetProfile().AsMap()
	var typeErrs []error
	// Numbers are rejected rather than converted: they are float64 here, which corrupts long IDs.
	field := func(name string) string {
		raw := profile[name]
		v, ok := raw.(string)
		if !ok && raw != nil {
			typeErrs = append(typeErrs, fmt.Errorf("%s must be a string", name))
		}
		return strings.TrimSpace(v)
	}

	in := &newAccountInput{
		email:     field(accountFieldEmail),
		fullName:  field(accountFieldFullName),
		scopeType: strings.ToLower(field(accountFieldScopeType)),
		scopeID:   field(accountFieldScopeID),
		roleID:    field(accountFieldRoleID),
	}
	if len(typeErrs) > 0 {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: invalid account details", typeErrs...)
	}
	if in.email == "" {
		for _, e := range accountInfo.GetEmails() {
			if in.email == "" || e.GetIsPrimary() {
				in.email = strings.TrimSpace(e.GetAddress())
			}
		}
	}

	var errs []error
	if in.email == "" {
		errs = append(errs, fmt.Errorf("%s is required", accountFieldEmail))
	}
	if in.fullName == "" {
		errs = append(errs, fmt.Errorf("%s is required", accountFieldFullName))
	}
	if in.scopeType != resourceTypeAccount.Id && in.scopeType != resourceTypeSite.Id {
		errs = append(errs, fmt.Errorf("%s must be %q or %q", accountFieldScopeType, resourceTypeAccount.Id, resourceTypeSite.Id))
	}
	if _, err := strconv.ParseUint(in.scopeID, 10, 64); err != nil {
		errs = append(errs, fmt.Errorf("%s must be a numeric account or site ID", accountFieldScopeID))
	}
	if _, err := strconv.ParseUint(in.roleID, 10, 64); err != nil {
		errs = append(errs, fmt.Errorf("%s must be a numeric role ID", accountFieldRoleID))
	}
	if len(errs) > 0 {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: invalid account details", errs...)
	}

	return in, nil
}

// parentForScope returns the parent List emits a newly created user under.
func parentForScope(scopeType, scopeID string) *v2.ResourceId {
	if scopeType != resourceTypeAccount.Id {
		return nil
	}
	return &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: scopeID}
}

// parentForExistingUser returns the parent List emits an existing user under, preferring the
// requested account when the user belongs to it.
func parentForExistingUser(user *sentinelone.User, in *newAccountInput) *v2.ResourceId {
	if user.Scope != resourceTypeAccount.Id {
		return nil
	}
	accountID := ""
	for _, sr := range user.ScopeRoles {
		if in.scopeType == resourceTypeAccount.Id && sr.ID == in.scopeID {
			accountID = sr.ID
			break
		}
		if accountID == "" {
			accountID = sr.ID
		}
	}
	if accountID == "" {
		return nil
	}
	return &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: accountID}
}

// alreadyExists links the existing user as is: the requested scope and role are not applied.
func (u *userResourceType) alreadyExists(user *sentinelone.User, in *newAccountInput) (connectorbuilder.CreateAccountResponse, []*v2.PlaintextData, annotations.Annotations, error) {
	ur, err := userResource(user, parentForExistingUser(user, in))
	if err != nil {
		return nil, nil, nil, err
	}
	return v2.CreateAccountResponse_AlreadyExistsResult_builder{
		Resource:              ur,
		IsCreateAccountResult: true,
	}.Build(), nil, nil, nil
}

// CreateAccount creates a console user holding one role on one account or site.
// SentinelOne sends the new user an invitation email only if the console has Onboarding enabled and SMTP configured.
func (u *userResourceType) CreateAccount(
	ctx context.Context,
	accountInfo *v2.AccountInfo,
	_ *v2.LocalCredentialOptions,
) (connectorbuilder.CreateAccountResponse, []*v2.PlaintextData, annotations.Annotations, error) {
	in, err := parseNewAccountInput(accountInfo)
	if err != nil {
		return nil, nil, nil, err
	}

	existing, err := u.client.FindUserByEmail(ctx, in.email)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to look up user by email: %w", err)
	}
	if existing != nil {
		return u.alreadyExists(existing, in)
	}

	created, err := u.client.CreateUser(ctx, sentinelone.CreateUserRequest{
		Email:      in.email,
		FullName:   in.fullName,
		Scope:      in.scopeType,
		ScopeRoles: []sentinelone.ScopeRoleAssignment{{ID: in.scopeID, RoleID: in.roleID}},
	})
	if err != nil {
		// The API doesn't document the status for a duplicate email, so check for one on a 400 as well as a 409.
		if code := status.Code(err); code == codes.AlreadyExists || code == codes.InvalidArgument {
			existing, lookupErr := u.client.FindUserByEmail(ctx, in.email)
			if lookupErr != nil {
				// lookupErr goes first because its code decides whether the SDK retries.
				return nil, nil, nil, fmt.Errorf("failed to look up user: %w (after create failed: %w)", lookupErr, err)
			}
			if existing != nil {
				return u.alreadyExists(existing, in)
			}
		}
		return nil, nil, nil, fmt.Errorf("failed to create user: %w", err)
	}

	// The create response may carry no user, so fall back to a lookup by email.
	if created == nil || created.ID == "" {
		created, err = u.client.FindUserByEmail(ctx, in.email)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to look up created user: %w", err)
		}
		if created == nil {
			return nil, nil, nil, fmt.Errorf("baton-sentinel-one: created user %s was not found", in.email)
		}
	}

	ur, err := userResource(created, parentForScope(in.scopeType, in.scopeID))
	if err != nil {
		return nil, nil, nil, err
	}

	return v2.CreateAccountResponse_SuccessResult_builder{
		Resource:              ur,
		IsCreateAccountResult: true,
	}.Build(), nil, nil, nil
}

// Delete removes the console user. A 404 is returned as an error, since it may mean the user
// is outside the token's scope rather than gone.
func (u *userResourceType) Delete(ctx context.Context, resourceId *v2.ResourceId, _ *v2.ResourceId) (annotations.Annotations, error) {
	if resourceId.GetResourceType() != resourceTypeUser.Id {
		return nil, uhttp.WrapErrors(codes.InvalidArgument,
			fmt.Sprintf("baton-sentinel-one: cannot delete resource type %q", resourceId.GetResourceType()))
	}
	userID := resourceId.GetResource()
	if _, err := strconv.ParseUint(userID, 10, 64); err != nil {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("baton-sentinel-one: invalid user ID %q", userID), err)
	}

	if err := u.client.DeleteUser(ctx, userID); err != nil {
		return nil, fmt.Errorf("failed to delete user %s: %w", userID, err)
	}

	return nil, nil
}

func userBuilder(client *sentinelone.Client) *userResourceType {
	return &userResourceType{
		resourceType: resourceTypeUser,
		client:       client,
	}
}
