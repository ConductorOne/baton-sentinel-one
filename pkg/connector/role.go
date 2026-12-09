package connector

import (
	"context"
	"fmt"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	grant "github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

var (
	_ connectorbuilder.ResourceSyncer               = (*roleResourceType)(nil)
	_ connectorbuilder.ResourceProvisionerV2Limited = (*roleResourceType)(nil)
)

type roleResourceType struct {
	resourceType *v2.ResourceType
	client       *sentinelone.Client
}

const (
	scopeAccountMember = "account scope"
	scopeSiteMember    = "site scope"
	scopeTenantMember  = "tenant scope"

	pageLimit = "1000"
)

var memberships = map[string]string{
	scopeTypeAccount: scopeAccountMember,
	scopeTypeSite:    scopeSiteMember,
	scopeTypeTenant:  scopeTenantMember,
}

func (r *roleResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return r.resourceType
}

// roleIDAndName returns the role ID and name; scope roles and predefined roles use different fields.
func roleIDAndName(role *sentinelone.Role) (string, string) {
	if role.RoleName != "" && role.RoleID != "" {
		return role.RoleID, role.RoleName
	}
	return role.ID, role.Name
}

// Create a new connector resource for an SentinelOne Role.
func roleResource(_ context.Context, role *sentinelone.Role) (*v2.Resource, error) {
	id, name := roleIDAndName(role)

	profile := map[string]interface{}{
		"role_name": name,
		"role_id":   id,
	}

	roleTraitOptions := []rs.RoleTraitOption{}

	resource, err := rs.NewRoleResource(
		name,
		resourceTypeRole,
		id,
		roleTraitOptions,
		rs.WithResourceProfile(profile),
	)

	if err != nil {
		return nil, err
	}

	return resource, nil
}

func (r *roleResourceType) List(ctx context.Context, parentId *v2.ResourceId, pToken *pagination.Token) ([]*v2.Resource, string, annotations.Annotations, error) {
	bag, page, err := parsePageToken(pToken.Token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		return nil, "", nil, err
	}

	var allRoles []sentinelone.Role
	switch bag.ResourceTypeID() {
	case resourceTypeRole.Id:
		predefinedRoles, nextCursor, err := r.client.GetPredefinedRoles(ctx, sentinelone.ParamsMap{
			cursor: page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("failed to list predefined roles: %w", err)
		}

		paginationErr := bag.Next(nextCursor)
		if paginationErr != nil {
			return nil, "", nil, paginationErr
		}

		allRoles = append(allRoles, predefinedRoles...)
		if nextCursor == "" {
			bag.Pop()
			bag.Push(pagination.PageState{
				ResourceTypeID: resourceTypeUser.Id,
			})

			bag.Push(pagination.PageState{
				ResourceTypeID: resourceTypeServiceUser.Id,
			})
		}

	case resourceTypeUser.Id:
		// Custom roles are discovered from users' scopeRoles, since rbac/roles is not confirmed to return them.
		users, nextCursor, err := r.client.GetUsers(ctx, sentinelone.ParamsMap{
			cursor: page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("failed to get users for custom roles: %w", err)
		}

		paginationErr := bag.Next(nextCursor)
		if paginationErr != nil {
			return nil, "", nil, paginationErr
		}

		for _, user := range users {
			allRoles = append(allRoles, user.ScopeRoles...)
		}

	case resourceTypeServiceUser.Id:
		serviceUsers, nextCursor, err := r.client.GetServiceUsers(ctx, sentinelone.ParamsMap{
			cursor: page,
		})

		if err != nil {
			return nil, "", nil, fmt.Errorf("failed to get service users for custom roles: %w", err)
		}

		paginationErr := bag.Next(nextCursor)
		if paginationErr != nil {
			return nil, "", nil, paginationErr
		}

		for _, serviceUser := range serviceUsers {
			allRoles = append(allRoles, serviceUser.ScopeRoles...)
		}

	default:
		return nil, "", nil, fmt.Errorf("unexpected resource type while fetching roles")
	}

	rv := make([]*v2.Resource, 0, len(allRoles))
	seen := make(map[string]struct{}, len(allRoles))
	for _, role := range allRoles {
		roleCopy := role
		id, _ := roleIDAndName(&roleCopy)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}

		rr, err := roleResource(ctx, &roleCopy)
		if err != nil {
			return nil, "", nil, err
		}

		rv = append(rv, rr)
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, "", nil, err
	}

	return rv, pageToken, nil, nil
}

func legacyRoleEntitlements(resource *v2.Resource) []*v2.Entitlement {
	rv := make([]*v2.Entitlement, 0, len(memberships))
	for _, membership := range memberships {
		rv = append(rv, ent.NewAssignmentEntitlement(
			resource,
			membership,
			ent.WithGrantableTo(resourceTypeUser, resourceTypeServiceUser),
			ent.WithDisplayName(fmt.Sprintf("%s Role with %s", resource.DisplayName, membership)),
			ent.WithDescription(fmt.Sprintf("%s role in SentinelOne", resource.DisplayName)),
		))
	}
	return rv
}

func scopedRoleEntitlement(resource *v2.Resource, scopeType, scopeID, scopeName string) *v2.Entitlement {
	return ent.NewAssignmentEntitlement(
		resource,
		scopedEntitlementSlug(scopeType, scopeID),
		ent.WithGrantableTo(resourceTypeUser, resourceTypeServiceUser),
		ent.WithDisplayName(fmt.Sprintf("%s on %s %s", resource.DisplayName, scopeType, scopeName)),
		ent.WithDescription(fmt.Sprintf("%s role on the SentinelOne %s %s", resource.DisplayName, scopeType, scopeName)),
	)
}

// Entitlements emits the legacy scope-level entitlements, then one entitlement per account and per site.
// Role ownership per scope is not confirmed (Phase 0 Q7), so every role gets every account and site.
func (r *roleResourceType) Entitlements(ctx context.Context, resource *v2.Resource, pToken *pagination.Token) ([]*v2.Entitlement, string, annotations.Annotations, error) {
	bag, page, err := parsePageToken(pToken.Token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		return nil, "", nil, err
	}

	var rv []*v2.Entitlement
	switch bag.ResourceTypeID() {
	case resourceTypeRole.Id:
		rv = legacyRoleEntitlements(resource)
		bag.Pop()
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeSite.Id})
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeAccount.Id})

	case resourceTypeAccount.Id:
		accounts, nextCursor, err := r.client.GetAccounts(ctx, sentinelone.ParamsMap{
			cursor:   page,
			limitKey: pageLimit,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list accounts for role %s entitlements: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, account := range accounts {
			rv = append(rv, scopedRoleEntitlement(resource, scopeTypeAccount, account.ID, account.Name))
		}

	case resourceTypeSite.Id:
		sites, nextCursor, err := r.client.GetSites(ctx, sentinelone.ParamsMap{
			cursor:   page,
			limitKey: pageLimit,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list sites for role %s entitlements: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, site := range sites {
			rv = append(rv, scopedRoleEntitlement(resource, scopeTypeSite, site.ID, site.Name))
		}

	default:
		return nil, "", nil, fmt.Errorf("baton-sentinel-one: unexpected resource type while fetching role entitlements")
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, "", nil, err
	}

	return rv, pageToken, nil, nil
}

// principalRoleGrants returns the legacy scope-level grant plus one grant per scopeRoles entry for this role.
func principalRoleGrants(ctx context.Context, resource *v2.Resource, principalID *v2.ResourceId, scope string, scopeRoles []sentinelone.Role) []*v2.Grant {
	l := ctxzap.Extract(ctx)
	var rv []*v2.Grant

	if slug, ok := memberships[scope]; ok {
		rv = append(rv, grant.NewGrant(resource, slug, principalID))
	} else {
		l.Debug("baton-sentinel-one: skipping legacy role grant for unknown scope",
			zap.String("scope", scope),
			zap.String("principal_id", principalID.Resource),
			zap.String("role_id", resource.Id.Resource),
		)
	}

	for _, entry := range scopeRoles {
		if entry.RoleID != resource.Id.Resource || entry.ID == "" {
			continue
		}
		scopeType := scopeRoleType(entry, scope)
		if scopeType == "" {
			l.Debug("baton-sentinel-one: skipping scoped role grant with unknown scope type",
				zap.String("scope", scope),
				zap.String("scope_id", entry.ID),
				zap.String("principal_id", principalID.Resource),
				zap.String("role_id", resource.Id.Resource),
			)
			continue
		}
		rv = append(rv, grant.NewGrant(resource, scopedEntitlementSlug(scopeType, entry.ID), principalID))
	}

	return rv
}

func (r *roleResourceType) Grants(ctx context.Context, resource *v2.Resource, pToken *pagination.Token) ([]*v2.Grant, string, annotations.Annotations, error) {
	bag, page, err := parsePageToken(pToken.Token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		return nil, "", nil, err
	}

	var rv []*v2.Grant
	switch bag.ResourceTypeID() {
	case resourceTypeRole.Id:
		bag.Pop()
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeUser.Id,
		})
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeServiceUser.Id,
		})

	case resourceTypeUser.Id:
		roleUsers, nextCursor, err := r.client.GetUsers(ctx, sentinelone.ParamsMap{
			rolesFilter: resource.Id.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("failed to list users for role %s: %w", resource.Id.Resource, err)
		}

		paginationErr := bag.Next(nextCursor)
		if paginationErr != nil {
			return nil, "", nil, paginationErr
		}

		for _, roleUser := range roleUsers {
			roleUserCopy := roleUser
			ur, err := userResource(&roleUserCopy, resource.Id)
			if err != nil {
				return nil, "", nil, fmt.Errorf("error creating user resource for role %s: %w", resource.Id.Resource, err)
			}
			rv = append(rv, principalRoleGrants(ctx, resource, ur.Id, roleUser.Scope, roleUser.ScopeRoles)...)
		}

	case resourceTypeServiceUser.Id:
		roleServiceUsers, nextCursor, err := r.client.GetServiceUsers(ctx, sentinelone.ParamsMap{
			rolesFilter: resource.Id.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("failed to list service users for role %s: %w", resource.Id.Resource, err)
		}

		paginationErr := bag.Next(nextCursor)
		if paginationErr != nil {
			return nil, "", nil, paginationErr
		}

		for _, roleServiceUser := range roleServiceUsers {
			roleServiceUserCopy := roleServiceUser
			sur, err := serviceUserResource(&roleServiceUserCopy, resource.Id)
			if err != nil {
				return nil, "", nil, fmt.Errorf("error creating service user resource for role %s: %w", resource.Id.Resource, err)
			}
			rv = append(rv, principalRoleGrants(ctx, resource, sur.Id, roleServiceUser.Scope, roleServiceUser.ScopeRoles)...)
		}

	default:
		return nil, "", nil, fmt.Errorf("unexpected resource type while fetching grants for a role")
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, "", nil, err
	}

	return rv, pageToken, nil, nil
}

// entitlementSlug returns the entitlement slug, falling back to the suffix of its ID.
func entitlementSlug(entitlement *v2.Entitlement) string {
	if slug := entitlement.GetSlug(); slug != "" {
		return slug
	}
	res := entitlement.GetResource().GetId()
	prefix := fmt.Sprintf("%s:%s:", res.GetResourceType(), res.GetResource())
	return strings.TrimPrefix(entitlement.GetId(), prefix)
}

// roleGrantTarget holds the validated WHO/WHAT/WHERE of a role Grant or Revoke.
type roleGrantTarget struct {
	userID    string
	roleID    string
	scopeType string
	scopeID   string
}

// resolveRoleGrantTarget validates a role Grant/Revoke request.
// WHERE is target-owned: it comes from the entitlement slug, not from the principal's parent.
func resolveRoleGrantTarget(principal *v2.Resource, entitlement *v2.Entitlement) (*roleGrantTarget, error) {
	if principal.GetId().GetResourceType() != resourceTypeUser.Id {
		return nil, uhttp.WrapErrors(codes.InvalidArgument,
			fmt.Sprintf("baton-sentinel-one: only console users can be granted roles, got %q", principal.GetId().GetResourceType()))
	}

	// The user resource ID is the native SentinelOne user ID.
	userID := principal.GetId().GetResource()
	if userID == "" {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: principal has no user ID")
	}

	roleID := entitlement.GetResource().GetId().GetResource()
	if roleID == "" {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: entitlement has no role ID")
	}

	slug := entitlementSlug(entitlement)
	if _, legacy := legacySlugs[slug]; legacy {
		return nil, uhttp.WrapErrors(codes.InvalidArgument,
			fmt.Sprintf("baton-sentinel-one: %q cannot be provisioned; use the account- or site-specific role entitlement", slug))
	}

	scopeType, scopeID, err := parseScopedEntitlementSlug(slug)
	if err != nil {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: invalid role entitlement", err)
	}

	return &roleGrantTarget{userID: userID, roleID: roleID, scopeType: scopeType, scopeID: scopeID}, nil
}

var legacySlugs = map[string]struct{}{
	scopeAccountMember: {},
	scopeSiteMember:    {},
	scopeTenantMember:  {},
}

// Grant sets the role on one account or site of the user. SentinelOne holds one role per scope
// instance, so a different role the user held on that account or site is replaced.
func (r *roleResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	target, err := resolveRoleGrantTarget(principal, entitlement)
	if err != nil {
		return nil, nil, err
	}

	user, err := r.client.GetUser(ctx, target.userID)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-sentinel-one: failed to get user %s: %w", target.userID, err)
	}

	newGrant := grant.NewGrant(entitlement.GetResource(), scopedEntitlementSlug(target.scopeType, target.scopeID), principal.GetId())

	if hasScopeRole(user.ScopeRoles, target.scopeID, target.roleID) {
		return []*v2.Grant{newGrant}, annotations.New(&v2.GrantAlreadyExists{}), nil
	}

	// UNVERIFIED (Phase 0 Q4): mixing account- and site-level roles on one user is not confirmed, so it is refused.
	if user.Scope != target.scopeType {
		return nil, nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: user %s has %s scope and cannot be granted a %s-level role", target.userID, user.Scope, target.scopeType))
	}

	scopeRoles := upsertScopeRole(user.ScopeRoles, target.scopeID, target.roleID)
	if err := r.client.UpdateUserScopeRoles(ctx, target.userID, scopeRoles); err != nil {
		return nil, nil, fmt.Errorf("baton-sentinel-one: failed to grant role %s on %s %s to user %s: %w",
			target.roleID, target.scopeType, target.scopeID, target.userID, err)
	}

	return []*v2.Grant{newGrant}, nil, nil
}

// Revoke removes the role from one account or site of the user.
func (r *roleResourceType) Revoke(ctx context.Context, g *v2.Grant) (annotations.Annotations, error) {
	target, err := resolveRoleGrantTarget(g.GetPrincipal(), g.GetEntitlement())
	if err != nil {
		return nil, err
	}

	// A 404 is returned as-is: it is not confirmed to mean the user is gone (Phase 0 Q9).
	user, err := r.client.GetUser(ctx, target.userID)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: failed to get user %s: %w", target.userID, err)
	}

	if !hasScopeRole(user.ScopeRoles, target.scopeID, target.roleID) {
		return annotations.New(&v2.GrantAlreadyRevoked{}), nil
	}

	scopeRoles := removeScopeRole(user.ScopeRoles, target.scopeID, target.roleID)
	// UNVERIFIED (Phase 0 Q5): a user without any role is not confirmed to be allowed.
	if len(scopeRoles) == 0 {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: role %s is the last role of user %s; delete the account instead", target.roleID, target.userID))
	}

	if err := r.client.UpdateUserScopeRoles(ctx, target.userID, scopeRoles); err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: failed to revoke role %s on %s %s from user %s: %w",
			target.roleID, target.scopeType, target.scopeID, target.userID, err)
	}

	return nil, nil
}

func roleBuilder(client *sentinelone.Client) *roleResourceType {
	return &roleResourceType{
		resourceType: resourceTypeRole,
		client:       client,
	}
}
