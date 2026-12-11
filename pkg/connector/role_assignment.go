package connector

import (
	"context"
	"fmt"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	grant "github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

var (
	_ connectorbuilder.ResourceSyncer               = (*roleAssignmentResourceType)(nil)
	_ connectorbuilder.ResourceProvisionerV2Limited = (*roleAssignmentResourceType)(nil)
)

// ConductorOne uses this exact slug when it requests a role on a scope.
const roleAssignmentEntitlement = "assigned"

// roleAssignmentResourceType syncs role-on-scope bindings (a role held on one account or site).
// Bindings are discovered from the scopeRoles of the scope's principals, so only assigned pairs are synced.
type roleAssignmentResourceType struct {
	resourceType *v2.ResourceType
	client       *sentinelone.Client
}

func (r *roleAssignmentResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return r.resourceType
}

// roleAssignmentID must match the ID ConductorOne builds for just-in-time bindings.
func roleAssignmentID(roleID, scopeID string) string {
	return fmt.Sprintf("%s-%s", roleID, scopeID)
}

// scopeFilterFor returns the users/service-users query filter for a binding scope.
func scopeFilterFor(scope *v2.ResourceId) (string, bool) {
	if scope == nil {
		return "", false
	}
	switch scope.ResourceType {
	case resourceTypeAccount.Id:
		return accountsFilter, true
	case resourceTypeSite.Id:
		return sitesFilter, true
	default:
		return "", false
	}
}

// rolesOnScope returns the scopeRoles entries held directly on scopeID.
// UNVERIFIED (Phase 0 Q4): assumes an entry's "id" is the account or site ID the role applies to.
// Matching on the exact scope ID keeps account-level roles from leaking onto the account's sites.
func rolesOnScope(scopeRoles []sentinelone.Role, scopeID string) []sentinelone.Role {
	var rv []sentinelone.Role
	for _, sr := range scopeRoles {
		if sr.ID == scopeID && sr.RoleID != "" {
			rv = append(rv, sr)
		}
	}
	return rv
}

// scopeName reads the scope's name from a scopeRoles entry, falling back to its ID.
// UNVERIFIED (Phase 0 Q4): "siteName" on site entries is not confirmed by the current connector.
func scopeName(entry sentinelone.Role, scope *v2.ResourceId) string {
	name := entry.AccountName
	if scope.ResourceType == resourceTypeSite.Id {
		name = entry.SiteName
	}
	if name == "" {
		return scope.Resource
	}
	return name
}

func roleAssignmentResource(entry sentinelone.Role, scope *v2.ResourceId) (*v2.Resource, error) {
	roleName := entry.RoleName
	if roleName == "" {
		roleName = entry.RoleID
	}

	profile := map[string]interface{}{
		"role_id":    entry.RoleID,
		"role_name":  roleName,
		"scope_type": scope.ResourceType,
		"scope_id":   scope.Resource,
	}

	return rs.NewScopeBindingResource(
		fmt.Sprintf("%s on %s %s", roleName, scope.ResourceType, scopeName(entry, scope)),
		resourceTypeRoleAssignment,
		roleAssignmentID(entry.RoleID, scope.Resource),
		[]rs.ScopeBindingTraitOption{
			rs.WithRoleScopeRoleId(&v2.ResourceId{ResourceType: resourceTypeRole.Id, Resource: entry.RoleID}),
			rs.WithRoleScopeResourceId(&v2.ResourceId{ResourceType: scope.ResourceType, Resource: scope.Resource}),
		},
		rs.WithParentResourceID(scope),
		rs.WithResourceProfile(profile),
	)
}

// List emits the bindings observed on the parent scope.
// To list every role assignable on the scope instead, replace the principal scan with GET /rbac/roles?accountIds|siteIds.
func (r *roleAssignmentResourceType) List(ctx context.Context, parentID *v2.ResourceId, pToken *pagination.Token) ([]*v2.Resource, string, annotations.Annotations, error) {
	scopeFilter, ok := scopeFilterFor(parentID)
	if !ok {
		return nil, "", nil, nil
	}

	bag, page, seen, err := parseSeenPageToken(pToken.Token, &v2.ResourceId{ResourceType: resourceTypeRoleAssignment.Id})
	if err != nil {
		return nil, "", nil, err
	}

	var scopeRoles [][]sentinelone.Role
	switch bag.ResourceTypeID() {
	case resourceTypeRoleAssignment.Id:
		bag.Pop()
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeUser.Id})
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeServiceUser.Id})

	case resourceTypeUser.Id:
		users, nextCursor, err := r.client.GetUsers(ctx, sentinelone.ParamsMap{
			scopeFilter: parentID.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, u := range users {
			scopeRoles = append(scopeRoles, u.ScopeRoles)
		}

	case resourceTypeServiceUser.Id:
		serviceUsers, nextCursor, err := r.client.GetServiceUsers(ctx, sentinelone.ParamsMap{
			scopeFilter: parentID.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list service users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, su := range serviceUsers {
			scopeRoles = append(scopeRoles, su.ScopeRoles)
		}

	default:
		return nil, "", nil, fmt.Errorf("baton-sentinel-one: unexpected resource type %s while listing role assignments", bag.ResourceTypeID())
	}

	var rv []*v2.Resource
	for _, principalRoles := range scopeRoles {
		for _, entry := range rolesOnScope(principalRoles, parentID.Resource) {
			if _, ok := seen[entry.RoleID]; ok {
				continue
			}
			seen[entry.RoleID] = struct{}{}

			res, err := roleAssignmentResource(entry, parentID)
			if err != nil {
				return nil, "", nil, err
			}
			rv = append(rv, res)
		}
	}

	pageToken, err := marshalSeenPageToken(bag, seen)
	if err != nil {
		return nil, "", nil, err
	}

	return rv, pageToken, nil, nil
}

func (r *roleAssignmentResourceType) Entitlements(_ context.Context, resource *v2.Resource, _ *pagination.Token) ([]*v2.Entitlement, string, annotations.Annotations, error) {
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(
			resource,
			roleAssignmentEntitlement,
			ent.WithGrantableTo(resourceTypeUser, resourceTypeServiceUser),
			ent.WithDisplayName(resource.DisplayName),
			ent.WithDescription(fmt.Sprintf("%s in SentinelOne", resource.DisplayName)),
		),
	}, "", nil, nil
}

func (r *roleAssignmentResourceType) Grants(ctx context.Context, resource *v2.Resource, pToken *pagination.Token) ([]*v2.Grant, string, annotations.Annotations, error) {
	trait, err := rs.GetScopeBindingTrait(resource)
	if err != nil {
		return nil, "", nil, fmt.Errorf("baton-sentinel-one: role assignment %s: %w", resource.Id.Resource, err)
	}
	roleID := trait.GetRoleId().GetResource()
	scope := trait.GetScopeResourceId()
	scopeFilter, ok := scopeFilterFor(scope)
	if roleID == "" || !ok || scope.Resource == "" {
		return nil, "", nil, fmt.Errorf("baton-sentinel-one: role assignment %s has an invalid role or scope", resource.Id.Resource)
	}

	bag, page, err := parsePageToken(pToken.Token, &v2.ResourceId{ResourceType: resourceTypeRoleAssignment.Id})
	if err != nil {
		return nil, "", nil, err
	}

	var rv []*v2.Grant
	switch bag.ResourceTypeID() {
	case resourceTypeRoleAssignment.Id:
		bag.Pop()
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeUser.Id})
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeServiceUser.Id})

	case resourceTypeUser.Id:
		users, nextCursor, err := r.client.GetUsers(ctx, sentinelone.ParamsMap{
			rolesFilter: roleID,
			scopeFilter: scope.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list users for role assignment %s: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, u := range users {
			if hasScopeRole(u.ScopeRoles, scope.Resource, roleID) {
				rv = append(rv, grant.NewGrant(resource, roleAssignmentEntitlement, &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: u.ID}))
			}
		}

	case resourceTypeServiceUser.Id:
		serviceUsers, nextCursor, err := r.client.GetServiceUsers(ctx, sentinelone.ParamsMap{
			rolesFilter: roleID,
			scopeFilter: scope.Resource,
			cursor:      page,
		})
		if err != nil {
			return nil, "", nil, fmt.Errorf("baton-sentinel-one: failed to list service users for role assignment %s: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, "", nil, err
		}
		for _, su := range serviceUsers {
			if hasScopeRole(su.ScopeRoles, scope.Resource, roleID) {
				rv = append(rv, grant.NewGrant(resource, roleAssignmentEntitlement, &v2.ResourceId{ResourceType: resourceTypeServiceUser.Id, Resource: su.ID}))
			}
		}

	default:
		return nil, "", nil, fmt.Errorf("baton-sentinel-one: unexpected resource type %s while listing role assignment grants", bag.ResourceTypeID())
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, "", nil, err
	}

	return rv, pageToken, nil, nil
}

// Grant sets the binding's role on the binding's account or site for a console user.
func (r *roleAssignmentResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	target, err := resolveRoleAssignmentTarget(principal, entitlement)
	if err != nil {
		return nil, nil, err
	}

	alreadyGranted, err := grantScopeRole(ctx, r.client, target)
	if err != nil {
		return nil, nil, err
	}

	grants := []*v2.Grant{grant.NewGrant(entitlement.GetResource(), roleAssignmentEntitlement, principal.GetId())}
	if alreadyGranted {
		return grants, annotations.New(&v2.GrantAlreadyExists{}), nil
	}
	return grants, nil, nil
}

// Revoke removes the binding's role on the binding's account or site from a console user.
func (r *roleAssignmentResourceType) Revoke(ctx context.Context, g *v2.Grant) (annotations.Annotations, error) {
	target, err := resolveRoleAssignmentTarget(g.GetPrincipal(), g.GetEntitlement())
	if err != nil {
		return nil, err
	}

	alreadyRevoked, err := revokeScopeRole(ctx, r.client, target)
	if err != nil {
		return nil, err
	}
	if alreadyRevoked {
		return annotations.New(&v2.GrantAlreadyRevoked{}), nil
	}
	return nil, nil
}

func roleAssignmentBuilder(client *sentinelone.Client) *roleAssignmentResourceType {
	return &roleAssignmentResourceType{
		resourceType: resourceTypeRoleAssignment,
		client:       client,
	}
}
