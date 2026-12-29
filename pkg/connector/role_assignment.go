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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	_ connectorbuilder.ResourceSyncerV2             = (*roleAssignmentResourceType)(nil)
	_ connectorbuilder.StaticEntitlementSyncerV2    = (*roleAssignmentResourceType)(nil)
	_ connectorbuilder.ResourceProvisionerV2Limited = (*roleAssignmentResourceType)(nil)
)

// errRoleAssignmentsDisabled is returned by Grant and Revoke when use-rbac is off: the type stays
// registered so the resource type set is stable, but it must not change roles in that mode.
var errRoleAssignmentsDisabled = status.Error(codes.FailedPrecondition,
	"baton-sentinel-one: role assignments are disabled; enable use-rbac to grant or revoke them")

// ConductorOne uses this exact slug when it requests a role on a scope.
const roleAssignmentEntitlement = "assigned"

// roleAssignmentResourceType syncs role-on-scope bindings (a role held on one account or site).
// Bindings are discovered from the scopeRoles of the scope's principals, so only assigned pairs are synced.
// The type is always registered so the resource type set does not depend on use-rbac; with the setting off
// (enabled=false) it emits nothing, so the legacy role entitlements and the bindings never sync together.
type roleAssignmentResourceType struct {
	resourceType *v2.ResourceType
	client       *sentinelone.Client
	enabled      bool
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
// A scopeRoles entry's id is the account or site the role is held on; matching on the exact
// scope ID keeps account-level roles from leaking onto the account's sites.
func rolesOnScope(scopeRoles []sentinelone.Role, scopeID string) []sentinelone.Role {
	var rv []sentinelone.Role
	for _, sr := range scopeRoles {
		if sr.ID == scopeID && sr.RoleID != "" {
			rv = append(rv, sr)
		}
	}
	return rv
}

// scopeName reads the scope's name from a scopeRoles entry (accountName or siteName), falling back to its ID.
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

	displayName := fmt.Sprintf("%s on %s %s", roleName, scope.ResourceType, scopeName(entry, scope))

	return rs.NewScopeBindingResource(
		displayName,
		resourceTypeRoleAssignment,
		roleAssignmentID(entry.RoleID, scope.Resource),
		[]rs.ScopeBindingTraitOption{
			rs.WithRoleScopeRoleId(&v2.ResourceId{ResourceType: resourceTypeRole.Id, Resource: entry.RoleID}),
			rs.WithRoleScopeResourceId(&v2.ResourceId{ResourceType: scope.ResourceType, Resource: scope.Resource}),
		},
		rs.WithParentResourceID(scope),
		rs.WithResourceProfile(profile),
		// The SDK copies this description to the binding's entitlement; see StaticEntitlements.
		rs.WithDescription(fmt.Sprintf("%s in SentinelOne", displayName)),
	)
}

// List emits the bindings held by at least one user or service user on the parent scope.
func (r *roleAssignmentResourceType) List(ctx context.Context, parentID *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	if !r.enabled {
		return nil, &rs.SyncOpResults{}, nil
	}
	scopeFilter, ok := scopeFilterFor(parentID)
	if !ok {
		return nil, &rs.SyncOpResults{}, nil
	}

	bag, page, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeRoleAssignment.Id})
	if err != nil {
		return nil, nil, err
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
			return nil, nil, fmt.Errorf("baton-sentinel-one: failed to list users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, nil, err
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
			return nil, nil, fmt.Errorf("baton-sentinel-one: failed to list service users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, nil, err
		}
		for _, su := range serviceUsers {
			scopeRoles = append(scopeRoles, su.ScopeRoles)
		}

	default:
		return nil, nil, fmt.Errorf("baton-sentinel-one: unexpected resource type %s while listing role assignments", bag.ResourceTypeID())
	}

	var bindings []*v2.Resource
	for _, principalRoles := range scopeRoles {
		for _, entry := range rolesOnScope(principalRoles, parentID.Resource) {
			res, err := roleAssignmentResource(entry, parentID)
			if err != nil {
				return nil, nil, err
			}
			bindings = append(bindings, res)
		}
	}

	// Every holder repeats the binding, so emit each one once.
	rv, err := firstEmissions(ctx, opts.Session, opts.PageToken.Token, bindings)
	if err != nil {
		return nil, nil, err
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &rs.SyncOpResults{NextPageToken: pageToken}, nil
}

// Entitlements returns nothing: the type skips per-resource entitlements in favor of StaticEntitlements.
func (r *roleAssignmentResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, &rs.SyncOpResults{}, nil
}

// StaticEntitlements declares the entitlement every binding has. The display name and description are left
// empty so the SDK fills them in from each binding.
func (r *roleAssignmentResourceType) StaticEntitlements(_ context.Context, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	if !r.enabled {
		return nil, &rs.SyncOpResults{}, nil
	}
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(
			nil,
			roleAssignmentEntitlement,
			ent.WithGrantableTo(resourceTypeUser, resourceTypeServiceUser),
			// The constructor defaults the name to the slug, which would replace each binding's own name.
			ent.WithDisplayName(""),
		),
	}, &rs.SyncOpResults{}, nil
}

func (r *roleAssignmentResourceType) Grants(ctx context.Context, resource *v2.Resource, opts rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	if !r.enabled {
		return nil, &rs.SyncOpResults{}, nil
	}
	trait, err := rs.GetScopeBindingTrait(resource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-sentinel-one: role assignment %s: %w", resource.Id.Resource, err)
	}
	roleID := trait.GetRoleId().GetResource()
	scope := trait.GetScopeResourceId()
	scopeFilter, ok := scopeFilterFor(scope)
	if roleID == "" || !ok || scope.Resource == "" {
		return nil, nil, fmt.Errorf("baton-sentinel-one: role assignment %s has an invalid role or scope", resource.Id.Resource)
	}

	bag, page, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeRoleAssignment.Id})
	if err != nil {
		return nil, nil, err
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
			return nil, nil, fmt.Errorf("baton-sentinel-one: failed to list users for role assignment %s: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, nil, err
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
			return nil, nil, fmt.Errorf("baton-sentinel-one: failed to list service users for role assignment %s: %w", resource.Id.Resource, err)
		}
		if err := bag.Next(nextCursor); err != nil {
			return nil, nil, err
		}
		for _, su := range serviceUsers {
			if hasScopeRole(su.ScopeRoles, scope.Resource, roleID) {
				rv = append(rv, grant.NewGrant(resource, roleAssignmentEntitlement, &v2.ResourceId{ResourceType: resourceTypeServiceUser.Id, Resource: su.ID}))
			}
		}

	default:
		return nil, nil, fmt.Errorf("baton-sentinel-one: unexpected resource type %s while listing role assignment grants", bag.ResourceTypeID())
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &rs.SyncOpResults{NextPageToken: pageToken}, nil
}

// Grant sets the binding's role on the binding's account or site for a console or service user.
func (r *roleAssignmentResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	if !r.enabled {
		return nil, nil, errRoleAssignmentsDisabled
	}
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

// Revoke removes the binding's role on the binding's account or site from a console or service user.
func (r *roleAssignmentResourceType) Revoke(ctx context.Context, g *v2.Grant) (annotations.Annotations, error) {
	if !r.enabled {
		return nil, errRoleAssignmentsDisabled
	}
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

func roleAssignmentBuilder(client *sentinelone.Client, enabled bool) *roleAssignmentResourceType {
	return &roleAssignmentResourceType{
		resourceType: roleAssignmentResourceTypeFor(enabled),
		client:       client,
		enabled:      enabled,
	}
}
