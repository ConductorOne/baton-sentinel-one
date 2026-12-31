package connector

import (
	"context"
	"fmt"
	"slices"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	grant "github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	_ connectorbuilder.ResourceSyncerV2             = (*roleAssignmentResourceType)(nil)
	_ connectorbuilder.ResourceProvisionerV2Limited = (*roleAssignmentResourceType)(nil)
)

// ConductorOne uses this exact slug when it requests a role on a scope.
const roleAssignmentEntitlement = "assigned"

const (
	// The SDK fails a sync when an exclusion group has more entitlements than this.
	maxExclusionGroupSize = 50
	// ungroupedProfileKey marks the bindings left out of their scope's exclusion group because it is full.
	ungroupedProfileKey = "outside_exclusion_group"
)

// roleExclusionGroup is shared by the bindings of one account or site, where a user holds a single role.
// It sets no default, because Revoke already moves the user to the fallback role.
func roleExclusionGroup(scope *v2.ResourceId) string {
	return fmt.Sprintf("%s-role:%s", scope.GetResourceType(), scope.GetResource())
}

// limitExclusionGroup marks the bindings that don't fit in their scope's exclusion group.
// The session store keeps the IDs of the bindings that do, so a retried page marks the same ones.
func limitExclusionGroup(ctx context.Context, store sessions.SessionStore, scope *v2.ResourceId, bindings []*v2.Resource) error {
	if len(bindings) == 0 {
		return nil
	}

	key := "exclusion-group:" + roleExclusionGroup(scope)
	members, _, err := session.GetJSON[[]string](ctx, store, key)
	if err != nil {
		return fmt.Errorf("baton-sentinel-one: failed to read the exclusion group of %s %s from the session store: %w", scope.ResourceType, scope.Resource, err)
	}

	saved := len(members)
	for _, b := range bindings {
		switch {
		case slices.Contains(members, b.GetId().GetResource()):
		case len(members) < maxExclusionGroupSize:
			members = append(members, b.GetId().GetResource())
		default:
			rs.GetProfile(b).GetFields()[ungroupedProfileKey] = structpb.NewBoolValue(true)
		}
	}
	if len(members) == saved {
		return nil
	}

	if err := session.SetJSON(ctx, store, key, members); err != nil {
		return fmt.Errorf("baton-sentinel-one: failed to save the exclusion group of %s %s to the session store: %w", scope.ResourceType, scope.Resource, err)
	}
	return nil
}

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

// scopeName reads the scope's name from a scopeRoles entry, falling back to its ID.
// The public API spec documents name and accountName, but not siteName.
func scopeName(entry sentinelone.Role, scope *v2.ResourceId) string {
	name := entry.AccountName
	if scope.ResourceType == resourceTypeSite.Id {
		name = entry.SiteName
	}
	if name == "" {
		name = entry.Name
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
			return nil, nil, fmt.Errorf("failed to list users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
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
			return nil, nil, fmt.Errorf("failed to list service users for %s %s: %w", parentID.ResourceType, parentID.Resource, err)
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

	if err := limitExclusionGroup(ctx, opts.Session, parentID, rv); err != nil {
		return nil, nil, err
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &rs.SyncOpResults{NextPageToken: pageToken}, nil
}

// Entitlements is called per binding rather than declared once for the type, because each scope has its own exclusion group.
func (r *roleAssignmentResourceType) Entitlements(_ context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	if !r.enabled {
		return nil, &rs.SyncOpResults{}, nil
	}
	trait, err := rs.GetScopeBindingTrait(resource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-sentinel-one: role assignment %s: %w", resource.Id.Resource, err)
	}

	opts := []ent.EntitlementOption{
		ent.WithGrantableTo(resourceTypeUser, resourceTypeServiceUser),
		ent.WithDisplayName(resource.DisplayName),
		ent.WithDescription(fmt.Sprintf("%s in SentinelOne", resource.DisplayName)),
	}
	if !rs.GetProfile(resource).GetFields()[ungroupedProfileKey].GetBoolValue() {
		opts = append(opts, ent.WithExclusionGroup(roleExclusionGroup(trait.GetScopeResourceId())))
	}
	return []*v2.Entitlement{ent.NewAssignmentEntitlement(resource, roleAssignmentEntitlement, opts...)}, &rs.SyncOpResults{}, nil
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
			return nil, nil, fmt.Errorf("failed to list users for role assignment %s: %w", resource.Id.Resource, err)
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
			return nil, nil, fmt.Errorf("failed to list service users for role assignment %s: %w", resource.Id.Resource, err)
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
	target, err := resolveRoleAssignmentTarget(principal, entitlement)
	if err != nil {
		return nil, nil, err
	}

	replacedRoleIDs, alreadyGranted, err := grantScopeRole(ctx, r.client, target)
	if err != nil {
		return nil, nil, err
	}

	grants := []*v2.Grant{grant.NewGrant(entitlement.GetResource(), roleAssignmentEntitlement, principal.GetId())}
	if alreadyGranted {
		return grants, annotations.New(&v2.GrantAlreadyExists{}), nil
	}

	var annos annotations.Annotations
	for _, roleID := range replacedRoleIDs {
		replaced := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeRoleAssignment.Id, Resource: roleAssignmentID(roleID, target.scopeID)}}
		annos = grant.AppendGrantReplaced(annos, grant.NewGrant(replaced, roleAssignmentEntitlement, principal.GetId()).GetId())
	}
	return grants, annos, nil
}

// Revoke removes the binding's role on the binding's account or site from a console or service user.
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

// syncOnly hides Grant and Revoke from the SDK, which reports a type as provisionable when it has them.
type syncOnly struct {
	connectorbuilder.ResourceSyncerV2
}

// roleAssignmentSyncer returns the role_assignment type, provisionable only when enabled.
func roleAssignmentSyncer(client *sentinelone.Client, enabled bool) connectorbuilder.ResourceSyncerV2 {
	b := roleAssignmentBuilder(client, enabled)
	if !enabled {
		return syncOnly{b}
	}
	return b
}

func roleAssignmentBuilder(client *sentinelone.Client, enabled bool) *roleAssignmentResourceType {
	return &roleAssignmentResourceType{
		resourceType: roleAssignmentResourceTypeFor(enabled),
		client:       client,
		enabled:      enabled,
	}
}
