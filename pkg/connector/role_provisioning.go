package connector

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

// fallbackRoleName is the read-only role a user moves to when their last role is revoked.
// SentinelOne provides it in every console, and it can't be edited or deleted.
const fallbackRoleName = "Viewer"

// roleGrantTarget holds the validated WHO/WHAT/WHERE of a role Grant or Revoke.
type roleGrantTarget struct {
	userID    string
	roleID    string
	scopeType string
	scopeID   string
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

func invalidTarget(format string, args ...any) error {
	return uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("baton-sentinel-one: "+format, args...))
}

func isNumericID(id string) bool {
	_, err := strconv.ParseUint(id, 10, 64)
	return err == nil
}

// resolveRoleAssignmentTarget validates a role_assignment Grant/Revoke request.
// The target comes from the binding's scope binding trait: bindings created just in time by ConductorOne have no parent.
func resolveRoleAssignmentTarget(principal *v2.Resource, entitlement *v2.Entitlement) (*roleGrantTarget, error) {
	if principal.GetId().GetResourceType() != resourceTypeUser.Id {
		// UNVERIFIED (Phase 0 A12): the service-user update endpoint and scope model are unknown.
		return nil, invalidTarget("only console users can be granted role assignments, got %q", principal.GetId().GetResourceType())
	}

	// The user resource ID is the native SentinelOne user ID.
	userID := principal.GetId().GetResource()
	if !isNumericID(userID) {
		return nil, invalidTarget("invalid user ID %q", userID)
	}

	if slug := entitlementSlug(entitlement); slug != roleAssignmentEntitlement {
		return nil, invalidTarget("unsupported role assignment entitlement %q", slug)
	}

	binding := entitlement.GetResource()
	if binding.GetId().GetResourceType() != resourceTypeRoleAssignment.Id {
		return nil, invalidTarget("entitlement resource is %q, not a role assignment", binding.GetId().GetResourceType())
	}

	trait, err := rs.GetScopeBindingTrait(binding)
	if err != nil {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-sentinel-one: role assignment has no scope binding trait", err)
	}

	role := trait.GetRoleId()
	if role.GetResourceType() != resourceTypeRole.Id || !isNumericID(role.GetResource()) {
		return nil, invalidTarget("role assignment %s has an invalid role %q", binding.GetId().GetResource(), role.GetResource())
	}

	scope := trait.GetScopeResourceId()
	scopeType := scope.GetResourceType()
	if scopeType != resourceTypeAccount.Id && scopeType != resourceTypeSite.Id {
		return nil, invalidTarget("role assignment %s has unsupported scope type %q", binding.GetId().GetResource(), scopeType)
	}
	if !isNumericID(scope.GetResource()) {
		return nil, invalidTarget("role assignment %s has an invalid %s ID %q", binding.GetId().GetResource(), scopeType, scope.GetResource())
	}

	if want := roleAssignmentID(role.GetResource(), scope.GetResource()); binding.GetId().GetResource() != want {
		return nil, invalidTarget("role assignment ID %q does not match its role and scope (%q)", binding.GetId().GetResource(), want)
	}

	return &roleGrantTarget{
		userID:    userID,
		roleID:    role.GetResource(),
		scopeType: scopeType,
		scopeID:   scope.GetResource(),
	}, nil
}

// checkRewritable refuses a user whose scope or roles can't be sent back intact.
// An update rewrites the whole scopeRoles list, so an entry without a role ID would be sent with an empty one.
func checkRewritable(user *sentinelone.User) error {
	if user.Scope == "" {
		return uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: user %s has no scope, so their roles can't be updated safely", user.ID))
	}
	for _, e := range user.ScopeRoles {
		if e.RoleID == "" {
			return uhttp.WrapErrors(codes.FailedPrecondition,
				fmt.Sprintf("baton-sentinel-one: user %s has a role without an ID on scope %q, so their roles can't be updated safely", user.ID, e.ID))
		}
	}
	return nil
}

// grantScopeRole adds the role on the scope to the user's scopeRoles through a read-modify-write.
// It returns true when the user already held the role, in which case nothing is written.
func grantScopeRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (bool, error) {
	user, err := client.GetUser(ctx, t.userID)
	if err != nil {
		return false, fmt.Errorf("baton-sentinel-one: failed to get user %s: %w", t.userID, err)
	}

	// UNVERIFIED (Phase 0 Q4/R2): a scopeRoles entry's "id" is assumed to be the account or site ID.
	if hasScopeRole(user.ScopeRoles, t.scopeID, t.roleID) {
		return true, nil
	}

	// UNVERIFIED (Phase 0 Q4): mixing account- and site-level roles on one user is not confirmed, so it is refused.
	if user.Scope != t.scopeType {
		return false, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: user %s has %s scope and cannot be granted a %s-level role", t.userID, user.Scope, t.scopeType))
	}

	if err := checkRewritable(user); err != nil {
		return false, err
	}

	// UNVERIFIED (Phase 0 Q8): users with source sso or scim may be managed by the IdP; no guard until confirmed.

	// UNVERIFIED (Phase 0 Q4): one role per scope is assumed, so upsertScopeRole replaces any other role on it.
	for _, e := range rolesOnScope(user.ScopeRoles, t.scopeID) {
		// Warn: this implicitly revokes another binding, which ConductorOne only sees on the next sync.
		// It fires once per grant, so it needs no sampling.
		ctxzap.Extract(ctx).Warn("baton-sentinel-one: granting role replaces the existing role on the scope",
			zap.String("user_id", t.userID),
			zap.String("scope_type", t.scopeType),
			zap.String("scope_id", t.scopeID),
			zap.String("replaced_role_id", e.RoleID),
			zap.String("role_id", t.roleID),
		)
	}

	scopeRoles := upsertScopeRole(user.ScopeRoles, t.scopeID, t.roleID)
	if err := client.UpdateUserScopeRoles(ctx, t.userID, user.Scope, scopeRoles); err != nil {
		return false, fmt.Errorf("baton-sentinel-one: failed to grant role %s on %s %s to user %s: %w",
			t.roleID, t.scopeType, t.scopeID, t.userID, err)
	}
	return false, nil
}

// fallbackRole returns the role that replaces the user's last role. It refuses when that last role is
// already the fallback, because there is nothing lower to move the user to.
func fallbackRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (*sentinelone.Role, error) {
	role, err := client.FindPredefinedRole(ctx, fallbackRoleName)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: failed to find the %s role to replace the last role of user %s: %w", fallbackRoleName, t.userID, err)
	}
	if role == nil {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: role %s is the last role of user %s and the predefined %s role to replace it was not found", t.roleID, t.userID, fallbackRoleName))
	}
	if role.ID == t.roleID {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: %s is the last role of user %s and can't be revoked; delete the user instead", fallbackRoleName, t.userID))
	}
	return role, nil
}

// revokeScopeRole removes the role on the scope from the user's scopeRoles through a read-modify-write.
// It returns true when the user did not hold the role, in which case nothing is written.
// Revoking the user's last role moves them to the Viewer role on the same scope instead of leaving them without one.
func revokeScopeRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (bool, error) {
	// A 404 is returned as an error: it is not confirmed to mean the user is gone (Phase 0 Q9).
	user, err := client.GetUser(ctx, t.userID)
	if err != nil {
		return false, fmt.Errorf("baton-sentinel-one: failed to get user %s: %w", t.userID, err)
	}

	if !hasScopeRole(user.ScopeRoles, t.scopeID, t.roleID) {
		return true, nil
	}

	if err := checkRewritable(user); err != nil {
		return false, err
	}

	scopeRoles := removeScopeRole(user.ScopeRoles, t.scopeID, t.roleID)
	if len(scopeRoles) == 0 {
		// SentinelOne isn't confirmed to accept a user without roles, and refusing would leave a replaced role
		// in place forever: Grant overwrites the previous role on the scope, so the new one can be the only one.
		fallback, err := fallbackRole(ctx, client, t)
		if err != nil {
			return false, err
		}
		scopeRoles = []sentinelone.ScopeRoleAssignment{{ID: t.scopeID, RoleID: fallback.ID}}
	}

	// UNVERIFIED (Phase 0 Q3): PUT is assumed to replace scopeRoles, so omitting the entry removes it.
	if err := client.UpdateUserScopeRoles(ctx, t.userID, user.Scope, scopeRoles); err != nil {
		return false, fmt.Errorf("baton-sentinel-one: failed to revoke role %s on %s %s from user %s: %w",
			t.roleID, t.scopeType, t.scopeID, t.userID, err)
	}
	return false, nil
}
