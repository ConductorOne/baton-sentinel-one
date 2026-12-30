package connector

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

// fallbackRoleName is the basic role a user moves to when their last role is revoked.
// SentinelOne provides it in every console, and it can't be edited or deleted.
const fallbackRoleName = "Viewer"

// roleGrantTarget holds the validated WHO/WHAT/WHERE of a role Grant or Revoke.
type roleGrantTarget struct {
	userType  string
	userID    string
	roleID    string
	scopeType string
	scopeID   string
}

// userLabel names the user in messages, such as "user 500" or "service user 500".
func (t *roleGrantTarget) userLabel() string {
	if t.userType == resourceTypeServiceUser.Id {
		return "service user " + t.userID
	}
	return "user " + t.userID
}

// userRoles is the part of a console or service user that a role change reads and writes back.
type userRoles struct {
	scope      string
	scopeRoles []sentinelone.Role
}

// getUserRoles returns the user's current roles. It fails when an account- or site-level user has none:
// the response is then taken as incomplete, because a Grant based on it would erase the user's other roles
// and a Revoke would report a role as already revoked while the user still holds it.
func getUserRoles(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (*userRoles, error) {
	user, err := fetchUserRoles(ctx, client, t)
	if err != nil {
		return nil, err
	}
	if len(user.scopeRoles) == 0 && (user.scope == scopeTypeAccount || user.scope == scopeTypeSite) {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: SentinelOne returned %s with %s scope but no roles, so their roles can't be changed safely", t.userLabel(), user.scope))
	}
	return user, nil
}

func fetchUserRoles(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (*userRoles, error) {
	if t.userType == resourceTypeServiceUser.Id {
		su, err := client.GetServiceUser(ctx, t.userID)
		if err != nil {
			return nil, fmt.Errorf("failed to get %s: %w", t.userLabel(), err)
		}
		return &userRoles{scope: su.Scope, scopeRoles: su.ScopeRoles}, nil
	}

	u, err := client.GetUser(ctx, t.userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get %s: %w", t.userLabel(), err)
	}
	return &userRoles{scope: u.Scope, scopeRoles: u.ScopeRoles}, nil
}

func updateUserRoles(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget, scope string, scopeRoles []sentinelone.ScopeRoleAssignment) error {
	if t.userType == resourceTypeServiceUser.Id {
		return client.UpdateServiceUserScopeRoles(ctx, t.userID, scope, scopeRoles)
	}
	return client.UpdateUserScopeRoles(ctx, t.userID, scope, scopeRoles)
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
	userType := principal.GetId().GetResourceType()
	if userType != resourceTypeUser.Id && userType != resourceTypeServiceUser.Id {
		return nil, invalidTarget("only console users and service users can be granted role assignments, got %q", userType)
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
		userType:  userType,
		userID:    userID,
		roleID:    role.GetResource(),
		scopeType: scopeType,
		scopeID:   scope.GetResource(),
	}, nil
}

// rewriteBlocker returns why the user's scope or roles can't be sent back intact, or "" when they can.
// An update rewrites the whole scopeRoles list, so an entry without a role ID would be sent with an empty one.
func rewriteBlocker(user *userRoles, t *roleGrantTarget) string {
	if user.scope == "" {
		return fmt.Sprintf("%s has no scope, so their roles can't be updated safely", t.userLabel())
	}
	for _, e := range user.scopeRoles {
		if e.RoleID == "" {
			return fmt.Sprintf("%s has a role without an ID on scope %q, so their roles can't be updated safely", t.userLabel(), e.ID)
		}
	}
	return ""
}

// grantScopeRole adds the role on the scope to the user's scopeRoles through a read-modify-write.
// It returns the roles it replaced on the scope, and true when the user already held the role, in which case
// nothing is written.
// Deliberate refusals are returned as cancelled grants, so C1 shows the reason instead of a connector failure.
func grantScopeRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) ([]string, bool, error) {
	user, err := getUserRoles(ctx, client, t)
	if err != nil {
		return nil, false, err
	}

	// UNVERIFIED: a scopeRoles entry's "id" is assumed to be the account or site ID.
	if hasScopeRole(user.scopeRoles, t.scopeID, t.roleID) {
		return nil, true, nil
	}

	if reason := rewriteBlocker(user, t); reason != "" {
		return nil, false, grant.NewErrGrantCancelled(reason)
	}

	// UNVERIFIED: mixing account- and site-level roles on one user is not confirmed, so it is refused.
	if user.scope != t.scopeType {
		return nil, false, grant.NewErrGrantCancelled(fmt.Sprintf("%s has %s scope and cannot be granted a role at %s level", t.userLabel(), user.scope, t.scopeType))
	}

	// UNVERIFIED: users with source sso or scim may be managed by the IdP; no guard until confirmed.

	// UNVERIFIED: one role per scope is assumed, so upsertScopeRole replaces any other role on it.
	var replacedRoleIDs []string
	for _, e := range rolesOnScope(user.scopeRoles, t.scopeID) {
		replacedRoleIDs = append(replacedRoleIDs, e.RoleID)
		// Warn: this implicitly revokes another binding.
		// It fires once per grant, so it needs no sampling.
		ctxzap.Extract(ctx).Warn("baton-sentinel-one: granting role replaces the existing role on the scope",
			zap.String("user_type", t.userType),
			zap.String("user_id", t.userID),
			zap.String("scope_type", t.scopeType),
			zap.String("scope_id", t.scopeID),
			zap.String("replaced_role_id", e.RoleID),
			zap.String("role_id", t.roleID),
		)
	}

	scopeRoles := upsertScopeRole(user.scopeRoles, t.scopeID, t.roleID)
	if err := updateUserRoles(ctx, client, t, user.scope, scopeRoles); err != nil {
		return nil, false, fmt.Errorf("failed to grant role %s on %s %s to %s: %w",
			t.roleID, t.scopeType, t.scopeID, t.userLabel(), err)
	}
	return replacedRoleIDs, false, nil
}

// fallbackRole returns the role that replaces the user's last role. It refuses when that last role is
// already the fallback, because there is nothing lower to move the user to.
func fallbackRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (*sentinelone.Role, error) {
	role, err := client.FindPredefinedRole(ctx, fallbackRoleName)
	if err != nil {
		return nil, fmt.Errorf("failed to find the %s role to replace the last role of %s: %w", fallbackRoleName, t.userLabel(), err)
	}
	if role == nil {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: role %s is the last role of %s and the predefined %s role to replace it was not found", t.roleID, t.userLabel(), fallbackRoleName))
	}
	if role.ID == t.roleID {
		return nil, uhttp.WrapErrors(codes.FailedPrecondition,
			fmt.Sprintf("baton-sentinel-one: %s is the last role of %s and can't be revoked; delete the user in SentinelOne instead", fallbackRoleName, t.userLabel()))
	}
	return role, nil
}

// revokeScopeRole removes the role on the scope from the user's scopeRoles through a read-modify-write.
// It returns true when the user did not hold the role, in which case nothing is written.
// Revoking the user's last role moves them to the Viewer role on the same scope instead of leaving them without one.
// This is intended even when the last role is a custom role with fewer permissions than Viewer, where it increases
// the user's access; the README and docs/connector.mdx warn about it.
func revokeScopeRole(ctx context.Context, client *sentinelone.Client, t *roleGrantTarget) (bool, error) {
	// A 404 is returned as an error: it is not confirmed to mean the user is gone.
	user, err := getUserRoles(ctx, client, t)
	if err != nil {
		return false, err
	}

	if !hasScopeRole(user.scopeRoles, t.scopeID, t.roleID) {
		return true, nil
	}

	if reason := rewriteBlocker(user, t); reason != "" {
		return false, uhttp.WrapErrors(codes.FailedPrecondition, "baton-sentinel-one: "+reason)
	}

	scopeRoles := removeScopeRole(user.scopeRoles, t.scopeID, t.roleID)
	if len(scopeRoles) == 0 {
		// SentinelOne isn't confirmed to accept a user without roles, and refusing would leave a replaced role
		// in place forever: Grant overwrites the previous role on the scope, so the new one can be the only one.
		fallback, err := fallbackRole(ctx, client, t)
		if err != nil {
			return false, err
		}
		scopeRoles = []sentinelone.ScopeRoleAssignment{{ID: t.scopeID, RoleID: fallback.ID}}
	}

	// UNVERIFIED: PUT is assumed to replace scopeRoles, so omitting the entry removes it.
	if err := updateUserRoles(ctx, client, t, user.scope, scopeRoles); err != nil {
		return false, fmt.Errorf("failed to revoke role %s on %s %s from %s: %w",
			t.roleID, t.scopeType, t.scopeID, t.userLabel(), err)
	}
	return false, nil
}
