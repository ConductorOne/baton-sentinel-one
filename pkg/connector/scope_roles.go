package connector

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

const (
	scopeTypeAccount = "account"
	scopeTypeSite    = "site"
	scopeTypeTenant  = "tenant"
)

// scopedEntitlementSlug returns the slug of the role entitlement for one account or site, e.g. "account:123".
//
//nolint:unused // Used by the role entitlements in #21; drop this directive when rebasing onto #21.
func scopedEntitlementSlug(scopeType, scopeID string) string {
	return scopeType + ":" + scopeID
}

// parseScopedEntitlementSlug parses "account:<id>" or "site:<id>" and validates that the ID is numeric.
func parseScopedEntitlementSlug(slug string) (string, string, error) {
	scopeType, scopeID, ok := strings.Cut(slug, ":")
	if !ok || (scopeType != scopeTypeAccount && scopeType != scopeTypeSite) {
		return "", "", fmt.Errorf("baton-sentinel-one: %q is not an account- or site-specific role entitlement", slug)
	}
	if _, err := strconv.ParseUint(scopeID, 10, 64); err != nil {
		return "", "", fmt.Errorf("baton-sentinel-one: invalid %s ID %q in entitlement %q: %w", scopeType, scopeID, slug, err)
	}
	return scopeType, scopeID, nil
}

// scopeRoleType returns whether a scopeRoles entry targets an account or a site, or "" when unknown.
// UNVERIFIED (Phase 0 Q4): siteName on the entry, then the user's scope, are assumed to discriminate the type.
func scopeRoleType(entry sentinelone.Role, userScope string) string {
	if entry.SiteName != "" {
		return scopeTypeSite
	}
	switch userScope {
	case scopeTypeSite:
		return scopeTypeSite
	case scopeTypeAccount:
		return scopeTypeAccount
	default:
		return ""
	}
}

func hasScopeRole(entries []sentinelone.Role, scopeID, roleID string) bool {
	for _, e := range entries {
		if e.ID == scopeID && e.RoleID == roleID {
			return true
		}
	}
	return false
}

// upsertScopeRole sets roleID on scopeID and keeps every other entry.
// A scope instance holds one role, so an existing role on scopeID is replaced.
func upsertScopeRole(entries []sentinelone.Role, scopeID, roleID string) []sentinelone.ScopeRoleAssignment {
	rv := make([]sentinelone.ScopeRoleAssignment, 0, len(entries)+1)
	replaced := false
	for _, e := range entries {
		if e.ID == scopeID {
			if replaced {
				continue
			}
			rv = append(rv, sentinelone.ScopeRoleAssignment{ID: scopeID, RoleID: roleID})
			replaced = true
			continue
		}
		rv = append(rv, sentinelone.ScopeRoleAssignment{ID: e.ID, RoleID: e.RoleID})
	}
	if !replaced {
		rv = append(rv, sentinelone.ScopeRoleAssignment{ID: scopeID, RoleID: roleID})
	}
	return rv
}

// removeScopeRole drops the {scopeID, roleID} entry and keeps every other entry.
func removeScopeRole(entries []sentinelone.Role, scopeID, roleID string) []sentinelone.ScopeRoleAssignment {
	rv := make([]sentinelone.ScopeRoleAssignment, 0, len(entries))
	for _, e := range entries {
		if e.ID == scopeID && e.RoleID == roleID {
			continue
		}
		rv = append(rv, sentinelone.ScopeRoleAssignment{ID: e.ID, RoleID: e.RoleID})
	}
	return rv
}
