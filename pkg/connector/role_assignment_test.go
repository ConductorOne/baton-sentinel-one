package connector

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

func decodeAll[T proto.Message](t *testing.T, in []string, newT func() T) []T {
	t.Helper()
	out := make([]T, 0, len(in))
	for _, s := range in {
		v := newT()
		if err := protojson.Unmarshal([]byte(s), v); err != nil {
			t.Fatalf("decode: %v", err)
		}
		out = append(out, v)
	}
	return out
}

func scopeRoleEntry(roleID, roleName, scopeID string) sentinelone.Role {
	return sentinelone.Role{ID: scopeID, RoleID: roleID, RoleName: roleName}
}

func TestSyncFlagOn(t *testing.T) {
	ctx := context.Background()
	srv := newRBACFixtureServer(t)
	syncers := newTestSyncers(t, ctx, srv.URL, true)
	out := runSync(t, ctx, syncers)

	types := map[string]*v2.ResourceType{}
	for _, s := range syncers {
		rt := s.ResourceType(ctx)
		types[rt.Id] = rt
	}

	ra, ok := types[resourceTypeRoleAssignment.Id]
	if !ok {
		t.Fatal("role_assignment type not synced")
	}
	if len(ra.Traits) != 1 || ra.Traits[0] != v2.ResourceType_TRAIT_SCOPE_BINDING {
		t.Errorf("role_assignment traits = %v", ra.Traits)
	}
	raAnnos := annotations.Annotations(ra.Annotations)
	if raAnnos.Contains(&v2.OptInRequired{}) {
		t.Error("role_assignment must not require opt-in")
	}
	roleAnnos := annotations.Annotations(types[resourceTypeRole.Id].Annotations)
	if !roleAnnos.Contains(&v2.SkipEntitlementsAndGrants{}) {
		t.Error("role type must skip entitlements and grants in RBAC mode")
	}

	resources := decodeAll(t, out.Resources, func() *v2.Resource { return &v2.Resource{} })
	synced := map[string]bool{}
	for _, r := range resources {
		synced[r.Id.ResourceType+":"+r.Id.Resource] = true
	}

	wantBindings := map[string]struct{ parent, name string }{
		"r1-1001": {"account:1001", "Admin on account Acc One"},
		"r2-1001": {"account:1001", "Custom on account Acc One"},
		"r1-1002": {"account:1002", "Admin on account Acc Two"},
		"r2-2001": {"site:2001", "Custom on site Site One"},
		"r1-2002": {"site:2002", "Admin on site Site Two"},
		"r3-1002": {"account:1002", "r3 on account Acc Two"},
	}
	gotBindings := 0
	for _, r := range resources {
		if r.Id.ResourceType != resourceTypeRoleAssignment.Id {
			continue
		}
		gotBindings++
		want, ok := wantBindings[r.Id.Resource]
		if !ok {
			t.Errorf("unexpected binding %s", r.Id.Resource)
			continue
		}
		parent := r.ParentResourceId.ResourceType + ":" + r.ParentResourceId.Resource
		if parent != want.parent {
			t.Errorf("binding %s parent = %s, want %s", r.Id.Resource, parent, want.parent)
		}
		if r.DisplayName != want.name {
			t.Errorf("binding %s name = %q, want %q", r.Id.Resource, r.DisplayName, want.name)
		}
		trait, err := rs.GetScopeBindingTrait(r)
		if err != nil {
			t.Fatalf("binding %s: %v", r.Id.Resource, err)
		}
		roleKey := trait.RoleId.ResourceType + ":" + trait.RoleId.Resource
		scopeKey := trait.ScopeResourceId.ResourceType + ":" + trait.ScopeResourceId.Resource
		if !synced[roleKey] || !synced[scopeKey] {
			t.Errorf("binding %s trait does not resolve: role=%s scope=%s", r.Id.Resource, roleKey, scopeKey)
		}
		if scopeKey != parent || r.Id.Resource != trait.RoleId.Resource+"-"+trait.ScopeResourceId.Resource {
			t.Errorf("binding %s ID/trait/parent mismatch", r.Id.Resource)
		}
	}
	if gotBindings != len(wantBindings) {
		t.Errorf("got %d bindings, want %d", gotBindings, len(wantBindings))
	}

	entsPerBinding := map[string]int{}
	for _, e := range decodeAll(t, out.Entitlements, func() *v2.Entitlement { return &v2.Entitlement{} }) {
		switch e.Resource.Id.ResourceType {
		case resourceTypeRoleAssignment.Id:
			if e.Slug != roleAssignmentEntitlement {
				t.Errorf("binding entitlement slug = %q", e.Slug)
			}
			if want := wantBindings[e.Resource.Id.Resource].name; e.DisplayName != want || e.Description != want+" in SentinelOne" {
				t.Errorf("binding %s entitlement name = %q, description = %q", e.Resource.Id.Resource, e.DisplayName, e.Description)
			}
			entsPerBinding[e.Resource.Id.Resource]++
		case resourceTypeRole.Id:
			t.Errorf("legacy role entitlement emitted: %s", e.Id)
		}
	}
	for id := range wantBindings {
		if entsPerBinding[id] != 1 {
			t.Errorf("binding %s has %d entitlements, want 1", id, entsPerBinding[id])
		}
	}

	var gotGrants []string
	for _, g := range decodeAll(t, out.Grants, func() *v2.Grant { return &v2.Grant{} }) {
		switch g.Entitlement.Resource.Id.ResourceType {
		case resourceTypeRoleAssignment.Id:
			gotGrants = append(gotGrants, g.Entitlement.Id+" -> "+g.Principal.Id.ResourceType+":"+g.Principal.Id.Resource)
		case resourceTypeRole.Id:
			t.Errorf("legacy role grant emitted: %s", g.Id)
		}
	}
	sort.Strings(gotGrants)
	wantGrants := []string{
		"role_assignment:r1-1001:assigned -> user:u1",
		"role_assignment:r1-1002:assigned -> service_user:su1",
		"role_assignment:r1-2002:assigned -> user:u3",
		"role_assignment:r2-1001:assigned -> user:u3",
		"role_assignment:r2-2001:assigned -> user:u2",
		"role_assignment:r3-1002:assigned -> user:u4",
	}
	if strings.Join(gotGrants, "\n") != strings.Join(wantGrants, "\n") {
		t.Errorf("binding grants:\n%s\nwant:\n%s", strings.Join(gotGrants, "\n"), strings.Join(wantGrants, "\n"))
	}
}

func TestRoleAssignmentGrantIsUnimplemented(t *testing.T) {
	ctx := context.Background()
	srv := newRBACFixtureServer(t)
	c, err := New(ctx, srv.URL, "test-token", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := connectorbuilder.NewConnector(ctx, c)
	if err != nil {
		t.Fatal(err)
	}

	binding, err := roleAssignmentResource(
		scopeRoleEntry("r1", "Admin", "1001"),
		&v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: "1001"},
	)
	if err != nil {
		t.Fatal(err)
	}
	entitlement := ent.NewAssignmentEntitlement(binding, roleAssignmentEntitlement)
	principal := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: "u1"}}

	_, err = server.Grant(ctx, &v2.GrantManagerServiceGrantRequest{Entitlement: entitlement, Principal: principal})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("Grant error = %v, want Unimplemented", err)
	}
	_, err = server.Revoke(ctx, &v2.GrantManagerServiceRevokeRequest{Grant: &v2.Grant{Entitlement: entitlement, Principal: principal}})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("Revoke error = %v, want Unimplemented", err)
	}
}

func TestRolesOnScopeMatchesExactScope(t *testing.T) {
	roles := []sentinelone.Role{
		scopeRoleEntry("r1", "Admin", "1001"),
		scopeRoleEntry("r2", "Custom", "2001"),
		{ID: "1001"},
	}
	got := rolesOnScope(roles, "1001")
	if len(got) != 1 || got[0].RoleID != "r1" {
		t.Errorf("rolesOnScope(1001) = %+v", got)
	}
	if hasRoleOnScope(roles, "2001", "r1") {
		t.Error("account-level role must not match a site scope")
	}
}

func TestSeenPageTokenAcceptsLegacyBag(t *testing.T) {
	legacy := &pagination.Bag{}
	legacy.Push(pagination.PageState{ResourceTypeID: resourceTypeUser.Id, Token: "abc"})
	token, err := legacy.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	bag, page, seen, err := parseSeenPageToken(token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		t.Fatal(err)
	}
	if bag.ResourceTypeID() != resourceTypeUser.Id || page != "abc" || len(seen) != 0 {
		t.Errorf("legacy token parsed as type=%s page=%s seen=%v", bag.ResourceTypeID(), page, seen)
	}

	seen["r1"] = struct{}{}
	next, err := marshalSeenPageToken(bag, seen)
	if err != nil {
		t.Fatal(err)
	}
	_, page, seen, err = parseSeenPageToken(next, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := seen["r1"]; !ok || page != "abc" {
		t.Errorf("round trip lost state: page=%s seen=%v", page, seen)
	}

	bag.Pop()
	empty, err := marshalSeenPageToken(bag, seen)
	if err != nil {
		t.Fatal(err)
	}
	if empty != "" {
		t.Errorf("finished bag must produce an empty token, got %q", empty)
	}
}

// role_assignment is registered whatever use-rbac says; with the setting off it must emit nothing,
// even when called directly on a scope that holds bindings.
func TestRoleAssignmentRegisteredButInertWhenFlagOff(t *testing.T) {
	ctx := context.Background()
	srv := newRBACFixtureServer(t)

	for _, useRBAC := range []bool{false, true} {
		found := false
		for _, s := range newTestSyncers(t, ctx, srv.URL, useRBAC) {
			rt := s.ResourceType(ctx)
			if rt.Id != resourceTypeRoleAssignment.Id {
				continue
			}
			found = true
			// C1 reads the scope-binding trait as the hybrid access model, so it must follow the setting.
			if got := slices.Contains(rt.Traits, v2.ResourceType_TRAIT_SCOPE_BINDING); got != useRBAC {
				t.Errorf("use-rbac=%v: scope-binding trait present = %v", useRBAC, got)
			}
		}
		if !found {
			t.Errorf("use-rbac=%v: role_assignment type not registered", useRBAC)
		}
	}

	c, err := New(ctx, srv.URL, "test-token", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	off := roleAssignmentBuilder(c.client, false)
	scope := &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: "1001"}

	res, results, err := off.List(ctx, scope, rs.SyncOpAttrs{})
	next := resultsToken(results)
	if err != nil || len(res) != 0 || next != "" {
		t.Errorf("List with use-rbac off = %d resources, next %q, err %v; want none", len(res), next, err)
	}

	binding, err := roleAssignmentResource(scopeRoleEntry("r1", "Admin", "1001"), scope)
	if err != nil {
		t.Fatal(err)
	}
	ents, results, err := off.StaticEntitlements(ctx, rs.SyncOpAttrs{})
	next = resultsToken(results)
	if err != nil || len(ents) != 0 || next != "" {
		t.Errorf("StaticEntitlements with use-rbac off = %d, next %q, err %v; want none", len(ents), next, err)
	}
	grants, results, err := off.Grants(ctx, binding, rs.SyncOpAttrs{})
	next = resultsToken(results)
	if err != nil || len(grants) != 0 || next != "" {
		t.Errorf("Grants with use-rbac off = %d, next %q, err %v; want none", len(grants), next, err)
	}
}
