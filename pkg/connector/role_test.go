package connector

import (
	"context"
	"reflect"
	"slices"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

func testRoleResource(t *testing.T, id, name string) *v2.Resource {
	t.Helper()
	r, err := roleResource(context.Background(), &sentinelone.Role{ID: id, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testUserPrincipal(t *testing.T, id string) *v2.Resource {
	t.Helper()
	r, err := userResource(&sentinelone.User{ID: id, Email: id + "@example.com", FullName: "User " + id}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func scopedEntitlement(role *v2.Resource, slug string) *v2.Entitlement {
	return ent.NewAssignmentEntitlement(role, slug, ent.WithGrantableTo(resourceTypeUser))
}

func TestRoleGrant(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.users["1"] = &sentinelone.User{ID: "1", Scope: scopeTypeAccount, ScopeRoles: []sentinelone.Role{
		{ID: "100", RoleID: "7", RoleName: "Viewer", AccountName: "Acme"},
		{ID: "200", RoleID: "8", RoleName: "SOC", AccountName: "Beta"},
	}}
	rb := roleBuilder(client)
	role := testRoleResource(t, "9", "Admin")
	principal := testUserPrincipal(t, "1")

	grants, annos, err := rb.Grant(ctx, principal, scopedEntitlement(role, "account:300"))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if len(annos) != 0 {
		t.Fatalf("unexpected annotations on first grant: %v", annos)
	}
	if len(grants) != 1 || grants[0].GetId() != "role:9:account:300:user:1" {
		t.Fatalf("unexpected grants: %v", grants)
	}
	want := []sentinelone.ScopeRoleAssignment{{ID: "100", RoleID: "7"}, {ID: "200", RoleID: "8"}, {ID: "300", RoleID: "9"}}
	if len(f.puts) != 1 || !reflect.DeepEqual(f.puts[0].scopeRoles, want) {
		t.Fatalf("PUT body = %+v, want %+v", f.puts, want)
	}

	// Re-grant is a no-op.
	_, annos, err = rb.Grant(ctx, principal, scopedEntitlement(role, "account:300"))
	if err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	if !annos.Contains(&v2.GrantAlreadyExists{}) {
		t.Fatalf("expected GrantAlreadyExists, got %v", annos)
	}
	if len(f.puts) != 1 {
		t.Fatalf("re-grant sent a PUT")
	}

	// Granting another role on an existing account replaces that account's role only.
	if _, _, err := rb.Grant(ctx, principal, scopedEntitlement(role, "account:100")); err != nil {
		t.Fatalf("grant replace: %v", err)
	}
	want = []sentinelone.ScopeRoleAssignment{{ID: "100", RoleID: "9"}, {ID: "200", RoleID: "8"}, {ID: "300", RoleID: "9"}}
	if !reflect.DeepEqual(f.puts[1].scopeRoles, want) {
		t.Fatalf("PUT body = %+v, want %+v", f.puts[1].scopeRoles, want)
	}
}

func TestRoleGrantRejections(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.users["1"] = &sentinelone.User{ID: "1", Scope: scopeTypeAccount, ScopeRoles: []sentinelone.Role{{ID: "100", RoleID: "7"}}}
	rb := roleBuilder(client)
	role := testRoleResource(t, "9", "Admin")
	principal := testUserPrincipal(t, "1")

	for _, slug := range []string{scopeAccountMember, scopeSiteMember, scopeTenantMember, "account:abc"} {
		_, _, err := rb.Grant(ctx, principal, scopedEntitlement(role, slug))
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("grant %q: got %v, want InvalidArgument", slug, err)
		}
		_, err = rb.Revoke(ctx, &v2.Grant{Principal: principal, Entitlement: scopedEntitlement(role, slug)})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("revoke %q: got %v, want InvalidArgument", slug, err)
		}
	}

	svc, err := serviceUserResource(&sentinelone.ServiceUser{ID: "5", Name: "svc"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rb.Grant(ctx, svc, scopedEntitlement(role, "account:100")); status.Code(err) != codes.InvalidArgument {
		t.Errorf("service user grant: got %v, want InvalidArgument", err)
	}

	if _, _, err := rb.Grant(ctx, principal, scopedEntitlement(role, "site:500")); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("site grant to account user: got %v, want FailedPrecondition", err)
	}

	if len(f.puts) != 0 {
		t.Fatalf("rejected requests sent PUTs: %+v", f.puts)
	}
}

func TestRoleRevoke(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.users["1"] = &sentinelone.User{ID: "1", Scope: scopeTypeSite, ScopeRoles: []sentinelone.Role{
		{ID: "500", RoleID: "9", SiteName: "S1"},
		{ID: "600", RoleID: "8", SiteName: "S2"},
	}}
	rb := roleBuilder(client)
	role := testRoleResource(t, "9", "Admin")
	principal := testUserPrincipal(t, "1")
	g := &v2.Grant{Principal: principal, Entitlement: scopedEntitlement(role, "site:500")}

	annos, err := rb.Revoke(ctx, g)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if len(annos) != 0 {
		t.Fatalf("unexpected annotations: %v", annos)
	}
	want := []sentinelone.ScopeRoleAssignment{{ID: "600", RoleID: "8"}}
	if len(f.puts) != 1 || !reflect.DeepEqual(f.puts[0].scopeRoles, want) {
		t.Fatalf("PUT body = %+v, want %+v", f.puts, want)
	}

	annos, err = rb.Revoke(ctx, g)
	if err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if !annos.Contains(&v2.GrantAlreadyRevoked{}) {
		t.Fatalf("expected GrantAlreadyRevoked, got %v", annos)
	}
	if len(f.puts) != 1 {
		t.Fatalf("second revoke sent a PUT")
	}

	// The last remaining role is not removed.
	_, err = rb.Revoke(ctx, &v2.Grant{Principal: principal, Entitlement: scopedEntitlement(testRoleResource(t, "8", "SOC"), "site:600")})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("last role revoke: got %v, want FailedPrecondition", err)
	}

	// A missing user is an error, not a silent success.
	_, err = rb.Revoke(ctx, &v2.Grant{Principal: testUserPrincipal(t, "404"), Entitlement: scopedEntitlement(role, "site:500")})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("missing user revoke: got %v, want NotFound", err)
	}
}

func TestRoleEntitlements(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.accounts = []sentinelone.Account{{ID: "100", Name: "Acme"}}
	f.sites = []sentinelone.Site{{ID: "500", Name: "HQ", AccountID: "100"}}
	rb := roleBuilder(client)
	role := testRoleResource(t, "9", "Admin")

	var ids []string
	token := ""
	for i := 0; i < 10; i++ {
		ents, res, err := rb.Entitlements(ctx, role, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
		if err != nil {
			t.Fatalf("entitlements: %v", err)
		}
		next := res.NextPageToken
		for _, e := range ents {
			ids = append(ids, e.GetId())
		}
		if next == "" {
			break
		}
		token = next
	}
	slices.Sort(ids)
	want := []string{
		"role:9:account scope",
		"role:9:account:100",
		"role:9:site scope",
		"role:9:site:500",
		"role:9:tenant scope",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("entitlement IDs = %v, want %v", ids, want)
	}
}

func TestRoleGrantsSync(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.users["1"] = &sentinelone.User{ID: "1", Scope: scopeTypeAccount, ScopeRoles: []sentinelone.Role{
		{ID: "100", RoleID: "9", AccountName: "Acme"},
		{ID: "200", RoleID: "8", AccountName: "Beta"},
	}}
	f.users["2"] = &sentinelone.User{ID: "2", Scope: scopeTypeSite, ScopeRoles: []sentinelone.Role{
		{ID: "500", RoleID: "9", SiteName: "HQ", AccountName: "Acme"},
	}}
	f.users["3"] = &sentinelone.User{ID: "3", Scope: "group", ScopeRoles: []sentinelone.Role{{ID: "700", RoleID: "9"}}}
	f.serviceUsers = []sentinelone.ServiceUser{{ID: "50", Name: "svc", Scope: scopeTypeTenant, ScopeRoles: []sentinelone.Role{{ID: "1", RoleID: "9"}}}}
	rb := roleBuilder(client)
	role := testRoleResource(t, "9", "Admin")

	var ids []string
	token := ""
	for i := 0; i < 10; i++ {
		grants, res, err := rb.Grants(ctx, role, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
		if err != nil {
			t.Fatalf("grants: %v", err)
		}
		next := res.NextPageToken
		for _, g := range grants {
			ids = append(ids, g.GetId())
		}
		if next == "" {
			break
		}
		token = next
	}
	slices.Sort(ids)
	want := []string{
		"role:9:account scope:user:1",
		"role:9:account:100:user:1",
		"role:9:site scope:user:2",
		"role:9:site:500:user:2",
		"role:9:tenant scope:service_user:50",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("grant IDs = %v, want %v", ids, want)
	}
}

func TestRoleListDeduplicates(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.roles = []sentinelone.Role{{ID: "9", Name: "Admin"}, {ID: "9", Name: "Admin"}}
	f.users["1"] = &sentinelone.User{ID: "1", ScopeRoles: []sentinelone.Role{
		{ID: "100", RoleID: "77", RoleName: "Custom"},
		{ID: "200", RoleID: "77", RoleName: "Custom"},
	}}
	f.users["2"] = &sentinelone.User{ID: "2", ScopeRoles: []sentinelone.Role{{ID: "100", RoleID: "77", RoleName: "Custom"}}}
	rb := roleBuilder(client)

	token := ""
	for i := 0; i < 10; i++ {
		resources, res, err := rb.List(ctx, nil, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		next := res.NextPageToken
		seen := map[string]bool{}
		for _, r := range resources {
			if seen[r.GetId().GetResource()] {
				t.Fatalf("duplicate role %s in one page", r.GetId().GetResource())
			}
			seen[r.GetId().GetResource()] = true
		}
		if next == "" {
			break
		}
		token = next
	}
}
