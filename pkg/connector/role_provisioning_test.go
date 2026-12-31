package connector

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

const (
	testUserID    = "500"
	testAccountID = "1001"
	testSiteID    = "2001"
	testRoleID    = "10"
	testOtherRole = "11"
	testViewerID  = "99"
)

// userTypes are the principal types a role assignment can be granted to.
var userTypes = []*v2.ResourceType{resourceTypeUser, resourceTypeServiceUser}

// provisioningServer serves GET and PUT for the test user of one type and records every request.
type provisioningServer struct {
	mu        sync.Mutex
	getStatus int
	// putStatus makes PUT fail when it isn't 200.
	putStatus int
	user      map[string]any
	// roles is served by GET /rbac/roles; nil makes that request fail.
	roles       []map[string]any
	roleQueries []string
	gets        int
	puts        []string
	other       []string
}

func newProvisioningServer(t *testing.T, userType *v2.ResourceType, user map[string]any) (*provisioningServer, *httptest.Server) {
	t.Helper()
	ps := &provisioningServer{getStatus: http.StatusOK, putStatus: http.StatusOK, user: user}
	userPath := "/web/api/v2.1/users/" + testUserID
	if userType.Id == resourceTypeServiceUser.Id {
		userPath = "/web/api/v2.1/service-users/" + testUserID
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ps.mu.Lock()
		defer ps.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/web/api/v2.1/rbac/roles" {
			ps.roleQueries = append(ps.roleQueries, r.URL.Query().Get("name")+"/"+r.URL.Query().Get("predefinedRole"))
			if ps.roles == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": ps.roles})
			return
		}
		if r.URL.Path != userPath {
			ps.other = append(ps.other, r.Method+" "+r.URL.Path)
			http.NotFound(w, r)
			return
		}

		switch r.Method {
		case http.MethodGet:
			ps.gets++
			if ps.getStatus != http.StatusOK {
				w.WriteHeader(ps.getStatus)
				_, _ = w.Write([]byte(`{"errors":[{"code":4040010,"title":"Not Found"}]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": ps.user})
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			ps.puts = append(ps.puts, string(b))
			if ps.putStatus != http.StatusOK {
				w.WriteHeader(ps.putStatus)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": testUserID}})
		default:
			ps.other = append(ps.other, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return ps, srv
}

func (ps *provisioningServer) requests() (int, []string, []string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.gets, append([]string(nil), ps.puts...), append([]string(nil), ps.other...)
}

func testUser(scope string, scopeRoles ...map[string]any) map[string]any {
	if scopeRoles == nil {
		scopeRoles = []map[string]any{}
	}
	return map[string]any{"id": testUserID, "email": "a@example.com", "scope": scope, "scopeRoles": scopeRoles}
}

func scopeRoleJSON(scopeID, roleID string) map[string]any {
	return map[string]any{"id": scopeID, "roleId": roleID, "roleName": "Role " + roleID, "accountName": "Acc One"}
}

// scopeRoleWithoutID is an entry that carries only a role name.
func scopeRoleWithoutID(scopeID string) map[string]any {
	return map[string]any{"id": scopeID, "roleName": "Viewer", "accountName": "Acc One"}
}

func roleJSON(id, name string, predefined bool) map[string]any {
	return map[string]any{"id": id, "name": name, "predefinedRole": predefined}
}

func newTestRoleAssignmentBuilder(t *testing.T, url string) *roleAssignmentResourceType {
	t.Helper()
	c, err := New(context.Background(), url, "test-token", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return roleAssignmentBuilder(c.client, true)
}

func syncedBinding(t *testing.T, roleID, scopeType, scopeID string) *v2.Resource {
	t.Helper()
	res, err := roleAssignmentResource(
		sentinelone.Role{ID: scopeID, RoleID: roleID, RoleName: "Admin", AccountName: "Acc One"},
		&v2.ResourceId{ResourceType: scopeType, Resource: scopeID},
	)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// jitBinding mirrors the resource ConductorOne builds for a never-synced pair: trait only, no parent.
func jitBinding(t *testing.T, resourceID, roleType, roleID, scopeType, scopeID string) *v2.Resource {
	t.Helper()
	res, err := rs.NewScopeBindingResource(
		roleID+" on "+scopeID,
		resourceTypeRoleAssignment,
		resourceID,
		[]rs.ScopeBindingTraitOption{
			rs.WithRoleScopeRoleId(&v2.ResourceId{ResourceType: roleType, Resource: roleID}),
			rs.WithRoleScopeResourceId(&v2.ResourceId{ResourceType: scopeType, Resource: scopeID}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func bindingEntitlement(t *testing.T, binding *v2.Resource) *v2.Entitlement {
	t.Helper()
	ents, _, err := roleAssignmentBuilder(nil, true).Entitlements(context.Background(), binding, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatal(err)
	}
	return ents[0]
}

func userPrincipal(id string) *v2.Resource {
	return principalOf(resourceTypeUser, id)
}

func principalOf(userType *v2.ResourceType, id string) *v2.Resource {
	return &v2.Resource{Id: &v2.ResourceId{ResourceType: userType.Id, Resource: id}}
}

func TestResolveRoleAssignmentTarget(t *testing.T) {
	want := roleGrantTarget{userType: resourceTypeUser.Id, userID: testUserID, roleID: testRoleID, scopeType: scopeTypeAccount, scopeID: testAccountID}
	validID := roleAssignmentID(testRoleID, testAccountID)

	tests := []struct {
		name        string
		principal   *v2.Resource
		entitlement func(t *testing.T) *v2.Entitlement
		wantErr     bool
	}{
		{
			name:      "synced binding",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
			},
		},
		{
			name:      "jit binding without parent",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, validID, resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))
			},
		},
		{
			name:      "jit entitlement without slug",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				e := bindingEntitlement(t, jitBinding(t, validID, resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))
				e.Slug = ""
				return e
			},
		},
		{
			name:      "principal that is not a user",
			principal: principalOf(resourceTypeRole, testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
			},
			wantErr: true,
		},
		{
			name:      "non-numeric user ID",
			principal: userPrincipal("../500"),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
			},
			wantErr: true,
		},
		{
			name:      "wrong slug",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				e := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
				e.Slug = "member"
				return e
			},
			wantErr: true,
		},
		{
			name:      "missing trait",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				e := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
				e.Resource.Annotations = nil
				return e
			},
			wantErr: true,
		},
		{
			name:      "role of wrong type",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, validID, resourceTypeUser.Id, testRoleID, scopeTypeAccount, testAccountID))
			},
			wantErr: true,
		},
		{
			name:      "non-numeric role ID",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, "x-"+testAccountID, resourceTypeRole.Id, "x", scopeTypeAccount, testAccountID))
			},
			wantErr: true,
		},
		{
			name:      "tenant scope",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, validID, resourceTypeRole.Id, testRoleID, scopeTypeTenant, testAccountID))
			},
			wantErr: true,
		},
		{
			name:      "non-numeric scope ID",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, testRoleID+"-abc", resourceTypeRole.Id, testRoleID, scopeTypeAccount, "abc"))
			},
			wantErr: true,
		},
		{
			name:      "resource ID mismatch",
			principal: userPrincipal(testUserID),
			entitlement: func(t *testing.T) *v2.Entitlement {
				return bindingEntitlement(t, jitBinding(t, roleAssignmentID(testRoleID, testSiteID), resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveRoleAssignmentTarget(tt.principal, tt.entitlement(t))
			if tt.wantErr {
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("error = %v, want InvalidArgument", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if *got != want {
				t.Errorf("target = %+v, want %+v", *got, want)
			}
		})
	}
}

func TestResolveRoleAssignmentTargetSite(t *testing.T) {
	got, err := resolveRoleAssignmentTarget(userPrincipal(testUserID), bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeSite, testSiteID)))
	if err != nil {
		t.Fatal(err)
	}
	if got.scopeType != scopeTypeSite || got.scopeID != testSiteID {
		t.Errorf("target = %+v", *got)
	}
}

// assertOnePrefix fails unless the error names the connector exactly once.
func assertOnePrefix(t *testing.T, err error) {
	t.Helper()
	if n := strings.Count(err.Error(), "baton-sentinel-one:"); n != 1 {
		t.Errorf("error has %d connector prefixes, want 1: %v", n, err)
	}
}

func TestResolveRoleAssignmentTargetServiceUser(t *testing.T) {
	ent := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))
	got, err := resolveRoleAssignmentTarget(principalOf(resourceTypeServiceUser, testUserID), ent)
	if err != nil {
		t.Fatal(err)
	}
	if got.userType != resourceTypeServiceUser.Id || got.userID != testUserID {
		t.Errorf("target = %+v", *got)
	}
}

func assertPuts(t *testing.T, puts []string, want ...string) {
	t.Helper()
	if len(puts) != len(want) {
		t.Fatalf("got %d PUTs %v, want %d", len(puts), puts, len(want))
	}
	for i := range want {
		var g, w any
		if err := json.Unmarshal([]byte(puts[i]), &g); err != nil {
			t.Fatalf("PUT body %q: %v", puts[i], err)
		}
		if err := json.Unmarshal([]byte(want[i]), &w); err != nil {
			t.Fatal(err)
		}
		gb, _ := json.Marshal(g)
		wb, _ := json.Marshal(w)
		if string(gb) != string(wb) {
			t.Errorf("PUT body = %s, want %s", gb, wb)
		}
	}
}

func TestRoleAssignmentGrant(t *testing.T) {
	accountEnt := func(t *testing.T) *v2.Entitlement {
		return bindingEntitlement(t, jitBinding(t, roleAssignmentID(testRoleID, testAccountID), resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))
	}

	tests := []struct {
		name          string
		user          map[string]any
		wantDeclined  string
		wantAnnotated bool
		wantReplaced  string
		wantPuts      []string
	}{
		{
			name:     "adds role and keeps other entries in order",
			user:     testUser(scopeTypeAccount, scopeRoleJSON("1003", "12"), scopeRoleJSON("1002", testRoleID)),
			wantPuts: []string{`{"data":{"scope":"account","scopeRoles":[{"id":"1003","roleId":"12"},{"id":"1002","roleId":"10"},{"id":"1001","roleId":"10"}]}}`},
		},
		{
			name:          "already held",
			user:          testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID)),
			wantAnnotated: true,
		},
		{
			name:         "replaces another role on the same scope",
			wantReplaced: testOtherRole,
			user:         testUser(scopeTypeAccount, scopeRoleJSON("1002", "12"), scopeRoleJSON(testAccountID, testOtherRole)),
			wantPuts:     []string{`{"data":{"scope":"account","scopeRoles":[{"id":"1002","roleId":"12"},{"id":"1001","roleId":"10"}]}}`},
		},
		{
			name:         "user scope differs from binding scope",
			user:         testUser(scopeTypeSite, scopeRoleJSON(testSiteID, testOtherRole)),
			wantDeclined: `has site scope and cannot be granted a role at account level`,
		},
		{
			name:         "refuses when another entry has no role ID",
			user:         testUser(scopeTypeAccount, scopeRoleWithoutID("1002")),
			wantDeclined: `has a role without an ID on scope "1002"`,
		},
		{
			name:         "refuses when the entry on the same scope has no role ID",
			user:         testUser(scopeTypeAccount, scopeRoleWithoutID(testAccountID)),
			wantDeclined: `has a role without an ID on scope "1001"`,
		},
		{
			name:         "refuses when the user has no scope",
			user:         testUser("", scopeRoleJSON(testAccountID, testOtherRole)),
			wantDeclined: "has no scope",
		},
		{
			name:          "already held next to an entry without a role ID",
			user:          testUser(scopeTypeAccount, scopeRoleWithoutID("1002"), scopeRoleJSON(testAccountID, testRoleID)),
			wantAnnotated: true,
		},
	}

	for _, userType := range userTypes {
		for _, tt := range tests {
			t.Run(userType.Id+"/"+tt.name, func(t *testing.T) {
				ps, srv := newProvisioningServer(t, userType, tt.user)
				b := newTestRoleAssignmentBuilder(t, srv.URL)
				ent := accountEnt(t)

				grants, annos, err := b.Grant(context.Background(), principalOf(userType, testUserID), ent)
				gets, puts, other := ps.requests()
				if len(other) != 0 {
					t.Errorf("unexpected requests: %v", other)
				}
				if gets != 1 {
					t.Errorf("got %d GETs, want 1", gets)
				}
				assertPuts(t, puts, tt.wantPuts...)

				if tt.wantDeclined != "" {
					reason, declined := grant.IsErrGrantCancelled(err)
					if !declined || !strings.Contains(reason, tt.wantDeclined) {
						t.Fatalf("error = %v, want a declined grant containing %q", err, tt.wantDeclined)
					}
					if status.Code(err) != codes.FailedPrecondition {
						t.Errorf("code = %s, want FailedPrecondition", status.Code(err))
					}
					return
				}
				if err != nil {
					t.Fatalf("grant: %v", err)
				}
				if hasAnnotation(annos, &v2.GrantAlreadyExists{}) != tt.wantAnnotated {
					t.Errorf("GrantAlreadyExists = %v, want %v", !tt.wantAnnotated, tt.wantAnnotated)
				}
				wantReplacedID := ""
				if tt.wantReplaced != "" {
					// The ID must be the one sync emits for the replaced role, or C1 can't match it.
					synced := syncedBinding(t, tt.wantReplaced, scopeTypeAccount, testAccountID)
					wantReplacedID = grant.NewGrant(synced, roleAssignmentEntitlement, &v2.ResourceId{ResourceType: userType.Id, Resource: testUserID}).GetId()
				}
				replaced := &v2.GrantReplaced{}
				if _, err := annos.Pick(replaced); err != nil {
					t.Fatal(err)
				}
				if replaced.GetReplacedGrantId() != wantReplacedID {
					t.Errorf("replaced grant = %q, want %q", replaced.GetReplacedGrantId(), wantReplacedID)
				}
				if len(grants) != 1 {
					t.Fatalf("got %d grants, want 1", len(grants))
				}
				g := grants[0]
				if g.Entitlement.Id != ent.Id || g.Principal.Id.ResourceType != userType.Id || g.Principal.Id.Resource != testUserID || g.Entitlement.Resource.Id.Resource != "10-1001" {
					t.Errorf("unexpected grant %s", g.Id)
				}
			})
		}
	}
}

func TestRoleAssignmentGrantRejectsWithoutHTTP(t *testing.T) {
	ps, srv := newProvisioningServer(t, resourceTypeUser, testUser(scopeTypeAccount))
	b := newTestRoleAssignmentBuilder(t, srv.URL)
	ent := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))

	notAUser := principalOf(resourceTypeRole, testUserID)
	if _, _, err := b.Grant(context.Background(), notAUser, ent); status.Code(err) != codes.InvalidArgument {
		t.Errorf("non-user grant error = %v, want InvalidArgument", err)
	}
	bad := bindingEntitlement(t, jitBinding(t, "10-9", resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))
	if _, _, err := b.Grant(context.Background(), userPrincipal(testUserID), bad); status.Code(err) != codes.InvalidArgument {
		t.Errorf("mismatched binding grant error = %v, want InvalidArgument", err)
	}
	if _, err := b.Revoke(context.Background(), &v2.Grant{Entitlement: ent, Principal: notAUser}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("non-user revoke error = %v, want InvalidArgument", err)
	}

	if gets, puts, other := ps.requests(); gets+len(puts)+len(other) != 0 {
		t.Errorf("expected no HTTP calls, got gets=%d puts=%v other=%v", gets, puts, other)
	}
}

func TestRoleAssignmentRevoke(t *testing.T) {
	tests := []struct {
		name          string
		user          map[string]any
		getStatus     int
		roles         []map[string]any
		wantLookup    bool
		wantCode      codes.Code
		wantAnnotated bool
		wantPuts      []string
	}{
		{
			name:     "removes only the binding's entry",
			user:     testUser(scopeTypeAccount, scopeRoleJSON("1002", testRoleID), scopeRoleJSON(testAccountID, testRoleID), scopeRoleJSON("1003", "12")),
			wantPuts: []string{`{"data":{"scope":"account","scopeRoles":[{"id":"1002","roleId":"10"},{"id":"1003","roleId":"12"}]}}`},
		},
		{
			name:          "not held",
			user:          testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testOtherRole)),
			wantAnnotated: true,
		},
		{
			name: "last role moves the user to the predefined Viewer role on the same scope",
			user: testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID)),
			roles: []map[string]any{
				roleJSON("97", "Viewer", false), roleJSON("98", "Viewer Plus", true), roleJSON(testViewerID, "Viewer", true),
			},
			wantLookup: true,
			wantPuts:   []string{`{"data":{"scope":"account","scopeRoles":[{"id":"1001","roleId":"99"}]}}`},
		},
		{
			name:       "last role is Viewer",
			user:       testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID)),
			roles:      []map[string]any{roleJSON(testRoleID, "Viewer", true)},
			wantLookup: true,
			wantCode:   codes.FailedPrecondition,
		},
		{
			name:       "last role and no predefined Viewer role",
			user:       testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID)),
			roles:      []map[string]any{roleJSON("97", "Viewer", false)},
			wantLookup: true,
			wantCode:   codes.FailedPrecondition,
		},
		{
			name:       "last role and the role lookup fails",
			user:       testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID)),
			wantLookup: true,
			wantCode:   codes.PermissionDenied,
		},
		{
			name:     "refuses when another entry has no role ID",
			user:     testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID), scopeRoleWithoutID("1002")),
			wantCode: codes.FailedPrecondition,
		},
		{
			name:          "not held next to an entry without a role ID",
			user:          testUser(scopeTypeAccount, scopeRoleWithoutID("1002")),
			wantAnnotated: true,
		},
		{
			name:     "refuses when the user has no scope",
			user:     testUser("", scopeRoleJSON(testAccountID, testRoleID), scopeRoleJSON("1002", testRoleID)),
			wantCode: codes.FailedPrecondition,
		},
		{
			name:     "sends the user's own scope",
			user:     testUser(scopeTypeSite, scopeRoleJSON(testAccountID, testRoleID), scopeRoleJSON("1002", testRoleID)),
			wantPuts: []string{`{"data":{"scope":"site","scopeRoles":[{"id":"1002","roleId":"10"}]}}`},
		},
		{
			name:      "user not found is an error",
			user:      testUser(scopeTypeAccount),
			getStatus: http.StatusNotFound,
			wantCode:  codes.NotFound,
		},
	}

	for _, userType := range userTypes {
		for _, tt := range tests {
			t.Run(userType.Id+"/"+tt.name, func(t *testing.T) {
				ps, srv := newProvisioningServer(t, userType, tt.user)
				if tt.getStatus != 0 {
					ps.getStatus = tt.getStatus
				}
				ps.roles = tt.roles
				b := newTestRoleAssignmentBuilder(t, srv.URL)
				ent := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))

				annos, err := b.Revoke(context.Background(), &v2.Grant{Entitlement: ent, Principal: principalOf(userType, testUserID)})
				_, puts, other := ps.requests()
				if len(other) != 0 {
					t.Errorf("unexpected requests: %v", other)
				}
				assertPuts(t, puts, tt.wantPuts...)
				var wantQueries []string
				if tt.wantLookup {
					wantQueries = []string{"Viewer/true"}
				}
				if !slices.Equal(ps.roleQueries, wantQueries) {
					t.Errorf("role lookups = %v, want %v", ps.roleQueries, wantQueries)
				}

				if tt.wantCode != codes.OK {
					if status.Code(err) != tt.wantCode {
						t.Fatalf("error = %v, want %s", err, tt.wantCode)
					}
					assertOnePrefix(t, err)
					if hasAnnotation(annos, &v2.GrantAlreadyRevoked{}) {
						t.Error("an error must not be reported as GrantAlreadyRevoked")
					}
					return
				}
				if err != nil {
					t.Fatalf("revoke: %v", err)
				}
				if hasAnnotation(annos, &v2.GrantAlreadyRevoked{}) != tt.wantAnnotated {
					t.Errorf("GrantAlreadyRevoked = %v, want %v", !tt.wantAnnotated, tt.wantAnnotated)
				}
			})
		}
	}
}

// A failed update must never be reported as a successful Grant or Revoke.
func TestRoleAssignmentUpdateFails(t *testing.T) {
	ctx := context.Background()
	statuses := map[int]codes.Code{
		http.StatusBadRequest:         codes.InvalidArgument,
		http.StatusForbidden:          codes.PermissionDenied,
		http.StatusNotFound:           codes.NotFound,
		http.StatusConflict:           codes.Unavailable,
		http.StatusServiceUnavailable: codes.Unavailable,
	}

	for _, userType := range userTypes {
		for httpStatus, wantCode := range statuses {
			t.Run(userType.Id+"/"+strconv.Itoa(httpStatus), func(t *testing.T) {
				ps, srv := newProvisioningServer(t, userType, testUser(scopeTypeAccount, scopeRoleJSON("1002", testRoleID), scopeRoleJSON("1003", testRoleID)))
				ps.putStatus = httpStatus
				b := newTestRoleAssignmentBuilder(t, srv.URL)
				principal := principalOf(userType, testUserID)

				grants, annos, err := b.Grant(ctx, principal, bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID)))
				if status.Code(err) != wantCode || len(grants) != 0 || len(annos) != 0 {
					t.Errorf("grant = %v, %v, %v; want only a %s error", grants, annos, err, wantCode)
				} else {
					assertOnePrefix(t, err)
				}
				annos, err = b.Revoke(ctx, &v2.Grant{Entitlement: bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, "1002")), Principal: principal})
				if status.Code(err) != wantCode || len(annos) != 0 {
					t.Errorf("revoke = %v, %v; want only a %s error", annos, err, wantCode)
				} else {
					assertOnePrefix(t, err)
				}
				if _, puts, _ := ps.requests(); len(puts) != 2 {
					t.Errorf("got %d PUTs, want 2", len(puts))
				}
			})
		}
	}
}

func TestRoleAssignmentSyncErrorHasOnePrefix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	b := newTestRoleAssignmentBuilder(t, srv.URL)

	account := &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: testAccountID}
	binding := syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID)

	// The first page only sets up the pagination state; the second one calls the API.
	store := newTestSessionStore()
	_, page, err := b.List(context.Background(), account, rs.SyncOpAttrs{Session: store})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = b.List(context.Background(), account, rs.SyncOpAttrs{Session: store, PageToken: pagination.Token{Token: page.NextPageToken}})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("list error = %v, want PermissionDenied", err)
	}
	assertOnePrefix(t, err)

	_, page, err = b.Grants(context.Background(), binding, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = b.Grants(context.Background(), binding, rs.SyncOpAttrs{PageToken: pagination.Token{Token: page.NextPageToken}})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("grants error = %v, want PermissionDenied", err)
	}
	assertOnePrefix(t, err)
}

// A grant that replaces the user's only role must stay revocable.
func TestRoleAssignmentRevokeAfterReplacingOnlyRole(t *testing.T) {
	ctx := context.Background()
	ps, srv := newProvisioningServer(t, resourceTypeUser, testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testOtherRole)))
	ps.roles = []map[string]any{roleJSON(testViewerID, "Viewer", true)}
	b := newTestRoleAssignmentBuilder(t, srv.URL)
	ent := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))

	if _, _, err := b.Grant(ctx, userPrincipal(testUserID), ent); err != nil {
		t.Fatalf("grant: %v", err)
	}
	ps.mu.Lock()
	ps.user = testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID))
	ps.mu.Unlock()

	annos, err := b.Revoke(ctx, &v2.Grant{Entitlement: ent, Principal: userPrincipal(testUserID)})
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if hasAnnotation(annos, &v2.GrantAlreadyRevoked{}) {
		t.Error("a revoke that changed the role must not report GrantAlreadyRevoked")
	}
	_, puts, _ := ps.requests()
	assertPuts(t, puts,
		`{"data":{"scope":"account","scopeRoles":[{"id":"1001","roleId":"10"}]}}`,
		`{"data":{"scope":"account","scopeRoles":[{"id":"1001","roleId":"99"}]}}`)
}

// A user without roles is an incomplete response: acting on it could erase roles or hide a role still held.
func TestRoleAssignmentRefusesUserWithoutRoles(t *testing.T) {
	ctx := context.Background()
	missing := testUser(scopeTypeAccount)
	delete(missing, "scopeRoles")

	for _, userType := range userTypes {
		for name, user := range map[string]map[string]any{
			"missing list":       missing,
			"empty account list": testUser(scopeTypeAccount),
			"empty site list":    testUser(scopeTypeSite),
		} {
			t.Run(userType.Id+"/"+name, func(t *testing.T) {
				ps, srv := newProvisioningServer(t, userType, user)
				b := newTestRoleAssignmentBuilder(t, srv.URL)
				principal := principalOf(userType, testUserID)
				ent := bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID))

				grants, annos, err := b.Grant(ctx, principal, ent)
				if status.Code(err) != codes.FailedPrecondition || len(grants) != 0 || len(annos) != 0 {
					t.Fatalf("grant = %v, %v, %v; want only a FailedPrecondition error", grants, annos, err)
				}
				assertOnePrefix(t, err)

				annos, err = b.Revoke(ctx, &v2.Grant{Entitlement: ent, Principal: principal})
				if status.Code(err) != codes.FailedPrecondition || len(annos) != 0 {
					t.Fatalf("revoke = %v, %v; want only a FailedPrecondition error", annos, err)
				}
				assertOnePrefix(t, err)

				if _, puts, _ := ps.requests(); len(puts) != 0 {
					t.Errorf("unexpected PUTs %v", puts)
				}
			})
		}
	}
}

func TestRoleAssignmentRevokeTwice(t *testing.T) {
	ps, srv := newProvisioningServer(t, resourceTypeUser, testUser(scopeTypeAccount, scopeRoleJSON(testAccountID, testRoleID), scopeRoleJSON("1002", testRoleID)))
	b := newTestRoleAssignmentBuilder(t, srv.URL)
	g := &v2.Grant{Entitlement: bindingEntitlement(t, syncedBinding(t, testRoleID, scopeTypeAccount, testAccountID)), Principal: userPrincipal(testUserID)}

	if _, err := b.Revoke(context.Background(), g); err != nil {
		t.Fatalf("first revoke: %v", err)
	}
	// The second GET must not be served from the uhttp cache.
	ps.mu.Lock()
	ps.user = testUser(scopeTypeAccount, scopeRoleJSON("1002", testRoleID))
	ps.mu.Unlock()

	annos, err := b.Revoke(context.Background(), g)
	if err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if !hasAnnotation(annos, &v2.GrantAlreadyRevoked{}) {
		t.Error("second revoke must return GrantAlreadyRevoked")
	}
	gets, puts, _ := ps.requests()
	if gets != 2 || len(puts) != 1 {
		t.Errorf("gets=%d puts=%d, want 2 and 1", gets, len(puts))
	}
}

func TestRoleAssignmentProvisioningWiring(t *testing.T) {
	ctx := context.Background()
	ent := bindingEntitlement(t, jitBinding(t, roleAssignmentID(testRoleID, testAccountID), resourceTypeRole.Id, testRoleID, scopeTypeAccount, testAccountID))

	for _, useRBAC := range []bool{true, false} {
		ps, srv := newProvisioningServer(t, resourceTypeUser, testUser(scopeTypeAccount, scopeRoleJSON("1002", testRoleID)))
		c, err := New(ctx, srv.URL, "test-token", useRBAC, nil)
		if err != nil {
			t.Fatal(err)
		}
		server, err := connectorbuilder.NewConnector(ctx, c)
		if err != nil {
			t.Fatal(err)
		}

		_, err = server.Grant(ctx, &v2.GrantManagerServiceGrantRequest{Entitlement: ent, Principal: userPrincipal(testUserID)})
		_, puts, _ := ps.requests()
		if useRBAC {
			if err != nil {
				t.Fatalf("grant with use-rbac on: %v", err)
			}
			assertPuts(t, puts, `{"data":{"scope":"account","scopeRoles":[{"id":"1002","roleId":"10"},{"id":"1001","roleId":"10"}]}}`)
			continue
		}
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("grant with use-rbac off: error = %v, want Unimplemented", err)
		}
		if len(puts) != 0 {
			t.Errorf("use-rbac off must not write, got %v", puts)
		}
	}
}

func hasAnnotation(annos annotations.Annotations, msg proto.Message) bool {
	return annos.Contains(msg)
}

// The SDK caches every HTTP 200, so a failed or empty answer must not be reused by the next lookup.
func TestFallbackRoleLookupRecoversAfterBadAnswer(t *testing.T) {
	for name, firstBody := range map[string]string{
		"error in a 200 body": `{"errors":[{"code":5030010,"title":"Unavailable"}]}`,
		"empty list":          `{"data":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.Header().Set("Content-Type", "application/json")
				if requests == 1 {
					_, _ = w.Write([]byte(firstBody))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{roleJSON(testViewerID, fallbackRoleName, true)}})
			}))
			t.Cleanup(srv.Close)

			client := newTestRoleAssignmentBuilder(t, srv.URL).client
			if role, _ := client.FindPredefinedRole(context.Background(), fallbackRoleName); role != nil {
				t.Fatalf("first lookup found %+v, want none", *role)
			}
			role, err := client.FindPredefinedRole(context.Background(), fallbackRoleName)
			if err != nil || role == nil || role.ID != testViewerID {
				t.Fatalf("second lookup = %+v, %v; want role %s", role, err, testViewerID)
			}
		})
	}
}
