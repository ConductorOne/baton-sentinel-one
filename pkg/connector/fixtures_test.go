package connector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Fixture tenant: two accounts, one site per account, one predefined role (r1) and
// custom roles (r2, r3) that only appear in principals' scopeRoles; r3 has no roleName.
const fixturePageSize = 1

type fixtureScopeRole struct {
	ID          string `json:"id"`
	RoleID      string `json:"roleId"`
	RoleName    string `json:"roleName"`
	AccountName string `json:"accountName"`
	SiteName    string `json:"siteName,omitempty"`
}

type fixturePrincipal struct {
	ID         string             `json:"id"`
	Email      string             `json:"email,omitempty"`
	FullName   string             `json:"fullName,omitempty"`
	Name       string             `json:"name,omitempty"`
	Scope      string             `json:"scope"`
	ScopeRoles []fixtureScopeRole `json:"scopeRoles"`
}

var (
	rbacFixtureAccounts = []map[string]any{
		{"id": "1001", "name": "Acc One", "accountType": "Paid"},
		{"id": "1002", "name": "Acc Two", "accountType": "Paid"},
	}
	rbacFixtureSites = []map[string]any{
		{"id": "2001", "name": "Site One", "accountId": "1001", "siteType": "Paid"},
		{"id": "2002", "name": "Site Two", "accountId": "1002", "siteType": "Paid"},
	}
	rbacFixtureSiteAccount = map[string]string{"2001": "1001", "2002": "1002"}
	rbacFixtureRoles       = []map[string]any{
		{"id": "r1", "name": "Admin"},
	}
	rbacFixtureUsers = []fixturePrincipal{
		{ID: "u1", Email: "u1@example.com", FullName: "User One", Scope: "account", ScopeRoles: []fixtureScopeRole{
			{ID: "1001", RoleID: "r1", RoleName: "Admin", AccountName: "Acc One"},
		}},
		{ID: "u2", Email: "u2@example.com", FullName: "User Two", Scope: "site", ScopeRoles: []fixtureScopeRole{
			{ID: "2001", RoleID: "r2", RoleName: "Custom", AccountName: "Acc One", SiteName: "Site One"},
		}},
		{ID: "u3", Email: "u3@example.com", FullName: "User Three", Scope: "account", ScopeRoles: []fixtureScopeRole{
			{ID: "1001", RoleID: "r2", RoleName: "Custom", AccountName: "Acc One"},
			{ID: "2002", RoleID: "r1", RoleName: "Admin", AccountName: "Acc Two", SiteName: "Site Two"},
		}},
		// Scope role without roleName: legacy mode must keep the scope ID as the role ID.
		{ID: "u4", Email: "u4@example.com", FullName: "User Four", Scope: "account", ScopeRoles: []fixtureScopeRole{
			{ID: "1002", RoleID: "r3", AccountName: "Acc Two"},
		}},
	}
	rbacFixtureServiceUsers = []fixturePrincipal{
		{ID: "su1", Name: "Service One", Scope: "account", ScopeRoles: []fixtureScopeRole{
			{ID: "1002", RoleID: "r1", RoleName: "Admin", AccountName: "Acc Two"},
		}},
	}
)

// principalMatches mimics the API filters. A siteIds filter also returns account-level
// principals of the site's account, so tests catch account-to-site leakage.
func principalMatches(p fixturePrincipal, q map[string]string) bool {
	if v := q["roleIds"]; v != "" {
		found := false
		for _, sr := range p.ScopeRoles {
			if sr.RoleID == v {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v := q["accountIds"]; v != "" {
		found := false
		for _, sr := range p.ScopeRoles {
			if sr.ID == v || rbacFixtureSiteAccount[sr.ID] == v {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v := q["siteIds"]; v != "" {
		found := false
		for _, sr := range p.ScopeRoles {
			if sr.ID == v || sr.ID == rbacFixtureSiteAccount[v] {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func paginateRBACFixture[T any](items []T, cursorParam string) ([]T, string) {
	start := 0
	if cursorParam != "" {
		start, _ = strconv.Atoi(cursorParam)
	}
	end := start + fixturePageSize
	if end >= len(items) {
		return items[start:], ""
	}
	return items[start:end], strconv.Itoa(end)
}

func newRBACFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := map[string]string{}
		for k := range r.URL.Query() {
			q[k] = r.URL.Query().Get(k)
		}
		path := strings.TrimPrefix(r.URL.Path, "/web/api/v2.1/")

		var data any
		var next string
		switch path {
		case "accounts":
			data, next = paginateRBACFixture(rbacFixtureAccounts, q["cursor"])
		case "sites":
			var sites []map[string]any
			for _, s := range rbacFixtureSites {
				if q["accountIds"] == "" || s["accountId"] == q["accountIds"] {
					sites = append(sites, s)
				}
			}
			var page []map[string]any
			page, next = paginateRBACFixture(sites, q["cursor"])
			data = map[string]any{"sites": page}
		case "rbac/roles":
			data, next = paginateRBACFixture(rbacFixtureRoles, q["cursor"])
		case "users", "service-users":
			src := rbacFixtureUsers
			if path == "service-users" {
				src = rbacFixtureServiceUsers
			}
			var matched []fixturePrincipal
			for _, p := range src {
				if principalMatches(p, q) {
					matched = append(matched, p)
				}
			}
			data, next = paginateRBACFixture(matched, q["cursor"])
		default:
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data":       data,
			"pagination": map[string]any{"nextCursor": next},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

type syncOutput struct {
	ResourceTypes []string `json:"resource_types"`
	Resources     []string `json:"resources"`
	Entitlements  []string `json:"entitlements"`
	Grants        []string `json:"grants"`
}

func canonicalJSON(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := protojson.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("remarshal: %v", err)
	}
	return string(out)
}

// runSync drives the syncers the way the SDK does: every type is listed without a parent,
// then child types are listed under each resource that declares them.
func runSync(t *testing.T, ctx context.Context, syncers []connectorbuilder.ResourceSyncerV2) syncOutput {
	t.Helper()
	byType := map[string]connectorbuilder.ResourceSyncerV2{}
	var out syncOutput
	store := newTestSessionStore()
	for _, s := range syncers {
		rt := s.ResourceType(ctx)
		byType[rt.Id] = s
		out.ResourceTypes = append(out.ResourceTypes, canonicalJSON(t, rt))
	}

	var all []*v2.Resource
	listAll := func(s connectorbuilder.ResourceSyncerV2, parent *v2.ResourceId) []*v2.Resource {
		var rv []*v2.Resource
		token := ""
		for i := 0; ; i++ {
			if i > 100 {
				t.Fatalf("list pagination did not terminate for %s", s.ResourceType(ctx).Id)
			}
			res, results, err := s.List(ctx, parent, rs.SyncOpAttrs{Session: store, PageToken: pagination.Token{Token: token}})
			if err != nil {
				t.Fatalf("list %s: %v", s.ResourceType(ctx).Id, err)
			}
			rv = append(rv, res...)
			next := results.NextPageToken
			if next == "" {
				return rv
			}
			token = next
		}
	}

	var queue []*v2.Resource
	for _, s := range syncers {
		queue = append(queue, listAll(s, nil)...)
	}
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		all = append(all, r)
		annos := annotations.Annotations(r.Annotations)
		for _, a := range annos {
			child := &v2.ChildResourceType{}
			if a.MessageIs(child) {
				if err := a.UnmarshalTo(child); err != nil {
					t.Fatalf("child annotation: %v", err)
				}
				s, ok := byType[child.ResourceTypeId]
				if !ok {
					t.Fatalf("no syncer for child type %s", child.ResourceTypeId)
				}
				queue = append(queue, listAll(s, r.Id)...)
			}
		}
	}

	for _, r := range all {
		out.Resources = append(out.Resources, canonicalJSON(t, r))
		s := byType[r.Id.ResourceType]
		rtAnnos := annotations.Annotations(s.ResourceType(ctx).Annotations)
		if rtAnnos.Contains(&v2.SkipEntitlementsAndGrants{}) {
			continue
		}

		token := ""
		for i := 0; ; i++ {
			if i > 100 {
				t.Fatalf("entitlements pagination did not terminate")
			}
			if rtAnnos.Contains(&v2.SkipEntitlements{}) {
				break
			}
			ents, results, err := s.Entitlements(ctx, r, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
			if err != nil {
				t.Fatalf("entitlements %s: %v", r.Id.Resource, err)
			}
			for _, e := range ents {
				out.Entitlements = append(out.Entitlements, canonicalJSON(t, e))
			}
			next := results.NextPageToken
			if next == "" {
				break
			}
			token = next
		}

		token = ""
		for i := 0; ; i++ {
			if i > 100 {
				t.Fatalf("grants pagination did not terminate")
			}
			grants, results, err := s.Grants(ctx, r, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
			if err != nil {
				t.Fatalf("grants %s: %v", r.Id.Resource, err)
			}
			for _, g := range grants {
				out.Grants = append(out.Grants, canonicalJSON(t, g))
			}
			next := results.NextPageToken
			if next == "" {
				break
			}
			token = next
		}
	}

	// Static entitlements are templates that the SDK copies to every resource of the type.
	for _, s := range syncers {
		static, ok := s.(connectorbuilder.StaticEntitlementSyncerV2)
		if !ok {
			continue
		}
		templates, _, err := static.StaticEntitlements(ctx, rs.SyncOpAttrs{})
		if err != nil {
			t.Fatalf("static entitlements %s: %v", s.ResourceType(ctx).Id, err)
		}
		for _, r := range all {
			if r.Id.ResourceType != s.ResourceType(ctx).Id {
				continue
			}
			for _, tmpl := range templates {
				e := proto.Clone(tmpl).(*v2.Entitlement)
				e.Resource = r
				e.Id = ent.NewEntitlementID(r, tmpl.Slug)
				if e.DisplayName == "" {
					e.DisplayName = r.DisplayName
				}
				if e.Description == "" {
					e.Description = r.Description
				}
				out.Entitlements = append(out.Entitlements, canonicalJSON(t, e))
			}
		}
	}

	// Duplicates are kept so repeated resources show up in the golden output.
	for _, l := range []*[]string{&out.ResourceTypes, &out.Resources, &out.Entitlements, &out.Grants} {
		sort.Strings(*l)
	}
	return out
}
