package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var update = flag.Bool("update", false, "rewrite testdata/sync_golden.json")

const (
	goldenFile      = "testdata/sync_golden.json"
	goldenSyncID    = "golden-sync"
	maxPagesPerCall = 50
)

type fixtureRole struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	RoleID   string `json:"roleId,omitempty"`
	RoleName string `json:"roleName,omitempty"`
}

type fixtureUser struct {
	ID         string        `json:"id"`
	FullName   string        `json:"fullName,omitempty"`
	Name       string        `json:"name,omitempty"`
	Email      string        `json:"email,omitempty"`
	Scope      string        `json:"scope"`
	ScopeRoles []fixtureRole `json:"scopeRoles"`
	accountID  string
	siteID     string
}

type fixtureSite struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	AccountID string `json:"accountId"`
}

var (
	fixtureAccounts = []map[string]any{
		{"id": "a1", "name": "Account One", "accountType": "Paid"},
		{"id": "a2", "name": "Account Two", "accountType": "Trial"},
	}
	fixtureSites = []fixtureSite{
		{ID: "s1", Name: "Site One", AccountID: "a1"},
		{ID: "s2", Name: "Site Two", AccountID: "a1"},
		{ID: "s3", Name: "Site Three", AccountID: "a2"},
	}
	fixturePredefinedRoles = []fixtureRole{
		{ID: "r-admin", Name: "Admin"},
		{ID: "r-viewer", Name: "Viewer"},
	}
	scopeAdmin  = fixtureRole{RoleID: "r-admin", RoleName: "Admin"}
	scopeViewer = fixtureRole{RoleID: "r-viewer", RoleName: "Viewer"}
	scopeCustom = fixtureRole{RoleID: "r-custom", RoleName: "Custom SOC"}

	fixtureUsers = []fixtureUser{
		{ID: "u1", FullName: "Ada Lovelace", Email: "ada@example.com", Scope: "account", accountID: "a1", ScopeRoles: []fixtureRole{scopeAdmin}},
		{ID: "u2", FullName: "Grace Hopper", Email: "grace@example.com", Scope: "site", accountID: "a1", siteID: "s1", ScopeRoles: []fixtureRole{scopeCustom}},
		{ID: "u3", FullName: "Linus", Email: "linus@example.com", Scope: "tenant", ScopeRoles: []fixtureRole{scopeAdmin, scopeCustom}},
	}
	fixtureServiceUsers = []fixtureUser{
		{ID: "su1", Name: "CI Bot", Scope: "account", accountID: "a2", ScopeRoles: []fixtureRole{scopeViewer}},
		{ID: "su2", Name: "SIEM Export", Scope: "site", accountID: "a1", siteID: "s2", ScopeRoles: []fixtureRole{scopeCustom, scopeAdmin}},
	}
)

func userMatches(u fixtureUser, q map[string]string) bool {
	if v, ok := q[accountsFilter]; ok && u.accountID != v {
		return false
	}
	if v, ok := q[sitesFilter]; ok && u.siteID != v {
		return false
	}
	if v, ok := q[rolesFilter]; ok && !slices.ContainsFunc(u.ScopeRoles, func(r fixtureRole) bool { return r.RoleID == v }) {
		return false
	}
	return true
}

// paginate splits every list into two pages through a fixed cursor, regardless of the requested limit.
func paginate[T any](items []T, cur string) ([]T, string) {
	if len(items) < 2 {
		if cur != "" {
			return []T{}, ""
		}
		return items, ""
	}
	half := (len(items) + 1) / 2
	if cur == "" {
		return items[:half], "c2"
	}
	return items[half:], ""
}

func newFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	allowed := map[string]bool{cursor: true, limitKey: true, "skipCount": true, accountsFilter: true, sitesFilter: true, rolesFilter: true}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := map[string]string{}
		for k, v := range r.URL.Query() {
			if !allowed[k] || len(v) != 1 {
				http.Error(w, "unexpected query param "+k, http.StatusBadRequest)
				return
			}
			q[k] = v[0]
		}
		cur := q[cursor]
		if cur != "" && cur != "c2" {
			http.Error(w, "unexpected cursor "+cur, http.StatusBadRequest)
			return
		}

		var data any
		var next string
		switch strings.TrimPrefix(r.URL.Path, "/web/api/v2.1/") {
		case "accounts":
			data, next = paginate(fixtureAccounts, cur)
		case "sites":
			var sites []fixtureSite
			for _, s := range fixtureSites {
				if v, ok := q[accountsFilter]; ok && s.AccountID != v {
					continue
				}
				sites = append(sites, s)
			}
			page, n := paginate(sites, cur)
			data, next = map[string]any{"sites": page}, n
		case "users":
			data, next = paginate(slices.DeleteFunc(slices.Clone(fixtureUsers), func(u fixtureUser) bool { return !userMatches(u, q) }), cur)
		case "service-users":
			data, next = paginate(slices.DeleteFunc(slices.Clone(fixtureServiceUsers), func(u fixtureUser) bool { return !userMatches(u, q) }), cur)
		case "rbac/roles":
			data, next = paginate(fixturePredefinedRoles, cur)
		default:
			http.NotFound(w, r)
			return
		}

		body := map[string]any{"data": data, "pagination": map[string]any{"nextCursor": next}}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Errorf("encoding fixture response: %v", err)
		}
	}))
}

type transcriptEntry struct {
	Call             string            `json:"call"`
	ResourceTypeID   string            `json:"resource_type_id,omitempty"`
	Parent           string            `json:"parent,omitempty"`
	ResourceID       string            `json:"resource_id,omitempty"`
	RequestPageToken string            `json:"request_page_token"`
	NextPageToken    string            `json:"next_page_token"`
	Annotations      []json.RawMessage `json:"annotations"`
	Items            []json.RawMessage `json:"items"`
}

type goldenHarness struct {
	t       *testing.T
	ctx     context.Context
	srv     types.ConnectorServer
	byKey   map[string]*v2.Resource
	ordered []*v2.Resource
}

func newGoldenHarness(t *testing.T) *goldenHarness {
	t.Helper()
	t.Setenv("BATON_DISABLE_HTTP_CACHE", "true")
	ctx := t.Context()

	fixture := newFixtureServer(t)
	t.Cleanup(fixture.Close)

	s1, err := New(ctx, fixture.URL, "token", false, nil)
	if err != nil {
		t.Fatalf("creating connector: %v", err)
	}
	// Any session store access fails against the no-op store, which proves the syncers do not use it.
	srv, err := connectorbuilder.NewConnector(ctx, s1, connectorbuilder.WithSessionStore(&session.NoOpSessionStore{}))
	if err != nil {
		t.Fatalf("building connector server: %v", err)
	}
	return &goldenHarness{t: t, ctx: ctx, srv: srv, byKey: map[string]*v2.Resource{}}
}

func marshalItems[T proto.Message](t *testing.T, items []T) []json.RawMessage {
	t.Helper()
	out := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(item)
		if err != nil {
			t.Fatalf("marshalling item: %v", err)
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("re-decoding item: %v", err)
		}
		// Re-encoding through encoding/json gives sorted keys and stable whitespace.
		stable, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("re-encoding item: %v", err)
		}
		out = append(out, stable)
	}
	return out
}

func resourceKey(id *v2.ResourceId) string {
	if id == nil {
		return ""
	}
	return id.GetResourceType() + "/" + id.GetResource()
}

func (h *goldenHarness) listResources(typeID string, parent *v2.ResourceId, token string) transcriptEntry {
	resp, err := h.srv.ListResources(h.ctx, v2.ResourcesServiceListResourcesRequest_builder{
		ResourceTypeId:   typeID,
		ParentResourceId: parent,
		PageToken:        token,
		ActiveSyncId:     goldenSyncID,
	}.Build())
	if err != nil {
		h.t.Fatalf("ListResources(%s, %s, %q): %v", typeID, resourceKey(parent), token, err)
	}
	for _, r := range resp.GetList() {
		if k := resourceKey(r.GetId()); h.byKey[k] == nil {
			h.byKey[k] = r
			h.ordered = append(h.ordered, r)
		}
	}
	return transcriptEntry{
		Call:             "ListResources",
		ResourceTypeID:   typeID,
		Parent:           resourceKey(parent),
		RequestPageToken: token,
		NextPageToken:    resp.GetNextPageToken(),
		Annotations:      marshalItems(h.t, resp.GetAnnotations()),
		Items:            marshalItems(h.t, resp.GetList()),
	}
}

func (h *goldenHarness) listEntitlements(r *v2.Resource, token string) transcriptEntry {
	resp, err := h.srv.ListEntitlements(h.ctx, v2.EntitlementsServiceListEntitlementsRequest_builder{
		Resource:     r,
		PageToken:    token,
		ActiveSyncId: goldenSyncID,
	}.Build())
	if err != nil {
		h.t.Fatalf("ListEntitlements(%s, %q): %v", resourceKey(r.GetId()), token, err)
	}
	// Role entitlements come from map iteration, so only their order within one response is normalised.
	ents := slices.Clone(resp.GetList())
	slices.SortStableFunc(ents, func(a, b *v2.Entitlement) int { return strings.Compare(a.GetId(), b.GetId()) })
	return transcriptEntry{
		Call:             "ListEntitlements",
		ResourceTypeID:   r.GetId().GetResourceType(),
		ResourceID:       resourceKey(r.GetId()),
		RequestPageToken: token,
		NextPageToken:    resp.GetNextPageToken(),
		Annotations:      marshalItems(h.t, resp.GetAnnotations()),
		Items:            marshalItems(h.t, ents),
	}
}

func (h *goldenHarness) listGrants(r *v2.Resource, token string) transcriptEntry {
	resp, err := h.srv.ListGrants(h.ctx, v2.GrantsServiceListGrantsRequest_builder{
		Resource:     r,
		PageToken:    token,
		ActiveSyncId: goldenSyncID,
	}.Build())
	if err != nil {
		h.t.Fatalf("ListGrants(%s, %q): %v", resourceKey(r.GetId()), token, err)
	}
	return transcriptEntry{
		Call:             "ListGrants",
		ResourceTypeID:   r.GetId().GetResourceType(),
		ResourceID:       resourceKey(r.GetId()),
		RequestPageToken: token,
		NextPageToken:    resp.GetNextPageToken(),
		Annotations:      marshalItems(h.t, resp.GetAnnotations()),
		Items:            marshalItems(h.t, resp.GetList()),
	}
}

func (h *goldenHarness) pageAll(call func(token string) transcriptEntry) []transcriptEntry {
	var entries []transcriptEntry
	token := ""
	for range maxPagesPerCall {
		e := call(token)
		entries = append(entries, e)
		if e.NextPageToken == "" {
			return entries
		}
		token = e.NextPageToken
	}
	h.t.Fatalf("pagination did not terminate after %d pages", maxPagesPerCall)
	return nil
}

func childResourceTypes(r *v2.Resource) []string {
	var out []string
	for _, a := range r.GetAnnotations() {
		ct := &v2.ChildResourceType{}
		if a.MessageIs(ct) {
			if err := a.UnmarshalTo(ct); err == nil {
				out = append(out, ct.GetResourceTypeId())
			}
		}
	}
	return out
}

// runSync walks the connector the same way the SDK syncer does and records every call.
func (h *goldenHarness) runSync() []transcriptEntry {
	rtResp, err := h.srv.ListResourceTypes(h.ctx, v2.ResourceTypesServiceListResourceTypesRequest_builder{ActiveSyncId: goldenSyncID}.Build())
	if err != nil {
		h.t.Fatalf("ListResourceTypes: %v", err)
	}
	// The SDK builder returns resource types in map order.
	rts := slices.Clone(rtResp.GetList())
	slices.SortFunc(rts, func(a, b *v2.ResourceType) int { return strings.Compare(a.GetId(), b.GetId()) })
	entries := []transcriptEntry{{
		Call:          "ListResourceTypes",
		NextPageToken: rtResp.GetNextPageToken(),
		Annotations:   marshalItems(h.t, rtResp.GetAnnotations()),
		Items:         marshalItems(h.t, rts),
	}}

	for _, rt := range rts {
		entries = append(entries, h.pageAll(func(tok string) transcriptEntry { return h.listResources(rt.GetId(), nil, tok) })...)
	}
	for i := 0; i < len(h.ordered); i++ {
		parent := h.ordered[i]
		for _, child := range childResourceTypes(parent) {
			entries = append(entries, h.pageAll(func(tok string) transcriptEntry { return h.listResources(child, parent.GetId(), tok) })...)
		}
	}
	for _, r := range h.ordered {
		entries = append(entries, h.pageAll(func(tok string) transcriptEntry { return h.listEntitlements(r, tok) })...)
		entries = append(entries, h.pageAll(func(tok string) transcriptEntry { return h.listGrants(r, tok) })...)
	}
	return entries
}

func encodeTranscript(t *testing.T, entries []transcriptEntry) []byte {
	t.Helper()
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatalf("encoding transcript: %v", err)
	}
	return append(b, '\n')
}

func loadGolden(t *testing.T) []transcriptEntry {
	t.Helper()
	b, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatalf("reading golden file (run with -update to create it): %v", err)
	}
	var entries []transcriptEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		t.Fatalf("decoding golden file: %v", err)
	}
	return entries
}

func TestSyncGolden(t *testing.T) {
	got := encodeTranscript(t, newGoldenHarness(t).runSync())

	if *update {
		if err := os.MkdirAll(filepath.Dir(goldenFile), 0o755); err != nil {
			t.Fatalf("creating testdata dir: %v", err)
		}
		if err := os.WriteFile(goldenFile, got, 0o600); err != nil {
			t.Fatalf("writing golden file: %v", err)
		}
		return
	}

	want := encodeTranscript(t, loadGolden(t))
	if !bytes.Equal(got, want) {
		gotPath := filepath.Join(t.TempDir(), "sync_got.json")
		_ = os.WriteFile(gotPath, got, 0o600)
		t.Fatalf("sync transcript differs from %s; actual output written to %s", goldenFile, gotPath)
	}
}

// TestInFlightToken replays every mid-stream page token from the golden transcript as a single call,
// proving a sync interrupted on an older build resumes with the same output.
func TestInFlightToken(t *testing.T) {
	golden := loadGolden(t)
	h := newGoldenHarness(t)
	h.runSync()

	required := map[string]bool{"ListResources role/user": false, "ListGrants account/service_user": false, "ListGrants site/user": false}
	replayed := 0
	for i, want := range golden {
		if want.RequestPageToken == "" {
			continue
		}

		var got transcriptEntry
		switch want.Call {
		case "ListResources":
			var parent *v2.ResourceId
			if want.Parent != "" {
				parent = h.byKey[want.Parent].GetId()
			}
			got = h.listResources(want.ResourceTypeID, parent, want.RequestPageToken)
		case "ListEntitlements":
			got = h.listEntitlements(h.byKey[want.ResourceID], want.RequestPageToken)
		case "ListGrants":
			got = h.listGrants(h.byKey[want.ResourceID], want.RequestPageToken)
		default:
			t.Fatalf("entry %d: unexpected call %q with page token", i, want.Call)
		}

		if g, w := encodeTranscript(t, []transcriptEntry{got}), encodeTranscript(t, []transcriptEntry{want}); !bytes.Equal(g, w) {
			t.Errorf("entry %d (%s %s%s, token %s) differs:\n got: %s\nwant: %s", i, want.Call, want.ResourceTypeID, want.Parent, want.RequestPageToken, g, w)
		}
		replayed++

		// Role List tokens wrap the bag together with the role IDs already emitted.
		bagToken := want.RequestPageToken
		var wrapped seenPageToken
		if err := json.Unmarshal([]byte(bagToken), &wrapped); err == nil && wrapped.Bag != "" {
			bagToken = wrapped.Bag
		}
		bag := &pagination.Bag{}
		if err := bag.Unmarshal(bagToken); err == nil && bag.Current() != nil {
			required[want.Call+" "+want.ResourceTypeID+"/"+bag.ResourceTypeID()] = true
		}
	}

	if replayed == 0 {
		t.Fatal("golden transcript has no mid-stream page tokens")
	}
	for k, seen := range required {
		if !seen {
			t.Errorf("golden transcript is missing an in-flight token for %s", k)
		}
	}
}
