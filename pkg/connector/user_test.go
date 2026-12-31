package connector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

func accountInfo(t *testing.T, fields map[string]interface{}) *v2.AccountInfo {
	t.Helper()
	profile, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatal(err)
	}
	return v2.AccountInfo_builder{Profile: profile}.Build()
}

func validAccountFields() map[string]interface{} {
	return map[string]interface{}{
		accountFieldEmail:     "new@example.com",
		accountFieldFullName:  "New User",
		accountFieldScopeType: "account",
		accountFieldScopeID:   "100",
		accountFieldRoleID:    "9",
	}
}

func TestCreateAccount(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	ub := userBuilder(client)

	resp, _, _, err := ub.CreateAccount(ctx, accountInfo(t, validAccountFields()), nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	success, ok := resp.(*v2.CreateAccountResponse_SuccessResult)
	if !ok {
		t.Fatalf("got %T, want success result", resp)
	}
	r := success.GetResource()
	if r.GetId().GetResource() != "900" {
		t.Fatalf("unexpected resource %v", r)
	}
	if r.GetParentResourceId().GetResource() != "100" || r.GetParentResourceId().GetResourceType() != resourceTypeAccount.Id {
		t.Fatalf("unexpected parent %v", r.GetParentResourceId())
	}
	want := sentinelone.CreateUserRequest{
		Email: "new@example.com", FullName: "New User", Scope: "account",
		ScopeRoles: []sentinelone.ScopeRoleAssignment{{ID: "100", RoleID: "9"}},
	}
	if len(f.posts) != 1 || !reflect.DeepEqual(f.posts[0], want) {
		t.Fatalf("POST body = %+v, want %+v", f.posts, want)
	}

	// The same email again returns the existing user without a second POST.
	resp, _, _, err = ub.CreateAccount(ctx, accountInfo(t, validAccountFields()), nil)
	if err != nil {
		t.Fatalf("duplicate create: %v", err)
	}
	if _, ok := resp.(*v2.CreateAccountResponse_AlreadyExistsResult); !ok {
		t.Fatalf("got %T, want already-exists result", resp)
	}
	if len(f.posts) != 1 {
		t.Fatalf("duplicate create sent a POST")
	}
}

func TestCreateAccountEmptyCreateResponse(t *testing.T) {
	cases := map[string]struct {
		code int
		body string
	}{
		"204 no content": {http.StatusNoContent, ""},
		"200 empty data": {http.StatusOK, `{"data":{}}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, client := newTestServer(t)
			f.emailLookupMisses = 1
			f.createStatus, f.createBody = tc.code, tc.body

			resp, _, _, err := userBuilder(client).CreateAccount(context.Background(), accountInfo(t, validAccountFields()), nil)
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			success, ok := resp.(*v2.CreateAccountResponse_SuccessResult)
			if !ok {
				t.Fatalf("got %T, want success result", resp)
			}
			if got := success.GetResource().GetId().GetResource(); got != "900" {
				t.Fatalf("resource = %q, want 900", got)
			}
			if len(f.posts) != 1 {
				t.Fatalf("posts = %d, want 1", len(f.posts))
			}
		})
	}
}

// A user created between the lookup and the POST is returned as existing, whether the API answers 409 or 400.
func TestCreateAccountDuplicateAfterLookup(t *testing.T) {
	for _, code := range []int{http.StatusConflict, http.StatusBadRequest} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			f, client := newTestServer(t)
			f.users["1"] = &sentinelone.User{ID: "1", Email: "new@example.com", Scope: resourceTypeAccount.Id}
			f.emailLookupMisses = 1
			f.duplicateStatus = code

			resp, _, _, err := userBuilder(client).CreateAccount(context.Background(), accountInfo(t, validAccountFields()), nil)
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			existing, ok := resp.(*v2.CreateAccountResponse_AlreadyExistsResult)
			if !ok {
				t.Fatalf("got %T, want already-exists result", resp)
			}
			if got := existing.GetResource().GetId().GetResource(); got != "1" {
				t.Fatalf("resource = %q, want 1", got)
			}
			if len(f.posts) != 1 {
				t.Fatalf("posts = %d, want 1", len(f.posts))
			}
		})
	}
}

// A 400 that isn't about a duplicate email keeps the API's error.
func TestCreateAccountBadRequestWithoutDuplicate(t *testing.T) {
	f, client := newTestServer(t)
	f.emailLookupMisses = 2
	f.createStatus = http.StatusBadRequest
	f.createBody = `{"errors":[{"code":4000010,"detail":"invalid role","title":"Bad Request"}]}`

	_, _, _, err := userBuilder(client).CreateAccount(context.Background(), accountInfo(t, validAccountFields()), nil)
	if got := status.Code(err); got != codes.InvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (%v)", got, err)
	}
	if !strings.Contains(err.Error(), "invalid role") {
		t.Fatalf("error lost the API's message: %v", err)
	}
	if f.emailLookupMisses != 0 {
		t.Fatal("no lookup was made after the 400")
	}
}

// When the lookup after a rejected create fails too, the error keeps the lookup's retryable code and both messages.
func TestCreateAccountConflictLookupError(t *testing.T) {
	for _, code := range []int{http.StatusConflict, http.StatusBadRequest} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			f, client := newTestServer(t)
			f.users["1"] = &sentinelone.User{ID: "1", Email: "new@example.com", Scope: resourceTypeAccount.Id}
			f.emailLookupMisses = 1
			f.emailLookupErrors = 1
			f.duplicateStatus = code

			_, _, _, err := userBuilder(client).CreateAccount(context.Background(), accountInfo(t, validAccountFields()), nil)
			if err == nil {
				t.Fatal("expected error")
			}
			if got := status.Code(err); got != codes.Unavailable {
				t.Fatalf("code = %v, want Unavailable (%v)", got, err)
			}
			for _, want := range []string{"internal error", "email already exists"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error is missing %q: %v", want, err)
				}
			}
			// One prefix for each of the two errors.
			if n := strings.Count(err.Error(), "baton-sentinel-one:"); n != 2 {
				t.Fatalf("prefix count = %d, want 2: %v", n, err)
			}
		})
	}
}

func TestCreateAccountValidation(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	ub := userBuilder(client)

	cases := map[string]func(m map[string]interface{}){
		"missing email":    func(m map[string]interface{}) { delete(m, accountFieldEmail) },
		"missing name":     func(m map[string]interface{}) { delete(m, accountFieldFullName) },
		"tenant scope":     func(m map[string]interface{}) { m[accountFieldScopeType] = "tenant" },
		"non-numeric role": func(m map[string]interface{}) { m[accountFieldRoleID] = "Admin" },
		"non-numeric site": func(m map[string]interface{}) { m[accountFieldScopeID] = "../x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fields := validAccountFields()
			mutate(fields)
			_, _, _, err := ub.CreateAccount(ctx, accountInfo(t, fields), nil)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("got %v, want InvalidArgument", err)
			}
		})
	}
	if len(f.posts) != 0 {
		t.Fatalf("invalid input sent POSTs")
	}
}

func TestCreateAccountRejectsNonStringFields(t *testing.T) {
	for _, name := range []string{accountFieldEmail, accountFieldFullName, accountFieldScopeType, accountFieldScopeID, accountFieldRoleID} {
		t.Run(name, func(t *testing.T) {
			f, client := newTestServer(t)
			fields := validAccountFields()
			fields[name] = 42
			info := accountInfo(t, fields)
			// A wrongly typed email must not fall back to this address.
			info.SetEmails([]*v2.AccountInfo_Email{{Address: "other@example.com", IsPrimary: true}})

			_, _, _, err := userBuilder(client).CreateAccount(context.Background(), info, nil)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), name+" must be a string") {
				t.Fatalf("got %v, want InvalidArgument naming %s", err, name)
			}
			if len(f.posts) != 0 {
				t.Fatalf("invalid input sent POSTs")
			}
		})
	}
}

func TestCreateAccountEmailFallback(t *testing.T) {
	for name, mutate := range map[string]func(m map[string]interface{}){
		"absent": func(m map[string]interface{}) { delete(m, accountFieldEmail) },
		"null":   func(m map[string]interface{}) { m[accountFieldEmail] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			fields := validAccountFields()
			mutate(fields)
			info := accountInfo(t, fields)
			info.SetEmails([]*v2.AccountInfo_Email{{Address: "other@example.com", IsPrimary: true}})

			in, err := parseNewAccountInput(info)
			if err != nil {
				t.Fatal(err)
			}
			if in.email != "other@example.com" {
				t.Fatalf("email = %q, want the account email", in.email)
			}
		})
	}
}

func TestDeleteUser(t *testing.T) {
	ctx := context.Background()
	f, client := newTestServer(t)
	f.users["1"] = &sentinelone.User{ID: "1"}
	ub := userBuilder(client)

	if _, err := ub.Delete(ctx, &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: "1"}, nil); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !reflect.DeepEqual(f.deletes, []string{"1"}) {
		t.Fatalf("deletes = %v", f.deletes)
	}

	// 404 is not confirmed to mean "gone", so it is surfaced.
	_, err := ub.Delete(ctx, &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: "1"}, nil)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("second delete: got %v, want NotFound", err)
	}
	if n := strings.Count(err.Error(), "baton-sentinel-one:"); n != 1 {
		t.Fatalf("prefix count = %d, want 1: %v", n, err)
	}

	if _, err := ub.Delete(ctx, &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: "1/../2"}, nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad id: got %v, want InvalidArgument", err)
	}
}

func listUserIDs(t *testing.T, ub *userResourceType, parent *v2.ResourceId) []string {
	t.Helper()
	var ids []string
	token := ""
	for i := 0; i < 10; i++ {
		resources, res, err := ub.List(context.Background(), parent, rs.SyncOpAttrs{PageToken: pagination.Token{Token: token}})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		next := res.NextPageToken
		for _, r := range resources {
			if !reflect.DeepEqual(r.GetParentResourceId(), parent) && (r.GetParentResourceId() != nil || parent != nil) {
				t.Fatalf("resource %s has parent %v, want %v", r.GetId().GetResource(), r.GetParentResourceId(), parent)
			}
			ids = append(ids, r.GetId().GetResource())
		}
		if next == "" {
			break
		}
		token = next
	}
	slices.Sort(ids)
	return ids
}

func TestUserListParents(t *testing.T) {
	f, client := newTestServer(t)
	f.accounts = []string{"100", "200"}
	roles := func(scopeIDs ...string) []sentinelone.Role {
		var rv []sentinelone.Role
		for _, id := range scopeIDs {
			rv = append(rv, sentinelone.Role{ID: id, RoleID: "9"})
		}
		return rv
	}
	f.users["1"] = &sentinelone.User{ID: "1", Scope: resourceTypeAccount.Id, ScopeRoles: roles("100", "200")}
	f.users["2"] = &sentinelone.User{ID: "2", Scope: resourceTypeAccount.Id, ScopeRoles: roles("999", "200")}
	f.users["3"] = &sentinelone.User{ID: "3", Scope: resourceTypeSite.Id, ScopeRoles: roles("500")}
	f.users["4"] = &sentinelone.User{ID: "4", Scope: "tenant"}
	// Account 999 isn't in GET /accounts, so without the top level user 5 would be dropped.
	f.users["5"] = &sentinelone.User{ID: "5", Scope: resourceTypeAccount.Id, ScopeRoles: roles("999")}
	f.users["6"] = &sentinelone.User{ID: "6", Scope: resourceTypeAccount.Id}
	f.userAccounts = map[string][]string{"1": {"100", "200"}, "2": {"200"}, "3": {"100"}, "4": {"100", "200"}}
	ub := userBuilder(client)

	acct := func(id string) *v2.ResourceId {
		return &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: id}
	}
	if got := listUserIDs(t, ub, acct("100")); !reflect.DeepEqual(got, []string{"1"}) {
		t.Errorf("account 100 users = %v", got)
	}
	if got := listUserIDs(t, ub, acct("200")); !reflect.DeepEqual(got, []string{"1", "2"}) {
		t.Errorf("account 200 users = %v", got)
	}
	if got := listUserIDs(t, ub, nil); !reflect.DeepEqual(got, []string{"3", "4", "5", "6"}) {
		t.Errorf("top-level users = %v", got)
	}
}

// Without the account list, a dropped user can't be told apart, so the sync must fail instead of skipping it.
func TestTopLevelListFailsWithoutAccounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/accounts") {
			writeAPIError(w, http.StatusForbidden, 4030010, "forbidden")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}})
	}))
	t.Cleanup(srv.Close)
	client := sentinelone.NewClient(srv.Client(), srv.URL+"/", "test-token")

	if _, _, err := userBuilder(client).List(t.Context(), nil, rs.SyncOpAttrs{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("users error = %v, want PermissionDenied", err)
	}
	if _, _, err := serviceUserBuilder(client).List(t.Context(), nil, rs.SyncOpAttrs{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("service users error = %v, want PermissionDenied", err)
	}
}

func TestServiceUserListParents(t *testing.T) {
	f, client := newTestServer(t)
	f.serviceUsers = []sentinelone.ServiceUser{
		{ID: "1", Scope: resourceTypeAccount.Id, ScopeRoles: []sentinelone.Role{{ID: "100", RoleID: "9"}}},
		{ID: "2", Scope: resourceTypeSite.Id},
		{ID: "3", Scope: "tenant"},
		{ID: "4", Scope: resourceTypeAccount.Id, ScopeRoles: []sentinelone.Role{{ID: "999", RoleID: "9"}}},
	}
	f.accounts = []string{"100"}
	f.userAccounts = map[string][]string{"1": {"100"}, "2": {"100"}, "3": {"100"}}
	sb := serviceUserBuilder(client)

	list := func(parent *v2.ResourceId) []string {
		resources, _, err := sb.List(context.Background(), parent, rs.SyncOpAttrs{})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		var ids []string
		for _, r := range resources {
			ids = append(ids, r.GetId().GetResource())
		}
		return ids
	}
	if got := list(&v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: "100"}); !reflect.DeepEqual(got, []string{"1"}) {
		t.Errorf("account 100 service users = %v", got)
	}
	if got := list(nil); !reflect.DeepEqual(got, []string{"2", "3", "4"}) {
		t.Errorf("top-level service users = %v", got)
	}
}

func TestUserResourceStatus(t *testing.T) {
	inactive := false
	for name, tc := range map[string]struct {
		isActive *bool
		want     v2.Status_ResourceStatus
	}{
		"absent":   {nil, v2.Status_RESOURCE_STATUS_ENABLED},
		"inactive": {&inactive, v2.Status_RESOURCE_STATUS_DISABLED},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := userResource(&sentinelone.User{ID: "1", IsActive: tc.isActive}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.GetStatus().GetStatus(); got != tc.want {
				t.Fatalf("status = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCreateAccountExistingUser(t *testing.T) {
	acct := func(id string) *v2.ResourceId {
		return &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: id}
	}
	cases := map[string]struct {
		existing     sentinelone.User
		scopeType    string
		scopeID      string
		lookupMisses int
		wantParent   *v2.ResourceId
	}{
		"site user requested on an account": {
			existing:  sentinelone.User{Scope: resourceTypeSite.Id, ScopeRoles: []sentinelone.Role{{ID: "300", RoleID: "1"}}},
			scopeType: "account", scopeID: "100",
		},
		"tenant user requested on an account": {
			existing:  sentinelone.User{Scope: "tenant"},
			scopeType: "account", scopeID: "100",
		},
		"account user requested on a site": {
			existing:  sentinelone.User{Scope: resourceTypeAccount.Id, ScopeRoles: []sentinelone.Role{{ID: "200", RoleID: "1"}}},
			scopeType: "site", scopeID: "300",
			wantParent: acct("200"),
		},
		"account user requested on one of their accounts": {
			existing: sentinelone.User{Scope: resourceTypeAccount.Id, ScopeRoles: []sentinelone.Role{
				{ID: "200", RoleID: "1"}, {ID: "100", RoleID: "1"},
			}},
			scopeType: "account", scopeID: "100",
			wantParent: acct("100"),
		},
		"account user requested on another account": {
			existing:  sentinelone.User{Scope: resourceTypeAccount.Id, ScopeRoles: []sentinelone.Role{{ID: "200", RoleID: "1"}}},
			scopeType: "account", scopeID: "100",
			wantParent: acct("200"),
		},
		"conflict on create": {
			existing:  sentinelone.User{Scope: resourceTypeSite.Id, ScopeRoles: []sentinelone.Role{{ID: "300", RoleID: "1"}}},
			scopeType: "account", scopeID: "100", lookupMisses: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, client := newTestServer(t)
			existing := tc.existing
			existing.ID, existing.Email = "1", "new@example.com"
			f.users["1"] = &existing
			f.emailLookupMisses = tc.lookupMisses

			fields := validAccountFields()
			fields[accountFieldScopeType] = tc.scopeType
			fields[accountFieldScopeID] = tc.scopeID
			resp, _, _, err := userBuilder(client).CreateAccount(context.Background(), accountInfo(t, fields), nil)
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			res, ok := resp.(*v2.CreateAccountResponse_AlreadyExistsResult)
			if !ok {
				t.Fatalf("got %T, want already-exists result", resp)
			}
			r := res.GetResource()
			if r.GetId().GetResource() != "1" {
				t.Fatalf("resource = %v, want user 1", r.GetId())
			}
			if got := r.GetParentResourceId(); !reflect.DeepEqual(got, tc.wantParent) && (got != nil || tc.wantParent != nil) {
				t.Fatalf("parent = %v, want %v", got, tc.wantParent)
			}
			// The requested role is never written to the existing user.
			if !reflect.DeepEqual(f.users["1"].ScopeRoles, tc.existing.ScopeRoles) {
				t.Fatalf("scope roles changed to %v", f.users["1"].ScopeRoles)
			}
		})
	}
}
