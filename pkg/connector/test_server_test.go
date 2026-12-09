package connector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

type putRecord struct {
	userID     string
	scopeRoles []sentinelone.ScopeRoleAssignment
}

// testServer is an in-memory SentinelOne API covering the endpoints the connector calls.
type testServer struct {
	mu           sync.Mutex
	users        map[string]*sentinelone.User
	serviceUsers []sentinelone.ServiceUser
	accounts     []sentinelone.Account
	sites        []sentinelone.Site
	roles        []sentinelone.Role
	// userAccounts maps a user ID to the account IDs matched by the accountIds filter.
	userAccounts map[string][]string
	puts         []putRecord
	posts        []sentinelone.CreateUserRequest
	deletes      []string
	nextID       string
}

func newTestServer(t *testing.T) (*testServer, *sentinelone.Client) {
	t.Helper()
	f := &testServer{users: map[string]*sentinelone.User{}, userAccounts: map[string][]string{}, nextID: "900"}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, sentinelone.NewClient(srv.Client(), srv.URL+"/", "test-token")
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, httpStatus, code int, detail string) {
	writeJSON(w, httpStatus, map[string]interface{}{
		"errors": []map[string]interface{}{{"code": code, "detail": detail, "title": detail}},
	})
}

func (f *testServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	path := strings.Trim(r.URL.Path, "/")
	q := r.URL.Query()
	empty := map[string]interface{}{"nextCursor": ""}

	switch {
	case path == "users" && r.Method == http.MethodGet:
		var out []sentinelone.User
		for _, u := range f.sortedUsers() {
			if v := q.Get("email"); v != "" && !strings.Contains(strings.ToLower(u.Email), strings.ToLower(v)) {
				continue
			}
			if v := q.Get("roleIds"); v != "" && !slices.ContainsFunc(u.ScopeRoles, func(e sentinelone.Role) bool { return e.RoleID == v }) {
				continue
			}
			if v := q.Get("accountIds"); v != "" && !slices.Contains(f.userAccounts[u.ID], v) {
				continue
			}
			out = append(out, *u)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": out, "pagination": empty})

	case path == "users" && r.Method == http.MethodPost:
		var body struct {
			Data sentinelone.CreateUserRequest `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeAPIError(w, http.StatusBadRequest, 4000010, "bad body")
			return
		}
		f.posts = append(f.posts, body.Data)
		for _, u := range f.users {
			if strings.EqualFold(u.Email, body.Data.Email) {
				writeAPIError(w, http.StatusConflict, 4090010, "email already exists")
				return
			}
		}
		u := &sentinelone.User{ID: f.nextID, Email: body.Data.Email, FullName: body.Data.FullName, Scope: body.Data.Scope}
		for _, sr := range body.Data.ScopeRoles {
			u.ScopeRoles = append(u.ScopeRoles, sentinelone.Role{ID: sr.ID, RoleID: sr.RoleID})
		}
		f.users[u.ID] = u
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": u})

	case strings.HasPrefix(path, "users/"):
		id := strings.TrimPrefix(path, "users/")
		u, ok := f.users[id]
		if !ok {
			writeAPIError(w, http.StatusNotFound, 4040010, "user not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": u})
		case http.MethodPut:
			var body struct {
				Data sentinelone.UpdateUserRequest `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeAPIError(w, http.StatusBadRequest, 4000010, "bad body")
				return
			}
			f.puts = append(f.puts, putRecord{userID: id, scopeRoles: body.Data.ScopeRoles})
			u.ScopeRoles = nil
			for _, sr := range body.Data.ScopeRoles {
				u.ScopeRoles = append(u.ScopeRoles, sentinelone.Role{ID: sr.ID, RoleID: sr.RoleID})
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": u})
		case http.MethodDelete:
			f.deletes = append(f.deletes, id)
			delete(f.users, id)
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": map[string]bool{"success": true}})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case path == "service-users":
		var out []sentinelone.ServiceUser
		for _, su := range f.serviceUsers {
			if v := q.Get("roleIds"); v != "" && !slices.ContainsFunc(su.ScopeRoles, func(e sentinelone.Role) bool { return e.RoleID == v }) {
				continue
			}
			out = append(out, su)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": out, "pagination": empty})

	case path == "accounts":
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": f.accounts, "pagination": empty})

	case path == "sites":
		var out []sentinelone.Site
		for _, s := range f.sites {
			if v := q.Get("accountIds"); v != "" && s.AccountID != v {
				continue
			}
			out = append(out, s)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": map[string]interface{}{"sites": out}, "pagination": empty})

	case path == "rbac/roles":
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": f.roles, "pagination": empty})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *testServer) sortedUsers() []*sentinelone.User {
	ids := make([]string, 0, len(f.users))
	for id := range f.users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]*sentinelone.User, 0, len(ids))
	for _, id := range ids {
		out = append(out, f.users[id])
	}
	return out
}
