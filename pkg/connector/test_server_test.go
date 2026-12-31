package connector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

// testServer is an in-memory SentinelOne API covering the endpoints the connector calls.
type testServer struct {
	mu           sync.Mutex
	users        map[string]*sentinelone.User
	serviceUsers []sentinelone.ServiceUser
	// accounts are the account IDs GET /accounts returns, one per page.
	accounts []string
	// userAccounts maps a user or service user ID to the account IDs matched by the accountIds filter.
	userAccounts map[string][]string
	posts        []sentinelone.CreateUserRequest
	deletes      []string
	nextID       string
	// emailLookupMisses makes that many email lookups return no users, to reach the duplicate check after POST /users.
	emailLookupMisses int
	// emailLookupErrors makes that many email lookups, after the misses, fail with a 500.
	emailLookupErrors int
	// createStatus and createBody, when createStatus is set, replace the response of a successful POST /users.
	createStatus int
	createBody   string
	// duplicateStatus replaces the 409 returned for an email that is already in use.
	duplicateStatus int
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
		if q.Get("email") != "" && f.emailLookupMisses > 0 {
			f.emailLookupMisses--
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": out, "pagination": empty})
			return
		}
		if q.Get("email") != "" && f.emailLookupErrors > 0 {
			f.emailLookupErrors--
			writeAPIError(w, http.StatusInternalServerError, 5000010, "internal error")
			return
		}
		for _, u := range f.sortedUsers() {
			if v := q.Get("email"); v != "" && !strings.Contains(strings.ToLower(u.Email), strings.ToLower(v)) {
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
				code := http.StatusConflict
				if f.duplicateStatus != 0 {
					code = f.duplicateStatus
				}
				writeAPIError(w, code, code*10000+10, "email already exists")
				return
			}
		}
		u := &sentinelone.User{ID: f.nextID, Email: body.Data.Email, FullName: body.Data.FullName, Scope: body.Data.Scope}
		for _, sr := range body.Data.ScopeRoles {
			u.ScopeRoles = append(u.ScopeRoles, sentinelone.Role{ID: sr.ID, RoleID: sr.RoleID})
		}
		f.users[u.ID] = u
		if f.createStatus != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.createStatus)
			_, _ = w.Write([]byte(f.createBody))
			return
		}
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
		case http.MethodDelete:
			f.deletes = append(f.deletes, id)
			delete(f.users, id)
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": map[string]bool{"success": true}})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case path == "accounts":
		i, _ := strconv.Atoi(q.Get("cursor"))
		if i >= len(f.accounts) {
			writeJSON(w, http.StatusOK, map[string]interface{}{"data": []any{}, "pagination": empty})
			return
		}
		next := ""
		if i+1 < len(f.accounts) {
			next = strconv.Itoa(i + 1)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data":       []sentinelone.Account{{ID: f.accounts[i]}},
			"pagination": map[string]interface{}{"nextCursor": next},
		})

	case path == "service-users":
		var out []sentinelone.ServiceUser
		for _, su := range f.serviceUsers {
			if v := q.Get("accountIds"); v != "" && !slices.Contains(f.userAccounts[su.ID], v) {
				continue
			}
			out = append(out, su)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": out, "pagination": empty})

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
