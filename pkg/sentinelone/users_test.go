package sentinelone

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordedRequest struct {
	method string
	path   string
	body   string
	auth   string
}

func newRecordingServer(t *testing.T, code int, respBody string) (*Client, *[]recordedRequest) {
	t.Helper()
	var reqs []recordedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs = append(reqs, recordedRequest{method: r.Method, path: r.URL.Path, body: string(b), auth: r.Header.Get("Authorization")})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.Client(), srv.URL+"/", "tok"), &reqs
}

func assertJSONEqual(t *testing.T, got, want string) {
	t.Helper()
	var g, w interface{}
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("invalid JSON body %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	if string(gb) != string(wb) {
		t.Fatalf("body = %s, want %s", gb, wb)
	}
}

func TestCreateUser(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK, `{"data":{"id":"900","email":"a@b.c","fullName":"A B","scope":"account"}}`)

	u, err := client.CreateUser(context.Background(), CreateUserRequest{
		Email:      "a@b.c",
		FullName:   "A B",
		Scope:      "account",
		ScopeRoles: []ScopeRoleAssignment{{ID: "100", RoleID: "9"}},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if u.ID != "900" {
		t.Fatalf("id = %q", u.ID)
	}
	r := (*reqs)[0]
	if r.method != http.MethodPost || r.path != "/users" || r.auth != "ApiToken tok" {
		t.Fatalf("unexpected request %+v", r)
	}
	assertJSONEqual(t, r.body, `{"data":{"email":"a@b.c","fullName":"A B","scope":"account","scopeRoles":[{"id":"100","roleId":"9"}]}}`)
}

func TestCreateUserAcceptsEmptySuccessBody(t *testing.T) {
	responses := []struct {
		name string
		code int
		body string
	}{
		{"204 no content", http.StatusNoContent, ""},
		{"200 empty body", http.StatusOK, ""},
		{"200 empty data", http.StatusOK, `{"data":{}}`},
	}
	for _, rr := range responses {
		t.Run(rr.name, func(t *testing.T) {
			client, _ := newRecordingServer(t, rr.code, rr.body)
			u, err := client.CreateUser(context.Background(), CreateUserRequest{Email: "a@b.c"})
			if err != nil {
				t.Fatalf("got %v, want success", err)
			}
			if u == nil || u.ID != "" {
				t.Fatalf("got %+v, want user with empty ID", u)
			}
		})
	}
	t.Run("200 with errors", func(t *testing.T) {
		client, _ := newRecordingServer(t, http.StatusOK, `{"errors":[{"code":4000010,"detail":"invalid","title":"Validation Error"}]}`)
		if _, err := client.CreateUser(context.Background(), CreateUserRequest{Email: "a@b.c"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("got %v, want InvalidArgument", err)
		}
	})
}

func TestUpdateUserScopeRolesSendsFullList(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK, `{"data":{"id":"1"}}`)

	err := client.UpdateUserScopeRoles(context.Background(), "1", "account", []ScopeRoleAssignment{{ID: "100", RoleID: "9"}, {ID: "200", RoleID: "8"}})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	r := (*reqs)[0]
	if r.method != http.MethodPut || r.path != "/users/1" {
		t.Fatalf("unexpected request %+v", r)
	}
	assertJSONEqual(t, r.body, `{"data":{"scope":"account","scopeRoles":[{"id":"100","roleId":"9"},{"id":"200","roleId":"8"}]}}`)
}

func TestServiceUserRoles(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK, `{"data":{"id":"7","name":"CI","scope":"account","scopeRoles":[{"id":"100","roleId":"9"}]}}`)

	su, err := client.GetServiceUser(context.Background(), "7")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if su.Scope != "account" || len(su.ScopeRoles) != 1 || su.ScopeRoles[0].RoleID != "9" {
		t.Fatalf("unexpected service user %+v", su)
	}
	if err := client.UpdateServiceUserScopeRoles(context.Background(), "7", "account", []ScopeRoleAssignment{{ID: "100", RoleID: "8"}}); err != nil {
		t.Fatalf("update: %v", err)
	}

	get, put := (*reqs)[0], (*reqs)[1]
	if get.method != http.MethodGet || get.path != "/service-users/7" || put.method != http.MethodPut || put.path != "/service-users/7" {
		t.Fatalf("unexpected requests %+v", *reqs)
	}
	assertJSONEqual(t, put.body, `{"data":{"scope":"account","scopeRoles":[{"id":"100","roleId":"8"}]}}`)
}

func TestGetServiceUserWithoutData(t *testing.T) {
	client, _ := newRecordingServer(t, http.StatusOK, `{"data":{}}`)
	if su, err := client.GetServiceUser(context.Background(), "7"); err == nil {
		t.Fatalf("got %+v, want error", su)
	}
}

func TestDeleteUser(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK, `{"data":{"success":true}}`)

	if err := client.DeleteUser(context.Background(), "1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	r := (*reqs)[0]
	if r.method != http.MethodDelete || r.path != "/users/1" || r.body != "" {
		t.Fatalf("unexpected request %+v", r)
	}
}

func TestDeleteUserReportedFailure(t *testing.T) {
	client, _ := newRecordingServer(t, http.StatusOK, `{"data":{"success":false}}`)
	if err := client.DeleteUser(context.Background(), "1"); status.Code(err) != codes.Internal {
		t.Fatalf("got %v, want Internal", err)
	}

	// A body without the flag is still a success.
	client, _ = newRecordingServer(t, http.StatusOK, `{"data":{}}`)
	if err := client.DeleteUser(context.Background(), "1"); err != nil {
		t.Fatalf("no success flag: got %v, want success", err)
	}
}

func TestWriteAcceptsEmptySuccessBody(t *testing.T) {
	writes := map[string]func(*Client) error{
		"update": func(c *Client) error {
			return c.UpdateUserScopeRoles(context.Background(), "1", "account", []ScopeRoleAssignment{{ID: "100", RoleID: "9"}})
		},
		"update service user": func(c *Client) error {
			return c.UpdateServiceUserScopeRoles(context.Background(), "1", "account", []ScopeRoleAssignment{{ID: "100", RoleID: "9"}})
		},
		"delete": func(c *Client) error { return c.DeleteUser(context.Background(), "1") },
	}
	responses := []struct {
		name string
		code int
		body string
	}{
		{"204 no content", http.StatusNoContent, ""},
		{"200 empty body", http.StatusOK, ""},
	}
	for name, write := range writes {
		for _, rr := range responses {
			t.Run(name+"/"+rr.name, func(t *testing.T) {
				client, reqs := newRecordingServer(t, rr.code, rr.body)
				if err := write(client); err != nil {
					t.Fatalf("got %v, want success", err)
				}
				if len(*reqs) != 1 {
					t.Fatalf("requests = %d, want 1", len(*reqs))
				}
			})
		}
		t.Run(name+"/200 with errors", func(t *testing.T) {
			client, _ := newRecordingServer(t, http.StatusOK, `{"errors":[{"code":4000010,"detail":"invalid","title":"Validation Error"}]}`)
			if err := write(client); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("got %v, want InvalidArgument", err)
			}
		})
	}
}

func TestGetUser(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK, `{"data":{"id":"1","scope":"site","scopeRoles":[{"id":"500","roleId":"9","siteName":"HQ"}]}}`)

	u, err := client.GetUser(context.Background(), "1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if u.Scope != "site" || len(u.ScopeRoles) != 1 || u.ScopeRoles[0].SiteName != "HQ" {
		t.Fatalf("unexpected user %+v", u)
	}
	if (*reqs)[0].path != "/users/1" {
		t.Fatalf("path = %s", (*reqs)[0].path)
	}
}

func TestFindUserByEmailExactMatch(t *testing.T) {
	client, _ := newRecordingServer(t, http.StatusOK,
		`{"data":[{"id":"1","email":"jane.doe@example.com"},{"id":"2","email":"Jane@Example.com"}],"pagination":{"nextCursor":""}}`)

	u, err := client.FindUserByEmail(context.Background(), "jane@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if u == nil || u.ID != "2" {
		t.Fatalf("got %+v, want user 2", u)
	}

	u, err = client.FindUserByEmail(context.Background(), "nobody@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if u != nil {
		t.Fatalf("got %+v, want nil", u)
	}
}

func TestFindUserByEmailRepeatedCursor(t *testing.T) {
	client, reqs := newRecordingServer(t, http.StatusOK,
		`{"data":[{"id":"1","email":"other@example.com"}],"pagination":{"nextCursor":"abc"}}`)

	u, err := client.FindUserByEmail(context.Background(), "jane@example.com")
	if err == nil {
		t.Fatalf("got %+v, want error", u)
	}
	if status.Code(err) != codes.Internal {
		t.Fatalf("code = %v, want Internal (%v)", status.Code(err), err)
	}
	if len(*reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(*reqs))
	}
}

func TestWriteErrorCodes(t *testing.T) {
	tests := []struct {
		name     string
		code     int
		body     string
		wantCode codes.Code
	}{
		{"200 with errors", http.StatusOK, `{"errors":[{"code":4000010,"detail":"invalid role","title":"Validation Error"}]}`, codes.InvalidArgument},
		{"400", http.StatusBadRequest, `{"errors":[{"code":4000010,"detail":"bad","title":"Validation Error"}]}`, codes.InvalidArgument},
		{"404", http.StatusNotFound, `{"errors":[{"code":4040010,"detail":"not found","title":"Not Found"}]}`, codes.NotFound},
		{"409", http.StatusConflict, `{"errors":[{"code":4090010,"detail":"exists","title":"Conflict"}]}`, codes.Unavailable},
		{"409 in a 200 body", http.StatusOK, `{"errors":[{"code":4090010,"detail":"roles changed","title":"Conflict"}]}`, codes.Unavailable},
		{"429", http.StatusTooManyRequests, `{"errors":[{"code":4290010,"detail":"slow down","title":"Too Many Requests"}]}`, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newRecordingServer(t, tt.code, tt.body)
			err := client.UpdateUserScopeRoles(context.Background(), "1", "account", []ScopeRoleAssignment{{ID: "1", RoleID: "2"}})
			if err == nil {
				t.Fatal("expected error")
			}
			if got := status.Code(err); got != tt.wantCode {
				t.Fatalf("code = %v, want %v (%v)", got, tt.wantCode, err)
			}
		})
	}
}

func TestGrpcCodeFromSentinelOneError(t *testing.T) {
	tests := map[int]codes.Code{
		0:       codes.Unknown,
		1234567: codes.Unknown,
		4000010: codes.InvalidArgument,
		4010010: codes.Unauthenticated,
		4030010: codes.PermissionDenied,
		4040010: codes.NotFound,
		4080000: codes.DeadlineExceeded,
		4090010: codes.AlreadyExists,
		4220000: codes.InvalidArgument,
		4290010: codes.Unavailable,
		5000000: codes.Unavailable,
		5010000: codes.Unimplemented,
		5030010: codes.Unavailable,
	}
	for in, want := range tests {
		if got := grpcCodeFromSentinelOneError(in); got != want {
			t.Errorf("grpcCodeFromSentinelOneError(%d) = %v, want %v", in, got, want)
		}
	}
}
