package sentinelone

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetAccounts_HTMLResponse401(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`<html><body><h1>401 Unauthorized</h1></body></html>`))
	}))
	defer server.Close()

	client := NewClient(http.DefaultClient, server.URL+"/", "bad-token")
	_, _, err := client.GetAccounts(context.Background(), nil)

	if err == nil {
		t.Fatal("expected error, got nil")
	}

	if strings.Contains(err.Error(), "invalid character '<'") {
		t.Errorf("got cryptic JSON parse error instead of descriptive HTTP error: %v", err)
	}

	if !strings.Contains(err.Error(), "401") {
		t.Errorf("expected HTTP status 401 in error message, got: %v", err)
	}
}

func TestGetAccounts_HTMLResponse500(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<html><body><h1>500 Internal Server Error</h1></body></html>`))
	}))
	defer server.Close()

	client := NewClient(http.DefaultClient, server.URL+"/", "test-token")
	_, _, err := client.GetAccounts(context.Background(), nil)

	if err == nil {
		t.Fatal("expected error, got nil")
	}

	if strings.Contains(err.Error(), "invalid character '<'") {
		t.Errorf("got cryptic JSON parse error instead of descriptive HTTP error: %v", err)
	}

	if !strings.Contains(err.Error(), "500") {
		t.Errorf("expected HTTP status 500 in error message, got: %v", err)
	}
}

func TestGetAccounts_ValidJSON(t *testing.T) {
	accounts := Response[Account]{
		Data: []Account{
			{ID: "acc-1", Name: "Test Account", AccountType: "Trial", IsDefault: true},
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(accounts)
	}))
	defer server.Close()

	client := NewClient(http.DefaultClient, server.URL+"/", "valid-token")
	result, cursor, err := client.GetAccounts(context.Background(), nil)

	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("expected 1 account, got %d", len(result))
	}

	if result[0].ID != "acc-1" {
		t.Errorf("expected account ID 'acc-1', got %q", result[0].ID)
	}

	if cursor != "" {
		t.Errorf("expected empty cursor, got %q", cursor)
	}
}

func TestListLimit(t *testing.T) {
	tests := []struct {
		name   string
		params ParamsMap
		want   string
	}{
		{"sets the default", ParamsMap{"cursor": "abc"}, "500"},
		{"keeps the caller's limit", ParamsMap{"limit": "1"}, "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.URL.Query()["limit"]
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[],"pagination":{}}`))
			}))
			defer server.Close()

			client := NewClient(server.Client(), server.URL+"/", "test-token")
			if _, _, err := client.GetUsers(context.Background(), tt.params); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("limit = %v, want [%s]", got, tt.want)
			}
		})
	}
}

// uhttp caches every HTTP 200, so an error in a 200 body must not be served again to the next attempt.
func TestErrorIn200BodyIsNotReused(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		if requests == 1 {
			_, _ = w.Write([]byte(`{"errors":[{"code":5000010,"title":"Internal","detail":"try again"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"1"}],"pagination":{}}`))
	}))
	defer server.Close()

	client := NewClient(server.Client(), server.URL+"/", "test-token")
	ctx := context.Background()
	if _, _, err := client.GetUsers(ctx, nil); status.Code(err) != codes.Unavailable {
		t.Fatalf("first call error = %v, want Unavailable", err)
	}
	// The third call checks that successful responses are still cached.
	for range 2 {
		users, _, err := client.GetUsers(ctx, nil)
		if err != nil || len(users) != 1 {
			t.Fatalf("got %v, %v; want one user", users, err)
		}
	}
	if requests != 2 {
		t.Errorf("requests = %d, want 2", requests)
	}
}
