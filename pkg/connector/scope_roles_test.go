package connector

import (
	"reflect"
	"testing"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

func TestUpsertScopeRole(t *testing.T) {
	tests := []struct {
		name    string
		entries []sentinelone.Role
		scopeID string
		roleID  string
		want    []sentinelone.ScopeRoleAssignment
	}{
		{
			name:    "empty list",
			scopeID: "10",
			roleID:  "1",
			want:    []sentinelone.ScopeRoleAssignment{{ID: "10", RoleID: "1"}},
		},
		{
			name: "adds new scope and keeps others",
			entries: []sentinelone.Role{
				{ID: "10", RoleID: "1", RoleName: "Admin", AccountName: "A"},
				{ID: "20", RoleID: "2"},
			},
			scopeID: "30",
			roleID:  "3",
			want: []sentinelone.ScopeRoleAssignment{
				{ID: "10", RoleID: "1"},
				{ID: "20", RoleID: "2"},
				{ID: "30", RoleID: "3"},
			},
		},
		{
			name: "replaces role on same scope in place",
			entries: []sentinelone.Role{
				{ID: "10", RoleID: "1"},
				{ID: "20", RoleID: "2"},
			},
			scopeID: "10",
			roleID:  "5",
			want: []sentinelone.ScopeRoleAssignment{
				{ID: "10", RoleID: "5"},
				{ID: "20", RoleID: "2"},
			},
		},
		{
			name: "collapses duplicate entries for the same scope",
			entries: []sentinelone.Role{
				{ID: "10", RoleID: "1"},
				{ID: "10", RoleID: "2"},
			},
			scopeID: "10",
			roleID:  "3",
			want:    []sentinelone.ScopeRoleAssignment{{ID: "10", RoleID: "3"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := upsertScopeRole(tt.entries, tt.scopeID, tt.roleID)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestRemoveScopeRole(t *testing.T) {
	tests := []struct {
		name    string
		entries []sentinelone.Role
		scopeID string
		roleID  string
		want    []sentinelone.ScopeRoleAssignment
	}{
		{
			name: "removes only the matching pair",
			entries: []sentinelone.Role{
				{ID: "10", RoleID: "1"},
				{ID: "20", RoleID: "1"},
				{ID: "30", RoleID: "2"},
			},
			scopeID: "20",
			roleID:  "1",
			want: []sentinelone.ScopeRoleAssignment{
				{ID: "10", RoleID: "1"},
				{ID: "30", RoleID: "2"},
			},
		},
		{
			name:    "different role on the scope is kept",
			entries: []sentinelone.Role{{ID: "10", RoleID: "2"}},
			scopeID: "10",
			roleID:  "1",
			want:    []sentinelone.ScopeRoleAssignment{{ID: "10", RoleID: "2"}},
		},
		{
			name:    "last entry leaves an empty list",
			entries: []sentinelone.Role{{ID: "10", RoleID: "1"}},
			scopeID: "10",
			roleID:  "1",
			want:    []sentinelone.ScopeRoleAssignment{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := removeScopeRole(tt.entries, tt.scopeID, tt.roleID)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestHasScopeRole(t *testing.T) {
	entries := []sentinelone.Role{{ID: "10", RoleID: "1"}, {ID: "20", RoleID: "2"}}
	tests := []struct {
		scopeID, roleID string
		want            bool
	}{
		{"10", "1", true},
		{"20", "2", true},
		{"10", "2", false},
		{"30", "1", false},
	}
	for _, tt := range tests {
		if got := hasScopeRole(entries, tt.scopeID, tt.roleID); got != tt.want {
			t.Errorf("hasScopeRole(%s, %s) = %v, want %v", tt.scopeID, tt.roleID, got, tt.want)
		}
	}
}

func TestParseScopedEntitlementSlug(t *testing.T) {
	tests := []struct {
		slug     string
		wantType string
		wantID   string
		wantErr  bool
	}{
		{slug: "account:123", wantType: scopeTypeAccount, wantID: "123"},
		{slug: "site:456", wantType: scopeTypeSite, wantID: "456"},
		{slug: "account scope", wantErr: true},
		{slug: "tenant:1", wantErr: true},
		{slug: "account:", wantErr: true},
		{slug: "site:12/../3", wantErr: true},
		{slug: "account:-1", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.slug, func(t *testing.T) {
			gotType, gotID, err := parseScopedEntitlementSlug(tt.slug)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %s/%s", gotType, gotID)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotType != tt.wantType || gotID != tt.wantID {
				t.Fatalf("got %s/%s, want %s/%s", gotType, gotID, tt.wantType, tt.wantID)
			}
		})
	}
}

func TestScopeRoleType(t *testing.T) {
	tests := []struct {
		name      string
		entry     sentinelone.Role
		userScope string
		want      string
	}{
		{"site name wins", sentinelone.Role{SiteName: "S", AccountName: "A"}, scopeTypeAccount, scopeTypeSite},
		{"account user", sentinelone.Role{AccountName: "A"}, scopeTypeAccount, scopeTypeAccount},
		{"site user without site name", sentinelone.Role{AccountName: "A"}, scopeTypeSite, scopeTypeSite},
		{"tenant user", sentinelone.Role{}, scopeTypeTenant, ""},
		{"unknown scope", sentinelone.Role{}, "group", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scopeRoleType(tt.entry, tt.userScope); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
