package connector

import (
	"context"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

func TestRoleResourceID(t *testing.T) {
	tests := []struct {
		name     string
		role     sentinelone.Role
		useRBAC  bool
		wantID   string
		wantName string
	}{
		{
			name:     "predefined role",
			role:     sentinelone.Role{ID: "r1", Name: "Admin"},
			wantID:   "r1",
			wantName: "Admin",
		},
		{
			name:     "scope role",
			role:     scopeRoleEntry("r2", "Custom", "1001"),
			useRBAC:  true,
			wantID:   "r2",
			wantName: "Custom",
		},
		{
			name:     "scope role without name",
			role:     scopeRoleEntry("r2", "", "1001"),
			useRBAC:  true,
			wantID:   "r2",
			wantName: "r2",
		},
		{
			name:     "legacy scope role",
			role:     scopeRoleEntry("r2", "Custom", "1001"),
			wantID:   "r2",
			wantName: "Custom",
		},
		{
			name:     "legacy scope role without name keeps scope ID",
			role:     scopeRoleEntry("r2", "", "1001"),
			wantID:   "1001",
			wantName: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := roleResource(context.Background(), &tt.role, tt.useRBAC)
			if err != nil {
				t.Fatalf("roleResource: %v", err)
			}
			if r.Id.Resource != tt.wantID {
				t.Errorf("id = %q, want %q", r.Id.Resource, tt.wantID)
			}
			if r.DisplayName != tt.wantName {
				t.Errorf("display name = %q, want %q", r.DisplayName, tt.wantName)
			}
		})
	}
}

func TestRoleResourceMatchesBindingRoleID(t *testing.T) {
	entry := scopeRoleEntry("r2", "", "1001")
	role, err := roleResource(context.Background(), &entry, true)
	if err != nil {
		t.Fatalf("roleResource: %v", err)
	}
	binding, err := roleAssignmentResource(entry, &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: "1001"})
	if err != nil {
		t.Fatalf("roleAssignmentResource: %v", err)
	}
	trait, err := rs.GetScopeBindingTrait(binding)
	if err != nil {
		t.Fatalf("binding trait: %v", err)
	}
	if got := trait.GetRoleId().GetResource(); got != role.Id.Resource {
		t.Errorf("binding role id = %q, synced role id = %q", got, role.Id.Resource)
	}
}
