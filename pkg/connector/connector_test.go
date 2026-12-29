package connector

import (
	"testing"

	"github.com/conductorone/baton-sdk/pkg/cli"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestValidateRequiresRBACTypes(t *testing.T) {
	srv := newRBACFixtureServer(t)

	account, role, roleAssignment, site, user := resourceTypeAccount.Id, resourceTypeRole.Id, resourceTypeRoleAssignment.Id, resourceTypeSite.Id, resourceTypeUser.Id
	tests := []struct {
		name    string
		useRBAC bool
		opts    *cli.ConnectorOpts
		want    codes.Code
	}{
		{"on, role without role_assignment", true, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{account, user, role}}, codes.InvalidArgument},
		{"on, role without account", true, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{role, roleAssignment}}, codes.InvalidArgument},
		{"on, site does not replace account", true, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{site, role, roleAssignment}}, codes.InvalidArgument},
		{"on, all required types", true, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{account, role, roleAssignment}}, codes.OK},
		{"on, neither selected", true, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{user}}, codes.OK},
		{"on, no selection", true, &cli.ConnectorOpts{}, codes.OK},
		{"on, nil opts", true, nil, codes.OK},
		{"off, role without the other types", false, &cli.ConnectorOpts{SyncResourceTypeIDs: []string{user, role}}, codes.OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := New(t.Context(), srv.URL, "test-token", tt.useRBAC, tt.opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = c.Validate(t.Context())
			if got := status.Code(err); got != tt.want {
				t.Fatalf("Validate code = %v (err: %v), want %v", got, err, tt.want)
			}
		})
	}
}
