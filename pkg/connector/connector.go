package connector

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

const limitKey = "limit"

type SentinelOne struct {
	client  *sentinelone.Client
	useRBAC bool
	// missingRBACTypes names the types use-rbac needs that a resource type selection with role leaves out.
	missingRBACTypes []string
}

var (
	resourceTypeAccount = &v2.ResourceType{
		Id:          "account",
		DisplayName: "Account",
	}
	resourceTypeUser = &v2.ResourceType{
		Id:          "user",
		DisplayName: "User",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_USER,
		},
		Annotations: annotationsForUserResourceType(),
	}
	resourceTypeServiceUser = &v2.ResourceType{
		Id:          "service_user",
		DisplayName: "Service User",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_USER,
		},
		Annotations: annotationsForUserResourceType(),
	}
	resourceTypeRole = &v2.ResourceType{
		Id:          "role",
		DisplayName: "Role",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_ROLE,
		},
	}
	resourceTypeSite = &v2.ResourceType{
		Id:          "site",
		DisplayName: "Site",
	}
	resourceTypeRoleAssignment = &v2.ResourceType{
		Id:          "role_assignment",
		DisplayName: "Role Assignment",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_SCOPE_BINDING,
		},
		// The entitlement is the same for every binding, so StaticEntitlements declares it once for the type.
		Annotations: annotations.New(&v2.SkipEntitlements{}),
	}
)

// roleResourceTypeFor returns the role type; in RBAC mode role access is modeled by role_assignment bindings instead.
func roleResourceTypeFor(useRBAC bool) *v2.ResourceType {
	if !useRBAC {
		return resourceTypeRole
	}
	rt := proto.Clone(resourceTypeRole).(*v2.ResourceType)
	annos := annotations.Annotations(rt.Annotations)
	annos.Update(&v2.SkipEntitlementsAndGrants{})
	rt.Annotations = annos
	return rt
}

// roleAssignmentResourceTypeFor returns the role_assignment type. C1 marks an app as hybrid when any of its types has the
// scope-binding trait, even with no resources, so the trait is left out when the setting is off.
func roleAssignmentResourceTypeFor(useRBAC bool) *v2.ResourceType {
	if useRBAC {
		return resourceTypeRoleAssignment
	}
	rt := proto.Clone(resourceTypeRoleAssignment).(*v2.ResourceType)
	rt.Traits = nil
	return rt
}

var _ connectorbuilder.ConnectorBuilderV2 = (*SentinelOne)(nil)

func (s *SentinelOne) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncerV2 {
	// role_assignment is registered whatever use-rbac says, so a sync filter naming it never fails
	// and the type set matches baton_capabilities.json; with the setting off it emits nothing and can't be provisioned.
	return []connectorbuilder.ResourceSyncerV2{
		accountBuilder(s.client, s.useRBAC),
		userBuilder(s.client),
		serviceUserBuilder(s.client),
		roleBuilder(s.client, s.useRBAC),
		siteBuilder(s.client, s.useRBAC),
		roleAssignmentSyncer(s.client, s.useRBAC),
	}
}

func (s *SentinelOne) Metadata(ctx context.Context) (*v2.ConnectorMetadata, error) {
	return &v2.ConnectorMetadata{
		DisplayName:           "SentinelOne",
		Description:           "Connector syncing SentinelOne accounts, users, service users, roles and sites to Baton.",
		AccountCreationSchema: accountCreationSchema(),
	}, nil
}

func accountCreationStringField(displayName, description, placeholder string, order int32) *v2.ConnectorAccountCreationSchema_Field {
	return &v2.ConnectorAccountCreationSchema_Field{
		DisplayName: displayName,
		Required:    true,
		Description: description,
		Placeholder: placeholder,
		Order:       order,
		Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
			StringField: &v2.ConnectorAccountCreationSchema_StringField{},
		},
	}
}

func accountCreationSchema() *v2.ConnectorAccountCreationSchema {
	return &v2.ConnectorAccountCreationSchema{
		FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
			accountFieldEmail: accountCreationStringField(
				"Email", "The email address of the user. SentinelOne sends the invitation to this address.", "user@example.com", 1),
			accountFieldFullName: accountCreationStringField(
				"Full name", "The full name of the user.", "Jane Doe", 2),
			accountFieldScopeType: accountCreationStringField(
				"Scope type", "Where the user's first role applies: \"account\" or \"site\".", "account", 3),
			accountFieldScopeID: accountCreationStringField(
				"Account or site ID", "The ID of the SentinelOne account or site the user gets access to.", "225494730938493804", 4),
			accountFieldRoleID: accountCreationStringField(
				"Role ID", "The ID of the role the user holds on that account or site.", "225494730938493805", 5),
		},
	}
}

// Validates that the user has access to all relevant resources.
// It's not defined which role is needed to fetch all resources so we need to check that user has access to all of them.
func (s *SentinelOne) Validate(ctx context.Context) (annotations.Annotations, error) {
	// With use-rbac on, role grants stop syncing. Without role_assignment, or the accounts and sites the
	// assignments are listed under, access goes missing, so fail the sync instead of letting it remove that access.
	if s.useRBAC && len(s.missingRBACTypes) > 0 {
		return nil, status.Errorf(codes.InvalidArgument,
			"baton-sentinel-one: \"Use RBAC role assignments\" is on but these required resource types aren't selected: %s. "+
				"This sync would remove role access. "+
				"Select them in the connector's resource types and, if it is set, in --sync-resource-types (BATON_SYNC_RESOURCE_TYPES), or turn \"Use RBAC role assignments\" off",
			strings.Join(s.missingRBACTypes, ", "))
	}

	_, _, err := s.client.GetAccounts(ctx, sentinelone.ParamsMap{
		limitKey: "1",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get accounts: %w", err)
	}

	_, _, err = s.client.GetSites(ctx, sentinelone.ParamsMap{
		limitKey: "1",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get sites: %w", err)
	}
	_, _, err = s.client.GetUsers(ctx, sentinelone.ParamsMap{
		limitKey: "1",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get users: %w", err)
	}

	_, _, err = s.client.GetServiceUsers(ctx, sentinelone.ParamsMap{
		limitKey: "1",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get service users: %w", err)
	}

	_, _, err = s.client.GetPredefinedRoles(ctx, sentinelone.ParamsMap{
		limitKey: "1",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get roles: %w", err)
	}

	return nil, nil
}

// NewForCapabilities returns a connector with every optional resource type enabled, used only to export capabilities.
func NewForCapabilities() *SentinelOne {
	return &SentinelOne{useRBAC: true}
}

// missingRBACTypes returns the display names of the types role assignments depend on that opts leaves out.
// It returns nothing when role itself is not selected, because then there is no role access to lose.
func missingRBACTypes(opts *cli.ConnectorOpts) []string {
	if opts == nil || !opts.WillSyncResourceType(resourceTypeRole.Id) {
		return nil
	}
	var missing []string
	for _, rt := range []*v2.ResourceType{resourceTypeAccount, resourceTypeSite, resourceTypeRoleAssignment} {
		if !opts.WillSyncResourceType(rt.Id) {
			missing = append(missing, rt.DisplayName)
		}
	}
	return missing
}

// New returns the SentinelOne connector. A nil opts means every resource type is synced.
func New(ctx context.Context, baseUrl, token string, useRBAC bool, opts *cli.ConnectorOpts) (*SentinelOne, error) {
	httpClient, err := uhttp.NewClient(ctx, uhttp.WithLogger(true, ctxzap.Extract(ctx)))
	if err != nil {
		return nil, err
	}

	clientUrl, err := url.Parse(baseUrl)
	if err != nil {
		return nil, err
	}
	clientUrl.Path = "/web/api/v2.1/"

	client := sentinelone.NewClient(httpClient, clientUrl.String(), token)

	return &SentinelOne{
		client:           client,
		useRBAC:          useRBAC,
		missingRBACTypes: missingRBACTypes(opts),
	}, nil
}
