package connector

import (
	"context"
	"fmt"
	"net/url"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"google.golang.org/protobuf/proto"

	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

const limitKey = "limit"

type SentinelOne struct {
	client  *sentinelone.Client
	useRBAC bool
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

var _ connectorbuilder.ConnectorBuilderV2 = (*SentinelOne)(nil)

func (s *SentinelOne) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncerV2 {
	// role_assignment is registered whatever use-rbac says, so a sync filter naming it never fails
	// and the type set matches baton_capabilities.json; with the setting off it emits nothing.
	return []connectorbuilder.ResourceSyncerV2{
		accountBuilder(s.client, s.useRBAC),
		userBuilder(s.client),
		serviceUserBuilder(s.client),
		roleBuilder(s.client, s.useRBAC),
		siteBuilder(s.client, s.useRBAC),
		roleAssignmentBuilder(s.client, s.useRBAC),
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

// New returns the SentinelOne connector.
func New(ctx context.Context, baseUrl, token string, useRBAC bool) (*SentinelOne, error) {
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
		client:  client,
		useRBAC: useRBAC,
	}, nil
}
