package connector

import (
	"context"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sentinel-one/pkg/sentinelone"
)

var _ connectorbuilder.ResourceSyncerV2 = (*serviceUserResourceType)(nil)

type serviceUserResourceType struct {
	resourceType *v2.ResourceType
	client       *sentinelone.Client
}

func (s *serviceUserResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return s.resourceType
}

// Create a new connector resource for a SentinelOne service user.
func serviceUserResource(serviceUser *sentinelone.ServiceUser, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	firstName, lastName := splitFullName(serviceUser.Name)

	profile := map[string]interface{}{
		"first_name": firstName,
		"last_name":  lastName,
		"user_id":    serviceUser.ID,
	}

	userTraitOptions := []rs.UserTraitOption{
		rs.WithAccountType(v2.UserTrait_ACCOUNT_TYPE_SERVICE),
	}

	ret, err := rs.NewUserResource(
		serviceUser.Name,
		resourceTypeServiceUser,
		serviceUser.ID,
		userTraitOptions,
		rs.WithResourceProfile(profile),
		rs.WithResourceStatus(v2.Status_RESOURCE_STATUS_UNSPECIFIED, ""),
		rs.WithParentResourceID(parentResourceID),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

// List follows the same parent rules as user List: account-scoped service users under their accounts,
// all others, and those with no listed account, once at the top level.
func (s *serviceUserResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	bag, page, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeServiceUser.Id})
	if err != nil {
		return nil, nil, err
	}

	params := sentinelone.ParamsMap{cursor: page}
	if parentId != nil {
		params[accountsFilter] = parentId.Resource
	}

	users, nextCursor, err := s.client.GetServiceUsers(ctx, params)
	if err != nil {
		return nil, nil, err
	}

	pageToken, err := bag.NextToken(nextCursor)
	if err != nil {
		return nil, nil, err
	}

	accounts, err := accountsForTopLevel(ctx, s.client, parentId)
	if err != nil {
		return nil, nil, err
	}

	var rv []*v2.Resource
	for _, serviceUser := range users {
		if !belongsToListParent(serviceUser.Scope, serviceUser.ScopeRoles, parentId, accounts) {
			continue
		}
		serviceUserCopy := serviceUser
		sur, err := serviceUserResource(&serviceUserCopy, parentId)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, sur)
	}

	return rv, &rs.SyncOpResults{NextPageToken: pageToken}, nil
}

func (s *serviceUserResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, &rs.SyncOpResults{}, nil
}

func (s *serviceUserResourceType) Grants(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, &rs.SyncOpResults{}, nil
}

func serviceUserBuilder(client *sentinelone.Client) *serviceUserResourceType {
	return &serviceUserResourceType{
		resourceType: resourceTypeServiceUser,
		client:       client,
	}
}
