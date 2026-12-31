package connector

import (
	"context"
	"fmt"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
)

const (
	accountsFilter = "accountIds"
	sitesFilter    = "siteIds"
	rolesFilter    = "roleIds"
	cursor         = "cursor"
)

func annotationsForUserResourceType() annotations.Annotations {
	annos := annotations.Annotations{}
	annos.Update(&v2.SkipEntitlementsAndGrants{})
	return annos
}

func parsePageToken(i string, resourceID *v2.ResourceId) (*pagination.Bag, string, error) {
	b := &pagination.Bag{}
	err := b.Unmarshal(i)
	if err != nil {
		return nil, "", err
	}

	if b.Current() == nil {
		b.Push(pagination.PageState{
			ResourceTypeID: resourceID.ResourceType,
			ResourceID:     resourceID.Resource,
		})
	}

	return b, b.PageToken(), nil
}

// firstEmissions returns the resources that no earlier page of this sync emitted, once each.
//
// The session store keeps the token of the page that first emitted each resource, not just its ID: a retried
// page runs with the same token, so it returns the same resources again instead of finding its own IDs and
// skipping them, which C1 would read as deletions.
func firstEmissions(ctx context.Context, store sessions.SessionStore, pageToken string, resources []*v2.Resource) ([]*v2.Resource, error) {
	keys := make([]string, 0, len(resources))
	byKey := make(map[string]*v2.Resource, len(resources))
	for _, r := range resources {
		key := "emitted:" + r.GetId().GetResourceType() + ":" + r.GetId().GetResource()
		if _, ok := byKey[key]; ok {
			continue
		}
		byKey[key] = r
		keys = append(keys, key)
	}

	emittedBy, err := session.GetManyJSON[string](ctx, store, keys)
	if err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: failed to read emitted resources from the session store: %w", err)
	}

	var rv []*v2.Resource
	added := make(map[string]string)
	for _, key := range keys {
		firstToken, ok := emittedBy[key]
		if ok && firstToken != pageToken {
			continue
		}
		if !ok {
			added[key] = pageToken
		}
		rv = append(rv, byKey[key])
	}

	if err := session.SetManyJSON(ctx, store, added); err != nil {
		return nil, fmt.Errorf("baton-sentinel-one: failed to save emitted resources to the session store: %w", err)
	}
	return rv, nil
}

func splitFullName(name string) (string, string) {
	names := strings.SplitN(name, " ", 2)
	var firstName, lastName string

	switch len(names) {
	case 1:
		firstName = names[0]
	case 2:
		firstName = names[0]
		lastName = names[1]
	}

	return firstName, lastName
}
