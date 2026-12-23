package connector

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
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

// seenPageToken wraps a pagination bag with the IDs already emitted, so resources discovered
// on several pages are emitted only once per sync.
type seenPageToken struct {
	Bag  string   `json:"bag"`
	Seen []string `json:"seen,omitempty"`
}

func parseSeenPageToken(token string, resourceID *v2.ResourceId) (*pagination.Bag, string, map[string]struct{}, error) {
	seen := map[string]struct{}{}
	bagToken := token
	if token != "" {
		var wrapped seenPageToken
		// Tokens issued before the wrapper existed are plain bags, which have no "bag" key.
		if err := json.Unmarshal([]byte(token), &wrapped); err == nil && wrapped.Bag != "" {
			bagToken = wrapped.Bag
			for _, id := range wrapped.Seen {
				seen[id] = struct{}{}
			}
		}
	}

	bag, page, err := parsePageToken(bagToken, resourceID)
	if err != nil {
		return nil, "", nil, err
	}
	return bag, page, seen, nil
}

func marshalSeenPageToken(bag *pagination.Bag, seen map[string]struct{}) (string, error) {
	bagToken, err := bag.Marshal()
	if err != nil {
		return "", err
	}
	if bagToken == "" {
		return "", nil
	}

	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out, err := json.Marshal(seenPageToken{Bag: bagToken, Seen: ids})
	if err != nil {
		return "", fmt.Errorf("baton-sentinel-one: failed to marshal page token: %w", err)
	}
	return string(out), nil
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
