package connector

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
)

// testSessionStore is an in-memory session store. Like the real one, it rejects empty keys.
type testSessionStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

var _ sessions.SessionStore = (*testSessionStore)(nil)

func newTestSessionStore() *testSessionStore {
	return &testSessionStore{data: map[string][]byte{}}
}

func (s *testSessionStore) Get(ctx context.Context, key string, opt ...sessions.SessionStoreOption) ([]byte, bool, error) {
	got, _, err := s.GetMany(ctx, []string{key}, opt...)
	v, ok := got[key]
	return v, ok, err
}

func (s *testSessionStore) GetMany(_ context.Context, keys []string, _ ...sessions.SessionStoreOption) (map[string][]byte, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for _, k := range keys {
		if k == "" {
			return nil, nil, errors.New("empty session key")
		}
		if v, ok := s.data[k]; ok {
			out[k] = v
		}
	}
	return out, nil, nil
}

func (s *testSessionStore) Set(ctx context.Context, key string, value []byte, opt ...sessions.SessionStoreOption) error {
	return s.SetMany(ctx, map[string][]byte{key: value}, opt...)
}

func (s *testSessionStore) SetMany(_ context.Context, values map[string][]byte, _ ...sessions.SessionStoreOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range values {
		if k == "" {
			return errors.New("empty session key")
		}
		s.data[k] = v
	}
	return nil
}

func (s *testSessionStore) Delete(_ context.Context, key string, _ ...sessions.SessionStoreOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *testSessionStore) Clear(_ context.Context, _ ...sessions.SessionStoreOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.data)
	return nil
}

func (s *testSessionStore) GetAll(_ context.Context, _ string, _ ...sessions.SessionStoreOption) (map[string][]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.data), "", nil
}

func emittedIDs(resources []*v2.Resource) []string {
	ids := make([]string, 0, len(resources))
	for _, r := range resources {
		ids = append(ids, r.Id.Resource)
	}
	return ids
}

// Each ID is emitted once across pages, page tokens carry no emitted IDs, and a retried page
// returns the same resources as the first attempt.
func TestListEmitsEachResourceOnce(t *testing.T) {
	ctx := t.Context()
	srv := newRBACFixtureServer(t)

	tests := []struct {
		name    string
		useRBAC bool
		typeID  string
		parent  *v2.ResourceId
		want    []string
	}{
		{"rbac roles", true, resourceTypeRole.Id, nil, []string{"r1", "r2", "r3"}},
		{"role assignments", true, resourceTypeRoleAssignment.Id, &v2.ResourceId{ResourceType: resourceTypeAccount.Id, Resource: "1002"}, []string{"r1-1002", "r3-1002"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var syncer connectorbuilder.ResourceSyncerV2
			for _, s := range newTestSyncers(t, ctx, srv.URL, tt.useRBAC) {
				if s.ResourceType(ctx).Id == tt.typeID {
					syncer = s
				}
			}

			store := newTestSessionStore()
			var got []string
			token := ""
			for i := 0; ; i++ {
				if i > 100 {
					t.Fatal("pagination did not terminate")
				}
				opts := rs.SyncOpAttrs{Session: store, PageToken: pagination.Token{Token: token}}
				page, results, err := syncer.List(ctx, tt.parent, opts)
				if err != nil {
					t.Fatal(err)
				}
				retried, _, err := syncer.List(ctx, tt.parent, opts)
				if err != nil {
					t.Fatal(err)
				}
				if a, b := emittedIDs(page), emittedIDs(retried); !slices.Equal(a, b) {
					t.Errorf("retried page returned %v, want %v", b, a)
				}
				got = append(got, emittedIDs(page)...)

				token = results.NextPageToken
				if token == "" {
					break
				}
				for _, id := range got {
					if strings.Contains(token, `"`+id+`"`) {
						t.Errorf("page token carries emitted ID %s: %s", id, token)
					}
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("emitted %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFirstEmissionsAcceptsEmptyID(t *testing.T) {
	// Legacy mode keys an unnamed scope role by its scope ID, which may be missing.
	r := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeRole.Id}}
	got, err := firstEmissions(t.Context(), newTestSessionStore(), "", []*v2.Resource{r, r})
	if err != nil || len(got) != 1 {
		t.Errorf("got %d resources, err %v; want 1", len(got), err)
	}
}

// The default sync must not depend on the session store.
func TestLegacyRoleListWithoutSessionStore(t *testing.T) {
	ctx := t.Context()
	srv := newRBACFixtureServer(t)
	for _, s := range newTestSyncers(t, ctx, srv.URL, false) {
		if s.ResourceType(ctx).Id != resourceTypeRole.Id {
			continue
		}
		var got []string
		token := ""
		for range 100 {
			page, results, err := s.List(ctx, nil, rs.SyncOpAttrs{Session: &session.NoOpSessionStore{}, PageToken: pagination.Token{Token: token}})
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, emittedIDs(page)...)
			if token = results.NextPageToken; token == "" {
				break
			}
		}
		slices.Sort(got)
		if want := []string{"1002", "r1", "r2"}; !slices.Equal(slices.Compact(got), want) {
			t.Errorf("emitted %v, want %v", got, want)
		}
	}
}

func TestListReturnsSessionErrors(t *testing.T) {
	ctx := t.Context()
	srv := newRBACFixtureServer(t)
	for _, s := range newTestSyncers(t, ctx, srv.URL, true) {
		if s.ResourceType(ctx).Id != resourceTypeRole.Id {
			continue
		}
		_, _, err := s.List(ctx, nil, rs.SyncOpAttrs{Session: &session.NoOpSessionStore{}})
		if !errors.Is(err, session.ErrSessionStoreDisabled) {
			t.Errorf("List error = %v, want ErrSessionStoreDisabled", err)
		}
	}
}
