package connector

import (
	"context"
	"testing"

	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
)

func newTestSyncers(t *testing.T, ctx context.Context, url string, useRBAC bool) []connectorbuilder.ResourceSyncerV2 {
	t.Helper()
	c, err := New(ctx, url, "test-token", useRBAC, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.ResourceSyncers(ctx)
}

// resultsToken returns the next page token, tolerating nil results on error paths.
func resultsToken(r *rs.SyncOpResults) string {
	if r == nil {
		return ""
	}
	return r.NextPageToken
}
