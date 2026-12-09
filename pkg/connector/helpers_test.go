package connector

import (
	"context"
	"testing"

	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
)

func newTestSyncers(t *testing.T, ctx context.Context, url string, useRBAC bool) []connectorbuilder.ResourceSyncerV2 {
	t.Helper()
	c, err := New(ctx, url, "test-token", useRBAC)
	if err != nil {
		t.Fatal(err)
	}
	return c.ResourceSyncers(ctx)
}
