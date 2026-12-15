package main

import (
	"context"
	"fmt"

	cfg "github.com/conductorone/baton-sentinel-one/pkg/config"
	"github.com/conductorone/baton-sentinel-one/pkg/connector"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/config"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/connectorrunner"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

var version = "dev"

func main() {
	ctx := context.Background()

	config.RunConnector(
		ctx,
		"baton-sentinel-one",
		version,
		cfg.Config,
		newConnector,
		connectorrunner.WithDefaultCapabilitiesConnectorBuilderV2(&connector.SentinelOne{}),
		connectorrunner.WithSessionStoreEnabled(),
	)
}

func newConnector(ctx context.Context, c *cfg.Sentinelone, _ *cli.ConnectorOpts) (connectorbuilder.ConnectorBuilderV2, []connectorbuilder.Opt, error) {
	l := ctxzap.Extract(ctx)

	baseURL := c.ManagementConsoleUrl
	if c.BaseUrl != "" {
		baseURL = c.BaseUrl
	}

	sentineloneConnector, err := connector.New(ctx, baseURL, c.ApiToken)
	if err != nil {
		l.Error("error creating connector", zap.Error(err))
		return nil, nil, fmt.Errorf("baton-sentinel-one: failed to create connector: %w", err)
	}

	return sentineloneConnector, nil, nil
}
