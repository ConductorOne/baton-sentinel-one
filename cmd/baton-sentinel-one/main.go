package main

import (
	"context"
	"fmt"

	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/config"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/connectorrunner"
	cfg "github.com/conductorone/baton-sentinel-one/pkg/config"
	"github.com/conductorone/baton-sentinel-one/pkg/connector"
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
		connectorrunner.WithDefaultCapabilitiesConnectorBuilderV2(connector.NewForCapabilities()),
		connectorrunner.WithSessionStoreEnabled(),
	)
}

func newConnector(ctx context.Context, c *cfg.Sentinelone, opts *cli.ConnectorOpts) (connectorbuilder.ConnectorBuilderV2, []connectorbuilder.Opt, error) {
	baseURL := c.ManagementConsoleUrl
	if c.BaseUrl != "" {
		baseURL = c.BaseUrl
	}

	sentineloneConnector, err := connector.New(ctx, baseURL, c.ApiToken, c.UseRbac, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-sentinel-one: failed to create connector: %w", err)
	}

	return sentineloneConnector, nil, nil
}
