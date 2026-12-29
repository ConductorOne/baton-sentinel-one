package config

import (
	"github.com/conductorone/baton-sdk/pkg/field"
)

var (
	APIToken = field.StringField(
		"api-token",
		field.WithDisplayName("API token"),
		field.WithDescription("API token for your management console used to authenticate with SentinelOne API."),
		field.WithPlaceholder("Your SentinelOne API token"),
		field.WithRequired(true),
		field.WithIsSecret(true),
	)

	ManagementConsoleURL = field.StringField(
		"management-console-url",
		field.WithDisplayName("SentinelOne base URL"),
		field.WithDescription("Your management console URL."),
		field.WithPlaceholder("Your SentinelOne base URL"),
		field.WithRequired(true),
	)

	BaseURLField = field.StringField(
		"base-url",
		field.WithDescription("Override the SentinelOne API URL (for testing)"),
		field.WithHidden(true),
		field.WithExportTarget(field.ExportTargetCLIOnly),
	)

	// The suggested value only pre-fills new connectors in the UI; existing configs without the key stay false.
	UseRBACField = field.BoolField(
		"use-rbac",
		field.WithDisplayName("Use RBAC role assignments"),
		field.WithDescription("Sync the role each user holds on each account or site, and request or remove it for console users. "+
			"Replaces the account, site and tenant scope role entitlements, and their grant history ends. Roles held at the tenant level are not synced."),
		field.WithDefaultValue(false),
		field.WithSuggestedValue(true),
	)
)

//go:generate go run ./gen
var Config = field.NewConfiguration(
	[]field.SchemaField{
		APIToken,
		ManagementConsoleURL,
		BaseURLField,
		UseRBACField,
	},
	field.WithConnectorDisplayName("SentinelOne"),
	field.WithHelpUrl("/docs/baton/sentinelone"),
	field.WithIconUrl("/static/app-icons/sentinelone.svg"),
)
