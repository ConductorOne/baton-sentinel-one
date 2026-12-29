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
		field.WithDescription("Sync role assignments as scope-binding resources (role on account/site) instead of role-level grants, "+
			"so you can review access by role and by account or site in C1. "+
			"Roles held at the tenant level are not synced. "+
			"Requesting or removing a role assignment through C1 is not available. "+
			"When enabled, the legacy 'account/site/tenant scope' role entitlements are no longer synced and their grant history ends."),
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
