# `baton-sentinel-one` [![Go Reference](https://pkg.go.dev/badge/github.com/conductorone/baton-sentinel-one.svg)](https://pkg.go.dev/github.com/conductorone/baton-sentinel-one) ![verify](https://github.com/conductorone/baton-sentinel-one/actions/workflows/verify.yaml/badge.svg)

`baton-sentinel-one` is a connector for SentinelOne built using the [Baton SDK](https://github.com/conductorone/baton-sdk). It communicates with the SentinelOne API to sync data about users, service users, sites, roles and accounts.
Check out [Baton](https://github.com/conductorone/baton-sdk) to learn more about the project in general.

# Getting Started

## Prerequisites

1. Access to SentinelOne management console.
2. API key and the management console url.

- management console url is used to call API endpoints to fetch data from SentinelOne. E.g https://some-url.sentinelone.net
- to create an API key go to your management console, click on your name in top right corner then select My User - Actions - Api Token Operations - Generate API Token

## brew

```
brew install conductorone/baton/baton conductorone/baton/baton-sentinel-one

BATON_API_TOKEN=sentinelOneApiToken BATON_MANAGEMENT_CONSOLE_URL=https://your-management-url.net baton-sentinel-one
baton resources
```

## docker

```
docker run --rm -v $(pwd):/out -e BATON_API_TOKEN=sentinelOneApiToken BATON_MANAGEMENT_CONSOLE_URL=https://your-management-url.net public.ecr.aws/conductorone/baton-sentinel-one:latest -f "/out/sync.c1z"
```

## source

```
git clone --depth 1 https://github.com/ConductorOne/baton-sdk && (cd baton-sdk && go install ./cmd/baton)
go install github.com/conductorone/baton-sentinel-one/cmd/baton-sentinel-one@main

BATON_API_TOKEN=sentinelOneApiToken BATON_MANAGEMENT_CONSOLE_URL=https://your-management-url.net baton-sentinel-one
baton resources
```

# Data Model

`baton-sentinel-one` will pull down information about the following SentinelOne resources:

- Accounts
- Users
- Service users
- Sites
- Roles
- Role assignments (only with `--use-rbac`)

It also supports account provisioning:

- Create console users. SentinelOne emails them an invitation only if Onboarding is enabled in the management console and SMTP is configured at the Global scope, so check both first: the connector sets no password. Each new user needs an email, a full name, a scope type (`account` or `site`), the account or site ID, and the ID of the user's first role on it.
- Delete console users

To provision, the API token must belong to a user with the Admin role at the highest scope you want to manage.

## RBAC role assignments (`--use-rbac`)

By default, role access is synced as role-level grants on the `account scope`, `site scope` and `tenant scope` entitlements of each role.

With `--use-rbac` (`BATON_USE_RBAC=true`), the connector instead syncs `role_assignment` resources, one per role held on a specific account or site (ID `<roleId>-<scopeId>`), each with an `assigned` entitlement granted to the users and service users holding that role there. In this mode:

- The legacy role entitlements and grants are no longer synced.
- Only role assignments held by at least one user or service user are synced.
- Tenant-scoped role assignments are not synced, because they have no account or site.
- The `assigned` entitlement can be granted and revoked for users and service users.

When it grants or revokes a role, for users and service users alike, the connector follows these rules:

- It assigns one role per account or site: granting a role replaces the user's existing role on that scope and reports the replaced grant to C1. The role assignments of a scope share an exclusion group, limited to the first 50 because the SDK fails a sync with larger groups.
- It doesn't change the user's level: granting a site-level role on an account-level user (or the reverse) fails, and so does any grant to a tenant-level user.
- When it revokes a user's last role, it moves the user to SentinelOne's predefined Viewer role on the same scope, so the user keeps read access there. The revoke is reported as successful, and the Viewer assignment appears in C1 after the next sync. **If the last role was a custom role with fewer permissions than Viewer, this increases the user's access.** To remove all access, delete the user instead.
- Revoking Viewer as the last role fails, and so does revoking the last role when the predefined Viewer role can't be found.
- If SentinelOne returns an account- or site-level user without any roles, grants and revokes for that user fail instead of risking their other roles.
- The API token needs permission to view and edit users and service users, and to view roles.
- Concurrent role changes for the same user, from C1 or the SentinelOne console, can overwrite each other. When SentinelOne reports a conflict (HTTP 409), the connector retries with the user's current roles, but not every overlap is reported.

The flag defaults to `false` on the command line and for existing connectors. C1 pre-fills it as enabled for new connectors.

Before turning it on for a connector that has already synced to C1, enable the **Role Assignment** resource type in C1 and keep **Account** and **Site** enabled. C1 does not add new resource types to an existing selection, and without all three types role access is removed and nothing replaces it. If you use `--sync-resource-types` with `role`, include `role_assignment`, `account` and `site` too; otherwise the sync fails in validation, even if those types are selected in C1.

# Contributing, Support and Issues

We started Baton because we were tired of taking screenshots and manually building spreadsheets. We welcome contributions, and ideas, no matter how small -- our goal is to make identity and permissions sprawl less painful for everyone. If you have questions, problems, or ideas: Please open a Github Issue!

See [CONTRIBUTING.md](https://github.com/ConductorOne/baton/blob/main/CONTRIBUTING.md) for more details.

# `baton-sentinel-one` Command Line Usage

```
baton-sentinel-one

Usage:
  baton-sentinel-one [flags]
  baton-sentinel-one [command]

Available Commands:
  capabilities       Get connector capabilities
  check-update       Check whether a newer stable connector release is available
  completion         Generate the autocompletion script for the specified shell
  config             Get the connector config schema
  health-check       Check the health of a running connector
  help               Help about any command

Flags:
      --api-token string                API token for your management console used to authenticate with SentinelOne API. ($BATON_API_TOKEN)
      --client-id string                The client ID used to authenticate with ConductorOne ($BATON_CLIENT_ID)
      --client-secret string            The client secret used to authenticate with ConductorOne ($BATON_CLIENT_SECRET)
  -f, --file string                     The path to the c1z file to sync with ($BATON_FILE) (default "sync.c1z")
  -h, --help                            help for baton-sentinel-one
      --log-format string               The output format for logs: json, console ($BATON_LOG_FORMAT) (default "json")
      --log-level string                The log level: debug, info, warn, error ($BATON_LOG_LEVEL) (default "info")
      --management-console-url string   Your management console url. ($BATON_MANAGEMENT_CONSOLE_URL)
      --use-rbac bool                   Sync the role each user holds on each account or site, and request or remove it. Replaces the account, site and tenant scope role entitlements, and their grant history ends. Roles held at the tenant level are not synced. ($BATON_USE_RBAC)
  -v, --version                         version for baton-sentinel-one

Use "baton-sentinel-one [command] --help" for more information about a command.
```
