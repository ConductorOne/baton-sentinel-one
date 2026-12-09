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

It also supports provisioning:

- Create console users (SentinelOne sends an invitation email) and delete them
- Grant and revoke a role on a specific account (`account:<accountId>` entitlement) or site (`site:<siteId>` entitlement)

The legacy `account scope`, `site scope` and `tenant scope` role entitlements are sync-only. To provision, the API token must belong to a user with the Admin role at the highest scope you want to manage.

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
  -v, --version                         version for baton-sentinel-one

Use "baton-sentinel-one [command] --help" for more information about a command.
```
