---
title: Development
---

# Development

## Local checks

```text
gofmt -w ./cmd ./internal
go test -race ./...
go vet ./...
golangci-lint run --timeout=5m
```

The repository uses the version 2 format in `.golangci.yml`. The configuration
enables security checks through `gosec` and keeps the default static checks.

Run `bash integration/assurance/run.sh` for the local concurrency, fuzz,
recovery, and load checks. See the [assurance report](assurance.md) for what
the test covers and how to read the performance results.

## Local configuration

Copy `.env.example`, create a random 32-byte base64 key, and set the upstream
IdP URL. Use `IDMUX_ENV=development` only when testing over plain HTTP.

## Contribution rule

Keep the proxy provider-neutral. A new IdP integration must not add password,
token, JWT, or business logic to the core proxy. Add a focused test for every
new routing or cookie rule.

## Local containers

Set a Keycloak image pinned by digest and a generated base64 key before
starting the example stack. This is the image used by the browser test:

```text
export KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3
export IDMUX_ENCRYPTION_KEY="$(openssl rand -base64 32)"
docker compose -f deploy/docker-compose.example.yml up --build
```

After building the local image, scan it before using it:

```text
trivy image --severity HIGH,CRITICAL --ignore-unfixed idmux-proxy:local
```

## Browser integration

See the [Keycloak OIDC profile](keycloak-oidc.md) to run the two-account
Chromium test with a real Keycloak server and two local IdMux processes.
