# Atlas AuthServer

Nuxt Web/BFF plus a Rust AuthServer API. Choose the smallest development mode
that exercises the behavior you need.

## Environment selector

- Fast Windows native: [development](docs/development.md#windows-native)
- WSL2 or Linux native: [development](docs/development.md#wsl2-native)
- Full local integration: [development](docs/development.md#local-podman-development)
- Local HTTPS/proxy: [local production-like](docs/local-production-like.md)
- Public OAuth/Turnstile/Cloudflare: [Cloudflare development](docs/cloudflare-development.md)
- VPS QA and production boundaries: [environments](docs/environments.md)

## Fast native quickstart

Requirements: Node.js `>=20`, pnpm `11.4.0`, Rust stable, and a development
PostgreSQL or SSH tunnel. Redis is optional and disabled by default.

```bash
pnpm install
cp .env.web.development.example apps/web/.env
cp .env.api.development.example apps/api/.env
pnpm --filter web dev
```

In another shell:

```bash
(cd apps/api && cargo run)
```

## Podman quickstart

Copy the three development examples, replace local-only placeholders, render,
then start the isolated stack:

```bash
cp .env.deployment.development.example .env.deployment.development
cp .env.web.development.example .env.web.development
cp .env.api.development.example .env.api.development
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development -f compose.development.example.yaml config
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development -f compose.development.example.yaml up --build
```

Read the detailed guides before using PostgreSQL tunnels, Caddy, or Cloudflare.
Never use production environment files, databases, volumes, networks, ports,
secrets, or Cloudflare configuration for development.

## Validation

```bash
pnpm lint
pnpm typecheck
pnpm build
cd apps/api && cargo check && cargo test
```

See [testing](docs/testing.md), [PostgreSQL development](docs/postgres-development.md),
and [troubleshooting](docs/troubleshooting.md) for the complete contracts,
including clean database bootstrap and reset.
