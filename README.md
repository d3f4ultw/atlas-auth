# Atlas AuthServer

Monorepo de autenticación con un frontend Nuxt y un API en Rust.

## Requisitos

- Node.js 20 o superior
- pnpm 11.4.0
- Rust stable y `sqlx-cli`
- PostgreSQL 15 o superior
- Redis 7 o superior

## Instalación

```bash
pnpm install
```

Copia los archivos de ejemplo y completa únicamente los valores necesarios:

```bash
cp apps/api/.env.example apps/api/.env
cp apps/web/.env.example apps/web/.env
```

## Desarrollo

Frontend:

```bash
pnpm --filter web dev
```

API:

```bash
cd apps/api
cargo run
```

## Validación

```bash
pnpm lint
pnpm typecheck
pnpm build
```
