# Atlas AuthServer

Aplicación fullstack de autenticación formada por un Web/BFF en Nuxt 4 y un
AuthServer API en Rust, dentro de un monorepo administrado con pnpm.

El navegador se comunica con el BFF de Nuxt. El BFF se comunica con el API de
Rust, y cada servicio usa su propia base de datos PostgreSQL.

```text
Browser
   │
   ▼
Nuxt Web / BFF :3001
   │  http://api:3000
   ▼
Rust AuthServer API :3000
   ├── auth PostgreSQL
   └── web PostgreSQL
```

## Modos de ejecución

| Modo | Configuración principal | Uso |
| --- | --- | --- |
| Desarrollo nativo | `apps/web`, `apps/api` | Iteración rápida con procesos locales |
| Desarrollo con Podman | `compose.development.yaml` | Web, API y dos PostgreSQL aislados |
| Producción | `compose.yaml` | Despliegue en VPS con imágenes y recursos reales |
| HTTPS local | `Caddyfile.development` | Probar cookies, proxy y URLs HTTPS localmente |

Los `Containerfile.*.development` son únicamente para desarrollo. Los
`Containerfile.api` y `Containerfile.web` generan las imágenes de producción.

## Requisitos

- Node.js `>=20`;
- pnpm `11.4.0`;
- Rust estable para ejecutar el API nativamente;
- Podman y un proveedor compatible con Compose para el entorno en contenedores;
- PostgreSQL local o acceso a una base de datos de desarrollo para el modo nativo.

Redis es opcional y está desactivado por defecto durante el desarrollo.

## Finales de línea

El repositorio define sus archivos de scripts, Containerfiles, Compose y Caddy
con finales de línea LF mediante `.gitattributes`. Esto evita que
`core.autocrlf=true` en Windows los convierta a CRLF y cause errores al
ejecutarlos en WSL, Podman Desktop o contenedores Linux.

## Variables de entorno

Los valores reales son locales o pertenecen al servidor y no deben subirse a
GitHub. Los templates reutilizables están en `env-example/`.

### Desarrollo

Archivos activos que leen los servicios:

- `apps/web/.env` — configuración del Web/BFF;
- `apps/api/.env` — configuración del AuthServer API;
- `.env.deployment.development` — nombres, puertos, red y volúmenes del stack.

Crear los archivos desde los templates:

```bash
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
cp env-example/.env.deployment.development.example .env.deployment.development
```

Completa los secretos y las credenciales locales antes de iniciar los
servicios. Los archivos `.env` resultantes están ignorados por Git.

### Producción

El despliegue usa estos archivos privados:

- `.env.deployment`;
- `.env.web.production`;
- `.env.api.production`;
- `compose.yaml`.

Sus templates sin secretos están en `env-example/`:

- `.env.deployment.example`;
- `.env.web.production.example`;
- `.env.api.production.example`.

`compose.yaml` requiere una red externa y los valores de producción ya
configurados. No lo uses para desarrollo local ni reutilices sus bases de datos,
volúmenes, puertos o secretos.

## Desarrollo nativo

Instala las dependencias desde la raíz:

```bash
pnpm install
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
```

Inicia el Web:

```bash
pnpm --filter web dev
```

En otra terminal inicia el API:

```bash
(cd apps/api && cargo run)
```

Abre <http://localhost:3001>. Este modo necesita PostgreSQL disponible según
el `DATABASE_URL` de `apps/api/.env` y el `NUXT_WEB_DB_URL` de
`apps/web/.env`.

## Desarrollo con Podman

Este modo levanta un stack separado con Web, API, dos PostgreSQL, una red y
volúmenes exclusivos de desarrollo.

1. Copia los templates:

   ```bash
   cp env-example/.env.deployment.development.example .env.deployment.development
   cp env-example/.env.web.development.example apps/web/.env
   cp env-example/.env.api.development.example apps/api/.env
   ```

2. Edita `.env.deployment.development` y define las contraseñas locales de
   PostgreSQL. Mantén consistentes los valores que correspondan en tus archivos
   de servicio.

3. Revisa la configuración renderizada:

   ```bash
   podman compose --env-file .env.deployment.development \
     -p atlas-auth-development \
     -f compose.development.yaml config
   ```

4. Levanta los contenedores:

   ```bash
   podman compose --env-file .env.deployment.development \
     -p atlas-auth-development \
     -f compose.development.yaml up --build -d
   ```

Servicios y puertos predeterminados:

| Servicio | Puerto del host |
| --- | ---: |
| Web | `3101` |
| API | `3100` |
| Auth PostgreSQL | `15433` |
| Web PostgreSQL | `15434` |

Comprobaciones rápidas:

```bash
curl http://127.0.0.1:3101/api/health
curl http://127.0.0.1:3100/api/health
```

Detén únicamente este proyecto:

```bash
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development \
  -f compose.development.yaml down
```

No uses `down --volumes` ni comandos globales de prune si quieres conservar
los datos y cachés de desarrollo.

## HTTPS local con Caddy

Después de iniciar el stack de desarrollo, `Caddyfile.development` puede
publicar el Web mediante `https://app.localhost:3443`:

```bash
export DEV_WEB_PORT=3101
caddy validate --config Caddyfile.development --adapter caddyfile
caddy run --config Caddyfile.development --adapter caddyfile
```

Consulta [la guía de HTTPS local](docs/local-production-like.md) para el
certificado local, resolución de `app.localhost` y pruebas de cookies.

## Producción

La producción debe ejecutarse en el VPS configurado para este proyecto. El
script `scripts/deploy-atlas-auth` valida la configuración, calcula la huella
del código del API, construye las imágenes, conserva rollback y recrea los
servicios en el orden correcto.

El flujo de producción necesita los archivos privados `.env.deployment`,
`.env.web.production`, `.env.api.production` y `compose.yaml`. Esos archivos
se provisionan en el servidor y se mantienen fuera del repositorio público.

No ejecutes el despliegue de producción para desarrollo local. Para revisar los
límites entre entornos consulta [Environments](docs/environments.md).

## Validación

Comandos habituales del proyecto:

```bash
pnpm lint
pnpm typecheck
pnpm build
(cd apps/api && cargo check && cargo test)
```

Para las validaciones de esquemas, PostgreSQL, troubleshooting y los demás
flujos consulta:

- [Desarrollo](docs/development.md);
- [PostgreSQL en desarrollo](docs/postgres-development.md);
- [Pruebas](docs/testing.md);
- [Troubleshooting](docs/troubleshooting.md);
- [Cloudflare QA](docs/cloudflare-development.md).

## Seguridad

- No subas archivos `.env` reales ni credenciales a GitHub.
- Usa solamente templates sanitizados de `env-example/` para iniciar una copia
  nueva del proyecto.
- No mezcles redes, volúmenes, puertos, bases de datos ni secretos entre
  desarrollo y producción.
- En producción usa secretos aleatorios y configura el modo de client IP
  `trusted-header` con los CIDR reales del proxy de entrada.
