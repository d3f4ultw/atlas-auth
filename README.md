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
   ├── web PostgreSQL
   │  http://127.0.0.1:3000
   ▼
Rust AuthServer API :3000
   └── auth PostgreSQL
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

- Node.js compatible con `^22.22.3 || ^24.15.0 || >=26.0.0`; se validó Node.js `24.22.1`;
- pnpm `12.25.1`;
- Rust estable `>=1.88` para ejecutar el API nativamente; se validó Rust `1.100.0`;
- Podman y un proveedor compatible con Compose para el entorno en contenedores;
- PostgreSQL 19 local o acceso a una base de datos PostgreSQL 19 de desarrollo
  para el modo nativo.

PostgreSQL 19 es la versión requerida para las bases Auth y Web, las pruebas,
los entornos y los snapshots del repositorio. PostgreSQL 16 dejó de ser una
versión soportada. Consulta [la instalación nativa](docs/native-setup.md)
para los contratos de migración, privilegios y generación de esquemas.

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

Para una máquina nueva, sigue primero la [instalación nativa](docs/native-setup.md).
La guía prepara PostgreSQL 19, separa las credenciales de migración y runtime,
aplica las 28 migraciones del API y las seis del Web, y configura secretos
locales. El API no crea ni migra la base de datos al iniciar.

Instala las dependencias desde la raíz con el lockfile del proyecto:

```bash
SHARP_IGNORE_GLOBAL_LIBVIPS=1 pnpm install --frozen-lockfile
```

Inicia el Web:

```bash
pnpm --filter web dev
```

En otra terminal inicia el API:

```bash
(cd apps/api && cargo run --locked --bin api)
```

Abre <http://localhost:3001>. Este modo necesita PostgreSQL disponible según
el `DATABASE_URL` de `apps/api/.env` y el `NUXT_WEB_DB_URL` de
`apps/web/.env`.

## Desarrollo con Podman

Este modo levanta un stack separado con Web, API, dos PostgreSQL, una red y
volúmenes exclusivos de desarrollo.

Los manifests fijan `PGDATA=/var/lib/postgresql/data` de forma explícita y
conservan las rutas y los nombres de los volúmenes existentes. Esta selección
explícita evita usar el nuevo directorio predeterminado de la imagen fuera del
montaje existente. Los datos creados con PostgreSQL 16 requieren una actualización
de versión mayor autorizada por separado, con respaldo y recuperación verificados,
antes de iniciar estos manifests. Cambiar la imagen no actualiza los datos;
no elimines ni reinicialices los volúmenes para resolver una incompatibilidad.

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
`.env.web.production`, `.env.api.production` y `compose.yaml`. La conexión
privada Web→API usa `https://api:3000` y requiere un certificado de servidor
con `api` en el DNS SAN. Monta el certificado/cadena y clave solo en API, y el
bundle de CA solo en Web, con montajes de solo lectura desde fuentes
administradas fuera del checkout, el contexto de build y las imágenes. El
archivo `.env.api.production` configura `AUTH_API_TLS_CERT_FILE` y
`AUTH_API_TLS_KEY_FILE`; `.env.web.production` configura
`NUXT_AUTH_SERVER_BASE_URL` y `NUXT_AUTH_SERVER_CA_FILE`. Los sondeos de
producción validan la CA, el nombre `api`, la disponibilidad de PostgreSQL y
la huella del API. El sondeo transitorio recibe únicamente el bundle de CA
como material TLS.

Coordina la primera activación con el operador. Confirma la topología
efectiva, el emisor, los permisos de los montajes en Podman rootless y la
recuperación del par API/Web. Durante la ventana de mantenimiento, bloquea
el tráfico que lleva credenciales hasta verificar el API y recrear Web con
el origen y la CA previstos. Un despliegue de Web requiere un API que ya
responda por TLS con esa CA. Un despliegue solo de API requiere la versión
compatible de Web en ejecución y un sondeo verificado desde ese servicio.

Para renovar el certificado, prepara y valida la cadena y la clave como
un par antes de recrear el API. Si cambia el emisor, instala primero ambas
CA en Web y en los sondeos, luego cambia el certificado del API. Verifica
una conexión desde un pool de Web recreado y retira la CA anterior al cierre
de la ventana de recuperación. Asigna un responsable para vigilar la
expiración y fija un umbral de renovación. Para recuperar el servicio,
usa un par compatible con TLS y certificados vigentes y autorizados.
Cuando el flujo de GitHub Actions ejecuta `/usr/local/bin/deploy-atlas-auth`,
la raíz de aplicación predeterminada es `/usr/local`; los scripts de soporte,
incluidos `scripts/deployment-config.sh`, `scripts/atlas-podman` y
`scripts/deployment-preflight.mjs` y `scripts/deployment-api-probe.mjs`,
deben estar bajo `/usr/local/scripts/`
junto con los demás helpers ya usados por el despliegue. Si la aplicación está
en otra ruta, configura `DEPLOYMENT_APP_DIR` en el entorno del ejecutable.

Usa Linux, Bash 4 o posterior, una versión de Node.js admitida por `package.json`, Git, `/proc` y las
utilidades GNU usadas por los scripts (`stat -c`, `sha256sum`, `awk`, `date`,
`grep`, `mktemp`, `rm`, `mkdir`, `cut` y `tr`). Ejecuta el despliegue como el
usuario no privilegiado que posee su almacén local de Podman. Ese usuario debe
tener configurados los rangos de `/etc/subuid` y `/etc/subgid` y los ayudantes
de mapeo de UID/GID que requiera Podman.

El runtime requerido es Podman local en modo rootless, con redes que permitan
resolución DNS entre contenedores y publicación de puertos. También se requiere
el ejecutable `podman-compose` en `PATH`, con Python 3.9 o posterior, PyYAML y
python-dotenv. Los despliegues `api` y `all` requieren Podman 3.4.3 o posterior
para el contrato de secretos respaldados por archivos y montajes con destino,
UID, GID y modo durante la migración; el objetivo `web` no crea ese secreto. El
preflight comprueba las
opciones CLI requeridas de Podman y `podman-compose`, el modo rootless, el
archivo de entorno, el proyecto y la ruta del wrapper local de Podman. Un
proveedor que no exponga las capacidades requeridas falla antes de `git pull`,
la migración o la reconstrucción de imágenes. No se cambia automáticamente a
Docker ni a otro runtime.

Los overrides `DEPLOYMENT_APP_DIR` relativos se resuelven desde la raíz
predeterminada derivada del script instalado; `DEPLOYMENT_ENV_FILE`,
`ATLAS_RELEASE_DIR` y las rutas relativas del archivo `.env.deployment` se
resuelven desde la raíz de aplicación. Los argumentos relativos de manifiesto
de `atlas-release verify`, `export` y `promote` también se resuelven desde esa
raíz. Por ejemplo, `compose.yaml` y
`.env.api.production` pueden permanecer relativos a `/usr/local` aunque el
comando se invoque desde otro directorio. Los archivos privados y sus valores
siguen siendo específicos del servidor.

`deploy-atlas-auth` ejecuta `scripts/deployment-preflight.mjs` después de
actualizar el checkout y antes de construir imágenes o ejecutar migraciones.
Para ejecutarlo manualmente, renderiza primero la configuración efectiva con
el mismo `podman-compose`, `--env-file`, proyecto y archivo Compose; después
pasa el archivo renderizado, Compose, env files, puerto Web y réplicas a Node:

```bash
node "$APP_DIR/scripts/deployment-preflight.mjs" \
  --compose-config "$RENDERED_COMPOSE" \
  --compose-file "$APP_DIR/compose.yaml" \
  --api-env "$APP_DIR/.env.api.production" \
  --web-env "$APP_DIR/.env.web.production" \
  --expected-web-port "$DEPLOYMENT_WEB_HOST_PORT" \
  --api-replicas "${DEPLOYMENT_API_REPLICAS:-1}"
```

Si falta `podman-compose`, agrégalo al `PATH` del usuario de despliegue. Si el
preflight informa que Podman no es rootless, revisa la sesión del usuario y sus
rangos de UID/GID. Si faltan opciones, usa una versión del proveedor que las
exponga; conserva el proveedor configurado en el servidor. Los errores de
configuración de servicios deben corregirse en `compose.yaml` o en sus env
files, sin pasar credenciales como argumentos del proceso.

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
- [PostgreSQL e instalación nativa](docs/native-setup.md);
- [Pruebas](docs/testing.md);
- [Troubleshooting](docs/troubleshooting.md);
- [Cloudflare QA](docs/cloudflare-development.md).
