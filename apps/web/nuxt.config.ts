import type { IncomingMessage, ServerResponse } from 'node:http'
import tailwindcss from "@tailwindcss/vite"
import { CLIENT_IP_MODE_LOCAL_DEVELOPMENT } from './server/utils/client-ip'
import devIngressPeerProof from './server/utils/dev-ingress-peer-proof'

type DevViteServer = {
  readonly middlewares: {
    use(handler: (request: IncomingMessage, response: ServerResponse, next: () => void) => void): void
  }
}

const devIngressPeerPlugin = process.env.NODE_ENV === 'development'
  ? {
      name: 'atlas-dev-ingress-peer',
      configureServer(server: DevViteServer): void {
        server.middlewares.use((request, _response, next) => {
          Reflect.deleteProperty(request.headers, devIngressPeerProof.DEV_INGRESS_PEER_HEADER)
          Reflect.deleteProperty(request.headers, devIngressPeerProof.DEV_INGRESS_PEER_PROOF_HEADER)

          const peer = request.socket?.remoteAddress
          if (peer && process.env.NUXT_SECRET?.trim()) {
            request.headers[devIngressPeerProof.DEV_INGRESS_PEER_HEADER] = peer
            request.headers[devIngressPeerProof.DEV_INGRESS_PEER_PROOF_HEADER] = devIngressPeerProof.createDevIngressPeerProof(peer)
          }

          next()
        })
      },
    }
  : undefined

const clientIpRuntimeConfig = {
  clientIpMode: process.env.NUXT_CLIENT_IP_MODE ?? CLIENT_IP_MODE_LOCAL_DEVELOPMENT,
  trustedIngressCidrs: process.env.NUXT_TRUSTED_INGRESS_CIDRS ?? '',
} satisfies {
  readonly clientIpMode: string
  readonly trustedIngressCidrs: string
}

const publicDevHmrEnabled = process.env.NODE_ENV === 'development'
  && process.env.ATLAS_PUBLIC_DEV_HMR === 'true'

// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  // Nuxt 4: keep Nuxt 3-style folder layout (srcDir at project root,
  // app code under `app/`). See: https://nuxt.com/docs/4.x/getting-started/upgrade
  srcDir: '.',

  // Keep Nuxt's generated DEV state off the repository bind mount. This path
  // is relative to the Web root and lives in the existing node_modules volume.
  ...(process.env.NODE_ENV === 'development' ? {
    buildDir: 'node_modules/.cache/nuxt-build',
  } : {}),

  dir: {
    app: 'app',
  },

  app: {
    head: {
      link: [
        { rel: 'icon', href: '/favicon.ico' },
      ],
    },
  },

  css: ['~/assets/css/main.css', '~/app/design-system/utilities.css'],

  // Light is the fallback for users without a stored preference. Cookie
  // storage is SSR-readable so saved Dark/System choices survive reloads
  // without a client-only hydration correction.
  colorMode: {
    preference: 'light',
    fallback: 'light',
    storage: 'cookie',
    storageKey: 'nuxt-color-mode',
    classPrefix: '',
    classSuffix: '',
    dataValue: '',
  },

  vite: {
    plugins: [tailwindcss(), ...(devIngressPeerPlugin ? [devIngressPeerPlugin] : [])],
    optimizeDeps: {
      include: ['qrcode'],
    },
    server: {
      watch: {
        // Polling keeps HMR reliable for the Windows -> Podman/WSL bind mount.
        usePolling: process.env.NODE_ENV === 'development',
        interval: 300,
      },
      ...(process.env.NODE_ENV === 'development' ? {
        // Vite's versioned dependency URLs are mutable across DEV restarts;
        // never let the public DEV ingress cache those module responses.
        headers: {
          'Cache-Control': 'no-store',
        },
      } : {}),
      // The Cloudflare Tunnel terminates HTTPS and forwards the browser to
      // Nuxt's internal port 3001. These values are emitted only for the
      // explicit public fast-dev process; production builds keep the default
      // Vite configuration untouched. Nuxt's typed Vite surface exposes the
      // compatible hmr alias; Vite forwards these values to its WebSocket
      // server and the browser-side client.
      ...(publicDevHmrEnabled ? {
        // Vite rejects the public HTTPS Host header by default when the
        // development server is behind Cloudflare Tunnel.
        allowedHosts: ['app.atlasauth.xyz'],
        hmr: {
          protocol: 'wss',
          host: 'app.atlasauth.xyz',
          clientPort: 443,
        },
      } : {}),
    },
  },

  // Future-proof Nuxt compatibility date.
  compatibilityDate: '2026-01-01',

  i18n: {
    strategy: 'no_prefix',
    defaultLocale: 'en',
    langDir: 'locales',
    locales: [
      { code: 'en', language: 'en-US', name: 'English', file: 'en.json' },
      { code: 'es', language: 'es-MX', name: 'Español', file: 'es.json' },
    ],
    detectBrowserLanguage: {
      useCookie: true,
      cookieKey: 'i18n_locale',
      redirectOn: 'no prefix',
      fallbackLocale: 'en',
    },
    vueI18n: './i18n.config.ts',
  },

  devtools: {
    enabled: process.env.NODE_ENV !== 'production',
  },

  experimental: {
    buildCache: true,
  },

  turnstile: {
    siteKey: process.env.NUXT_PUBLIC_TURNSTILE_SITE_KEY || '',
  },

  auth: {
    isEnabled: true,
    disableServerSideAuth: false,
    // `AUTH_ORIGIN` must include the `/api/auth` path (e.g.
    // `http://localhost:3001/api/auth`) so that Sidebase's pathname extraction
    // yields `/api/auth` rather than `/`. When the pathname is `/`, the session
    // fetch route becomes `/session`; with `/api/auth` it correctly resolves to
    // `/api/auth/session`.
    originEnvKey: 'AUTH_ORIGIN',
    baseURL: '/api/auth',
    provider: {
      type: 'authjs',
      trustHost: true,
    },
    sessionRefresh: {
      enablePeriodically: false,
      enableOnWindowFocus: false,
    },
  },

  runtimeConfig: {
    // Server-only challenge-cookie namespace. The active value is supplied
    // at runtime through NUXT_AUTH_CHALLENGE_COOKIE_NAME.
    authChallengeCookieName: '',
    // Development-only browser bridge for the local OIDC provider. The
    // provider remains reachable to AuthServer through the Compose network;
    // browsers use a same-origin Web route so Windows/Podman port forwarding
    // is not part of the OAuth proof.
    localOAuthProviderBaseUrl: process.env.NUXT_LOCAL_OAUTH_PROVIDER_BASE_URL || '',
    // Server-only sensitive-action re-authentication challenge namespace.
    // The active value is supplied at runtime through
    // NUXT_SENSITIVE_REAUTH_COOKIE_NAME.
    sensitiveReauthCookieName: '',
    // Server-only values. In production, Nuxt ONLY applies runtime overrides
    // from `NUXT_`-prefixed environment variables that match these keys
    // (camelCase -> UPPER_SNAKE): NUXT_AUTH_SERVER_BASE_URL, NUXT_SECRET,
    // NUXT_WEB_DB_URL. Those canonical names are provided by
    // `.env.web.production` / the container environment.
    //
    // The `process.env` expressions below are build/dev-time defaults only.
    // The non-canonical names (NUXT_AUTHSERVER_BASE_URL, WEB_DATABASE_URL)
    // are legacy development fallbacks for existing local
    // `.env` files; production must use the canonical `NUXT_*` names.
    authServerBaseUrl: process.env.NUXT_AUTH_SERVER_BASE_URL || process.env.NUXT_AUTHSERVER_BASE_URL || '',
    secret: process.env.NUXT_SECRET,
    webDbUrl: process.env.NUXT_WEB_DB_URL || process.env.WEB_DATABASE_URL || '',
    // Deployment environment (development | staging | production). Read
    // from `APP_ENV` or `NODE_ENV` at build/dev time; overridable at
    // runtime via `NUXT_APP_ENV` for container/test environments that
    // cannot set `APP_ENV` in the process environment.
    appEnv: process.env.APP_ENV ?? process.env.NODE_ENV ?? '',
    clientIpMode: clientIpRuntimeConfig.clientIpMode,
    trustedIngressCidrs: clientIpRuntimeConfig.trustedIngressCidrs,
    // Public values are exposed to the browser.
    public: {
      appName: process.env.NUXT_PUBLIC_APP_NAME || 'Application',
      appLogo: '',
      appTagline: process.env.NUXT_PUBLIC_APP_TAGLINE || '',
      webUrl: process.env.NUXT_PUBLIC_WEB_URL || 'http://localhost:3001',
      postAuthRoute: '',
      turnstileSiteKey: process.env.NUXT_PUBLIC_TURNSTILE_SITE_KEY || '',
    },
  },

  routeRules: {
    '/**': {
      headers: {
        'Content-Security-Policy': "base-uri 'none'; default-src 'self'; frame-ancestors 'none'; frame-src 'self' https://challenges.cloudflare.com; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; img-src 'self' data: blob: https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; font-src 'self' data:; object-src 'none'",
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      },
    },
  },

  modules: [
    '@nuxtjs/i18n',
    '@nuxtjs/color-mode',
    '@nuxt/eslint',
    '@nuxt/image',
    '@nuxt/ui',
    '@sidebase/nuxt-auth',
    '@nuxtjs/turnstile',
    function disableVueRouterSfcRouteBlocksPlugin(_options, nuxt) {
      nuxt.hook('modules:done', () => {
        nuxt.hook('prepare:types', ({ tsConfig }) => {
          tsConfig.vueCompilerOptions ??= {}
          tsConfig.vueCompilerOptions.plugins = tsConfig.vueCompilerOptions.plugins?.filter(
            plugin => plugin !== 'vue-router/volar/sfc-route-blocks'
          ) ?? []
        })
      })
    },
  ],
})
