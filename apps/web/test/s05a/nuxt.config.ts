import { fileURLToPath } from 'node:url'
import { defineNuxtConfig } from 'nuxt/config'

const local = (name: string) => fileURLToPath(new URL(name, import.meta.url))

// Only enabled by the integration runner's explicit --extends flag
export default defineNuxtConfig({
  hooks: {
    'pages:extend'(pages) {
      pages.push({ name: 'probe-first', path: '/admin/probe-first', file: local('./S05aProbe.vue') })
      pages.push({ name: 'probe-second', path: '/admin/probe-second', file: local('./ProbeSecond.vue') })
      pages.push({ name: 'probe-delayed', path: '/admin/probe-delayed', file: local('./S05aDelayed.vue') })
      pages.push({ name: 'probe-entry', path: '/probe-entry', file: local('./S05aProbeEntry.vue') })
      if (process.env.S06A_A02_ACCEPTANCE === '1') return

      // Keep the A01 regression on its original isolated fixture routes
      for (let index = pages.length - 1; index >= 0; index--) {
        const page = pages[index]!
        if (page.path === '/admin' || page.path === '/admin/audit'
          || page.path === '/admin/users' || page.path.startsWith('/admin/users/:')) {
          pages.splice(index, 1)
        }
      }
      pages.push({ name: 'a01-users', path: '/admin/a01-users', file: local('./A01Users.vue') })
      pages.push({ name: 'a01-audit', path: '/admin/a01-audit', file: local('./A01Audit.vue') })
    },
  },
  nitro: { plugins: [local('./counts.ts')] },
  vite: {
    cacheDir: '../../.git/s05a-vite-cache',
    optimizeDeps: { force: true },
  },
})
