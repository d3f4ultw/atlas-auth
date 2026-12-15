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
    },
  },
  nitro: { plugins: [local('./counts.ts')] },
  vite: {
    cacheDir: '../../.git/s05a-vite-cache',
    optimizeDeps: { force: true },
  },
})
