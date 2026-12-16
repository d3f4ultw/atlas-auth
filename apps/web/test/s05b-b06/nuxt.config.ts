import { fileURLToPath } from 'node:url'
import { defineNuxtConfig } from 'nuxt/config'

const local = (name: string) => fileURLToPath(new URL(name, import.meta.url))

// Enabled only by the isolated B06 integration runner
export default defineNuxtConfig({
  hooks: {
    'pages:extend'(pages) {
      pages.push({ name: 'b06-operation-recovery-probe', path: '/admin/b06-recovery', file: local('./B06RecoveryProbe.vue') })
      pages.push({ name: 'b06-account-probe', path: '/b06-account-probe', file: local('./B06AccountProbe.vue') })
    },
  },
  vite: {
    cacheDir: '../../.git/s05b-b06-vite-cache',
    optimizeDeps: { force: true },
  },
})
