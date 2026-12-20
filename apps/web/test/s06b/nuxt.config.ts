import { fileURLToPath } from 'node:url'
import { defineNuxtConfig } from 'nuxt/config'
import { useNuxt } from 'nuxt/kit'

const local = (name: string) => fileURLToPath(new URL(name, import.meta.url))

// The isolated browser runner is the only consumer of this explicit test route
export default defineNuxtConfig({
  devtools: { enabled: false },
  hooks: {
    'modules:before'() {
      // The inherited app opts into devtools in development
      useNuxt().options.devtools = { enabled: false }
    },
    'pages:extend'(pages) {
      pages.push({ name: 's06b-action-modal-test', path: '/admin/s06b-action-modal-test', file: local('./ActionModalTest.vue') })
    },
  },
  vite: { cacheDir: '../../.git/s06b-vite-cache' },
})
