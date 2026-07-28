// Minimal Nitro health-check endpoint.
// GET /api/health -> { status: 'ok', service: 'advanced-auth-web' }
export default defineEventHandler(() => ({
  status: 'ok',
  service: 'advanced-auth-web',
}))