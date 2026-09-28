// Minimal Nitro health-check endpoint.
const SERVICE_NAME = 'web'


// GET /api/health -> { status: 'ok', service: SERVICE_NAME }
export default defineEventHandler(() => ({
  status: 'ok',
  service: SERVICE_NAME,
}))
