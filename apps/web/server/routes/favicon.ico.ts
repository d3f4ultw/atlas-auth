import { defineEventHandler, setHeader, setResponseStatus } from 'h3'
import { loadFavicon } from '~/server/utils/favicon'

export default defineEventHandler(async (event) => {
  const runtimeConfig = useRuntimeConfig()
  const result = await loadFavicon({
    faviconFile: runtimeConfig.faviconFile,
    faviconUrl: runtimeConfig.faviconUrl,
  })

  setHeader(event, 'Cache-Control', result.statusCode === 200 ? 'public, max-age=300' : 'no-store')

  if (result.statusCode !== 200) {
    setResponseStatus(event, result.statusCode)
    setHeader(event, 'Content-Type', 'text/plain; charset=utf-8')
    return ''
  }

  setHeader(event, 'Content-Type', result.contentType)
  setHeader(event, 'X-Content-Type-Options', 'nosniff')
  return event.node.req.method === 'HEAD' ? null : result.body
})
