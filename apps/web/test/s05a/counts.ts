import { appendFileSync } from 'node:fs'

export default defineNitroPlugin((app) => {
  app.hooks.hook('request', (event) => {
    const resource = event.path.split('?')[0]?.match(/^\/api\/bff\/admin\/(context|users)$/)?.[1]
    if (!resource) return
    const countFile = process.env.S05A_READ_COUNT_FILE
    if (countFile) appendFileSync(countFile, `${resource}\n`, { mode: 0o600 })
    console.info('S05_READ', resource)
  })
})
