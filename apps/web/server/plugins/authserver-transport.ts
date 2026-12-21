import { closeAuthServerTransport } from '../utils/authserver-transport'

export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('close', closeAuthServerTransport)
})
