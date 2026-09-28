export function useRuntimeConfig() {
  const config = globalThis.__atlasTestRuntimeConfig
  if (!config) {
    throw new Error('test runtime config was not installed')
  }
  return config
}
