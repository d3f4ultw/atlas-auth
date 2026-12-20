const h3ShimUrl = new URL('./h3-test-shim.mjs', import.meta.url).href
const importsShimUrl = new URL('../real-client-ip/nuxt-imports-test-shim.mjs', import.meta.url).href

export async function resolve(specifier, context, nextResolve) {
  if (specifier === 'h3') return { url: h3ShimUrl, shortCircuit: true }
  if (specifier === '#imports') return { url: importsShimUrl, shortCircuit: true }
  return nextResolve(specifier, context)
}
