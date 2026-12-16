const h3ShimUrl = new URL('./h3-test-shim.mjs', import.meta.url).href

export async function resolve(specifier, context, nextResolve) {
  if (specifier === 'h3') return { url: h3ShimUrl, shortCircuit: true }
  return nextResolve(specifier, context)
}
