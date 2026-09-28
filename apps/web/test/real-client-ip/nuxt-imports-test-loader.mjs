const testImportsUrl = new URL('./nuxt-imports-test-shim.mjs', import.meta.url).href

export async function resolve(specifier, context, nextResolve) {
  if (specifier === '#imports') {
    return { url: testImportsUrl, shortCircuit: true }
  }

  return nextResolve(specifier, context)
}
