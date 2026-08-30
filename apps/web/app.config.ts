export default defineAppConfig({
  ui: {
    colors: {
      primary: 'rose',
      neutral: 'zinc',
    },
    card: {
      slots: {
        // Keep UCard surfaces on the application token family and give
        // cards their own outline without changing layout separators.
        root: 'relative overflow-hidden rounded-lg bg-surface ring ring-card divide-y divide-default',
      },
    },
  },
})
