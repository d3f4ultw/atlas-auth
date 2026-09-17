export default defineAppConfig({
  ui: {
    colors: {
      primary: 'blue',
      neutral: 'zinc',
    },
    input: {
      slots: {
        base: 'form-control-focus',
      },
    },
    pinInput: {
      slots: {
        root: 'form-control-focus-group',
        base: 'form-control-focus',
      },
    },
    select: {
      slots: {
        base: 'form-control-focus',
      },
    },
    selectMenu: {
      slots: {
        base: 'form-control-focus',
      },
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
