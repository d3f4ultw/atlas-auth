import type { LocationQuery } from 'vue-router'
import { normalizeAdminSearch } from './admin-search'

export function parseAdminUsersQuery(query: LocationQuery) {
  const search = typeof query.search === 'string' ? normalizeAdminSearch(query.search) : ''
  const offset = typeof query.offset === 'string' && /^\d{1,6}$/.test(query.offset)
    ? Number(query.offset)
    : 0

  return {
    search: [...search].length <= 254 && !search.includes('\0') ? search : '',
    offset: offset <= 100000 ? offset : 0,
  }
}

export function adminUsersLocationQuery(state: ReturnType<typeof parseAdminUsersQuery>) {
  return {
    ...(state.search ? { search: state.search } : {}),
    ...(state.offset ? { offset: String(state.offset) } : {}),
  }
}
