import type { RouteMeta, RouteRecordNormalized } from 'vue-router'
import type { AdminContext } from './admin-read'

const sections = {
  users: { capability: 'list_users', icon: 'i-lucide-users' },
  audit: { capability: 'view_administrative_audit', icon: 'i-lucide-clipboard-list' },
} as const

export function getAdminSection(meta: RouteMeta) {
  if (![meta.middleware].flat().includes('admin')) return undefined
  const section = meta.adminSection
  return section === 'users' || section === 'audit' ? section : undefined
}

export function canAccessAdminSection(context: AdminContext, section: keyof typeof sections) {
  return context.capabilities.includes(sections[section].capability)
}

export function getAdminNavigation(
  routes: readonly Pick<RouteRecordNormalized, 'path' | 'meta' | 'aliasOf' | 'redirect'>[],
  context: AdminContext,
) {
  const destinations = new Map<keyof typeof sections, string>()
  for (const route of routes) {
    const section = getAdminSection(route.meta)
    if (!section || route.aliasOf || route.redirect || route.path.includes(':')) continue
    if (!destinations.has(section) && canAccessAdminSection(context, section)) {
      destinations.set(section, route.path)
    }
  }
  return (['users', 'audit'] as const).flatMap(section => {
    const to = destinations.get(section)
    return to ? [{ section, to, icon: sections[section].icon }] : []
  })
}
