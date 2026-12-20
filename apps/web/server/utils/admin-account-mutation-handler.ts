import { defineEventHandler, getRouterParam } from 'h3'
import { createAdminMutationClient } from './admin-mutation-client'
import { parseAdminAccountMutation, type AdminAccountMutationAction } from './admin-mutation-contract'
import { adminMutationResponse, readAdminLifecycleVersion, readAdminMutationBody } from './admin-mutation-request'

export function adminAccountMutationHandler(action: AdminAccountMutationAction) {
  const method = action === 'change_role' ? 'PATCH' : 'POST'
  return defineEventHandler(event => adminMutationResponse(event, async () => {
    const version = readAdminLifecycleVersion(event)
    const targetId = getRouterParam(event, 'id')
    const input = await readAdminMutationBody(event, method, body => parseAdminAccountMutation(action, targetId, body, version))
    const client = await createAdminMutationClient(event)
    return client.executeAccountMutation(input.intent, input.reference, input.credentials, version)
  }))
}
