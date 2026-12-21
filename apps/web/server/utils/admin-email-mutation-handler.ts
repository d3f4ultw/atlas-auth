import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { createAdminMutationClient } from './admin-mutation-client'
import { parseAdminEmailMutation, type AdminEmailMutationAction } from './admin-mutation-contract'
import { adminMutationResponse, readAdminLifecycleVersion, readAdminMutationBody } from './admin-mutation-request'

export function adminEmailMutationHandler(action: AdminEmailMutationAction) {
  return defineEventHandler(event => adminMutationResponse(event, async () => {
    const version = readAdminLifecycleVersion(event)
    const targetId = getRouterParam(event, 'id')
    const input = await readAdminMutationBody(event, 'POST', body => parseAdminEmailMutation(action, targetId, body, version))
    const client = await createAdminMutationClient(event)
    const result = await client.executeEmailMutation(input.intent, input.reference, input.credentials, version)
    setResponseStatus(event, 202)
    return result
  }))
}
