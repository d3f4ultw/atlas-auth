import { defineEventHandler, getRouterParam } from 'h3'
import { createAdminMutationClient } from '~/server/utils/admin-mutation-client'
import { parseAdminSessionRevocation } from '~/server/utils/admin-mutation-contract'
import { adminMutationResponse, readAdminLifecycleVersion, readAdminMutationBody } from '~/server/utils/admin-mutation-request'

export default defineEventHandler(event => adminMutationResponse(event, async () => {
  const version = readAdminLifecycleVersion(event)
  const targetId = getRouterParam(event, 'id')
  const managementId = getRouterParam(event, 'managementId')
  const { intent, reference, credentials } = await readAdminMutationBody(
    event,
    'POST',
    body => parseAdminSessionRevocation(targetId, managementId, body, version),
  )
  const client = await createAdminMutationClient(event)
  return client.executeSessionRevocation(intent, reference, credentials, version)
}))
