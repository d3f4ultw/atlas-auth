import { defineEventHandler, type H3Event } from 'h3'
import { createAdminMutationClient } from '~/server/utils/admin-mutation-client'
import { adminMutationResponse, readAdminLifecycleVersion, readAdminMutationIntent } from '~/server/utils/admin-mutation-request'

export function handleAdminOperationPreparation(event: H3Event) {
  return adminMutationResponse(event, async () => {
    const version = readAdminLifecycleVersion(event)
    const intent = await readAdminMutationIntent(event)
    const client = await createAdminMutationClient(event)
    return client.prepare(intent, version)
  })
}

export default defineEventHandler(handleAdminOperationPreparation)
