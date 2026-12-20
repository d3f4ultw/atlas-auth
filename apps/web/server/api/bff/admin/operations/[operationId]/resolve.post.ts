import { defineEventHandler, getRouterParam } from 'h3'
import { adminMutationResponse } from '~/server/utils/admin-mutation-request'
import { resolveAdminOperation } from '~/server/utils/admin-operation-resolution'

export default defineEventHandler(event => adminMutationResponse(event, async () => {
  const operationId = getRouterParam(event, 'operationId') ?? ''
  return resolveAdminOperation(event, operationId)
}))
