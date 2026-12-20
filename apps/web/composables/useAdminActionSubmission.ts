import type { AdminConfirmationCredentials, AdminMutationIntent } from '~/server/utils/admin-mutation-contract'
import { submitAdminAction, type AdminActionSubmissionOptions } from '~/utils/admin-action-submission'

export function useAdminActionSubmission(options: AdminActionSubmissionOptions = {}) {
  const operations = useAdminOperationReconciliation()

  function submit(
    intent: AdminMutationIntent,
    credentials: AdminConfirmationCredentials,
    signal: AbortSignal,
    onDispatch: () => void,
  ) {
    if (!operations) throw new Error('Administrative actions require a client session')
    return submitAdminAction(intent, credentials, signal, onDispatch, (path, requestOptions) => $fetch(path, requestOptions), operations, options)
  }

  return { submit }
}
