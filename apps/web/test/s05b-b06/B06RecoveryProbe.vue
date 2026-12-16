<script setup lang="ts">
definePageMeta({ middleware: 'admin', layout: 'authenticated' })

const route = useRoute()
const { context } = useAdminContext()
const operation = useAdminOperationReconciliation()
const { getSession } = useAuth()
const profileState = useProfile()
const target = useAdminUser(computed(() => String(route.query.target ?? '')))
const unrelated = useAdminUser(computed(() => String(route.query.unrelated ?? '')))
const password = ref('')
const totpCode = ref('')
const failure = ref('')
const mounted = ref(false)
const authRefreshed = ref(0)

const targetId = String(route.query.target ?? '')

await Promise.all([target.ready, unrelated.ready])

onMounted(async () => {
  mounted.value = true
  await operation?.reconcile()
})

async function refreshAuth() {
  await getSession()
  authRefreshed.value++
}

async function refetchProfile() {
  profileState.clear()
  await profileState.refresh({ cachedData: undefined })
}

async function changeRole() {
  failure.value = ''
  if (!operation || !targetId) {
    failure.value = 'probe_context_missing'
    return
  }
  await target.ready
  const current = target.data.value
  if (!current || current.assigned_role !== 'user') {
    failure.value = 'target_not_ready'
    return
  }
  try {
    const expectedTarget = {
      assigned_role: current.assigned_role,
      status: current.status,
      email_verified: current.email_verified,
      email: current.email,
    }
    const referenceResponse = await $fetch<{ operation_id: string; expires_at: string; tag: string }>('/api/bff/admin/operation-references', {
      method: 'POST',
      retry: 0,
      body: {
        action: 'change_role',
        target_user_id: targetId,
        expected_target: expectedTarget,
        parameters: { previous_role: 'user', new_role: 'support' },
      },
    })

    await operation.submit(referenceResponse.operation_id, { action: 'change_role', targetId }, async () => {
      return await $fetch(`/api/bff/admin/users/${targetId}/role`, {
        method: 'PATCH',
        retry: 0,
        body: {
          operation_reference: referenceResponse,
          expected_target: expectedTarget,
          previous_role: 'user',
          new_role: 'support',
          confirmation: { password: password.value, totp_code: totpCode.value },
        },
      })
    })
  } catch (error: unknown) {
    failure.value = getBffErrorCode(error) ?? 'request_failed'
  } finally {
    password.value = ''
    totpCode.value = ''
  }
}
</script>

<template>
  <main id="b06-recovery-probe" :data-mounted="mounted" :data-actor="context?.actor_user_id ?? ''">
    <label>Password <input id="password" v-model="password" type="password" autocomplete="off"></label>
    <label>TOTP <input id="totp" v-model="totpCode" inputmode="numeric" autocomplete="off"></label>
    <button id="submit-role-change" type="button" @click="changeRole">Change role</button>
    <button id="reconcile" type="button" @click="operation?.reconcile()">Reconcile</button>
    <button id="refresh-auth" type="button" :data-refresh-count="authRefreshed" @click="refreshAuth">Refresh auth</button>
    <button id="refresh-unrelated" type="button" @click="unrelated.refresh()">Refresh other account</button>
    <button id="refresh-profile" type="button" @click="refetchProfile">Refresh profile</button>
    <output id="profile-name">{{ profileState.profile.value?.display_name }}</output>
    <output id="failure">{{ failure }}</output>
    <template v-if="mounted">
      <output id="pending" :data-operation-id="operation?.pending.value?.operationId ?? ''" :data-phase="operation?.pending.value?.phase ?? ''">
        {{ operation?.pending.value?.phase ?? 'none' }}
      </output>
      <output id="last-status">{{ JSON.stringify(operation?.lastStatus.value ?? null) }}</output>
    </template>
    <output id="target-user">{{ JSON.stringify(target.data.value) }}</output>
    <output id="unrelated-user">{{ JSON.stringify(unrelated.data.value) }}</output>
  </main>
</template>
