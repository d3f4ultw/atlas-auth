<script setup lang="ts">
import AdminConfirmAccessModal from '~/components/admin/AdminConfirmAccessModal.vue'
import type { AdminMutationIntent, AdminTargetStatus } from '~/server/utils/admin-mutation-contract'
import type { AdminOperationStatus } from '~/shared/utils/admin-operation-status'
import { isAdminSessionContinuity } from '~/utils/admin-operation-reconciliation'

definePageMeta({ middleware: 'admin', layout: 'authenticated' })

const { locale, setLocale } = useI18n()
const route = useRoute()
const { context } = useAdminContext()
const { data: authSession, status: authStatus } = useAuth()
const mounted = ref(false)
onMounted(() => { mounted.value = true })
const isReady = computed(() => {
  const session = authSession.value as unknown as { user?: { id?: unknown }; adminSessionContinuity?: unknown } | null
  return mounted.value && authStatus.value === 'authenticated'
    && typeof session?.user?.id === 'string'
    && isAdminSessionContinuity(session.adminSessionContinuity)
    && context.value?.actor_user_id === session.user.id
})
const open = ref(false)
const result = shallowRef<AdminOperationStatus | null>(null)
const testActions = [
  'suspend_account',
  'disable_account',
  'reactivate_account',
  'send_password_recovery_email',
  'resend_email_verification',
] as const
type TestAction = typeof testActions[number]
const action = computed<TestAction>(() => {
  const requested = route.query.action
  return typeof requested === 'string' && testActions.includes(requested as TestAction)
    ? requested as TestAction
    : 'suspend_account'
})
const intent = computed<AdminMutationIntent>(() => ({
  action: action.value,
  target_user_id: typeof route.query.targetId === 'string' ? route.query.targetId : '00000000-0000-4000-8000-000000000002',
  expected_target: {
    assigned_role: route.query.role === 'admin' || route.query.role === 'support' ? route.query.role : 'user',
    status: (typeof route.query.status === 'string' ? route.query.status : 'active') as AdminTargetStatus,
    email_verified: route.query.verified === 'true',
    email: typeof route.query.email === 'string' ? route.query.email : 's06b-target@example.test',
  },
  parameters: {},
}))
const { data: targetRead } = useAdminUser(() => intent.value.target_user_id)
const { data: observedTargetRead } = useAdminUser(() =>
  typeof route.query.observeTargetId === 'string' ? route.query.observeTargetId : intent.value.target_user_id,
)

function setResult(status: AdminOperationStatus) {
  result.value = status
}
</script>

<template>
  <main class="p-6">
    <button data-testid="s06b-open-modal" type="button" :disabled="!isReady" @click="open = true">Open confirmation</button>
    <button data-testid="s06b-toggle-locale" type="button" @click="setLocale(locale === 'en' ? 'es' : 'en')">Toggle language</button>
    <output data-testid="s06b-result">{{ result ? `${result.operation_id}:${result.outcome}` : 'none' }}</output>
    <output data-testid="s06b-target-read">{{ targetRead?.status ?? 'loading' }}</output>
    <output data-testid="s06b-observed-target-read">{{ observedTargetRead?.status ?? 'loading' }}</output>
    <AdminConfirmAccessModal
      :intent="open ? intent : null"
      :enabled="true"
      :lifecycle-version="route.query.lifecycle === '2' ? 2 : undefined"
      session-label="Current test session"
      @close="open = false"
      @stale="open = false"
      @result="setResult"
    />
  </main>
</template>
