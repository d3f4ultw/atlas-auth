<script setup lang="ts">
import type { SessionListItem } from '~/composables/useSessions'
import type { ParsedUserAgent } from '~/utils/parseSessionUserAgent'

interface SessionMeta {
  readonly session: SessionListItem
  readonly parsedUa: ParsedUserAgent
  readonly deviceIcon: string
  readonly ipDisplay: string
  readonly ipTitle: string | undefined
  readonly loginAt: string
  readonly lastSeen: string
  readonly expiresAt: string
}

const props = defineProps<{
  readonly meta: SessionMeta
  readonly revoking: boolean
  readonly actionsDisabled: boolean
}>()

const emit = defineEmits<{
  revoke: [id: string]
}>()

const { t } = useI18n()

const displayOs = computed(() =>
  props.meta.parsedUa.os === 'Unknown OS'
    ? t('profile.sessions.unknownOs')
    : props.meta.parsedUa.os,
)

const displayBrowser = computed(() =>
  props.meta.parsedUa.browser === 'Unknown browser'
    ? t('profile.sessions.unknownBrowser')
    : props.meta.parsedUa.browser,
)

const sessionCardUi = {
  root: '!bg-surface !border-0 !ring-1 !ring-card !rounded-[var(--radius-card)] !divide-y-0',
  header: 'px-4 py-2 sm:px-5 !bg-[var(--color-session-header)] !border-b !border-[var(--color-session-divider)]',
  body: 'px-4 py-2.5 sm:px-5 !bg-surface',
  footer: 'px-4 py-2 sm:px-5 !border-t-0',
}
</script>

<template>
  <UCard
    :ui="sessionCardUi"
    class="!shadow-none !w-full sm:!w-[55rem] !max-w-full !mx-auto"
  >
    <template #header>
      <div class="flex items-center justify-between gap-3">
        <div class="flex min-w-0 items-center gap-2">
          <UIcon
            :name="meta.deviceIcon"
            class="size-4 shrink-0 text-default"
            aria-hidden="true"
          />
          <span class="truncate text-sm font-semibold text-default">· {{ displayOs }}</span>
        </div>
        <UBadge
          v-if="meta.session.is_current"
          color="neutral"
          variant="solid"
          size="sm"
          :label="t('profile.sessions.currentSession')"
          class="shrink-0 !bg-foreground !text-background !ring-1 !ring-foreground/20 !px-2.5 !py-1 font-semibold"
        />
        <UButton
          v-else
          color="error"
          variant="outline"
          size="sm"
          icon="i-lucide-trash-2"
          :loading="revoking"
          :disabled="revoking || actionsDisabled"
          @click="emit('revoke', meta.session.id)"
        >
          {{ t('profile.sessions.revoke') }}
        </UButton>
      </div>
    </template>

    <dl class="space-y-2">
      <div class="flex items-start gap-3">
        <UIcon name="i-lucide-globe" class="size-3.5 shrink-0 text-muted" aria-hidden="true" />
        <span class="text-sm text-muted leading-4.5">
          {{ t('profile.sessions.browser') }}: <span class="text-default font-semibold">{{ displayBrowser }}</span>
          <span class="px-1.5 text-foreground-subtle">·</span>
          <span :title="meta.ipTitle">{{ t('profile.sessions.ipAddress') }}: {{ meta.ipDisplay }}</span>
        </span>
      </div>

      <div class="flex items-start gap-3">
        <UIcon name="i-lucide-clock" class="size-3.5 shrink-0 text-muted" aria-hidden="true" />
        <span class="text-sm text-muted leading-4.5">
          {{ t('profile.sessions.login') }}: <span class="text-default font-semibold">{{ meta.loginAt }}</span>
          <span class="px-1.5 text-foreground-subtle">·</span>
          <span>{{ t('profile.sessions.lastSeen') }}: <span class="text-default font-semibold">{{ meta.lastSeen }}</span></span>
        </span>
      </div>

      <div class="flex items-start gap-3">
        <UIcon name="i-lucide-clock-alert" class="size-3.5 shrink-0 text-muted" aria-hidden="true" />
        <span class="text-sm text-muted leading-4.5">
          {{ t('profile.sessions.expires') }}: <span class="text-default font-semibold">{{ meta.expiresAt }}</span>
        </span>
      </div>
    </dl>

  </UCard>
</template>
