<script setup lang="ts">
defineProps<{
  readonly count: number
}>()

const sessionCardUi = {
  root: '!bg-surface !border-0 !ring-1 !ring-card !rounded-[var(--radius-card)] !divide-y-0',
  header: 'px-4 py-2 sm:px-5 !bg-[var(--color-session-header)] !border-b !border-[var(--color-session-divider)]',
  body: 'px-4 py-2.5 sm:px-5 !bg-surface',
  footer: 'px-4 py-2 sm:px-5 !border-t-0',
}
</script>

<template>
  <div class="space-y-3">
    <UCard
      v-for="index in count"
      :key="index"
      :ui="sessionCardUi"
      class="!shadow-none !w-full sm:!w-[55rem] !max-w-full !mx-auto"
    >
      <template #header>
        <div class="flex items-center justify-between gap-3">
          <div class="flex min-w-0 items-center gap-2">
            <USkeleton class="size-4 rounded-full" />
            <USkeleton class="h-4 w-24 rounded-md" />
          </div>
          <USkeleton v-if="index === 1" class="h-7 w-28 rounded-full" />
        </div>
      </template>

      <div class="space-y-2">
        <div v-for="width in ['w-[23rem]', 'w-[26rem]', 'w-[17rem]']" :key="width" class="flex items-start gap-3">
          <USkeleton class="mt-0.5 size-3.5 rounded-full" />
          <USkeleton :class="`h-4 ${width} max-w-full rounded-md`" />
        </div>
      </div>

      <template v-if="index > 1" #footer>
        <div class="flex justify-end">
          <USkeleton class="h-9 w-28 rounded-lg" />
        </div>
      </template>
    </UCard>
  </div>
</template>
