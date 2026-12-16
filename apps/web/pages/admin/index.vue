<script setup lang="ts">
definePageMeta({
  middleware: ['admin', () => navigateTo('/admin/users', { replace: true })],
})
</script>
