<script setup lang="ts">
withDefaults(
  defineProps<{
    open: boolean
    title: string
    size?: 'md' | 'lg' | 'xl'
  }>(),
  {
    size: 'md',
  },
)

defineEmits<{
  close: []
}>()

const sizeClass: Record<'md' | 'lg' | 'xl', string> = {
  md: 'max-w-lg',
  lg: 'max-w-2xl',
  xl: 'max-w-3xl',
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[1px]"
      @click.self="$emit('close')"
    >
      <div
        class="bg-white rounded-xl shadow-xl border border-slate-200 w-full max-h-[90vh] flex flex-col overflow-hidden"
        :class="sizeClass[size]"
      >
        <div class="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <h3 class="text-base font-semibold text-slate-900">{{ title }}</h3>
          <button
            type="button"
            class="text-slate-400 hover:text-slate-600 text-lg leading-none px-1 cursor-pointer"
            @click="$emit('close')"
          >
            &times;
          </button>
        </div>
        <div class="p-5 overflow-y-auto">
          <slot />
        </div>
      </div>
    </div>
  </Teleport>
</template>
