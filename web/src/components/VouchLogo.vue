<script setup lang="ts">
import { computed, useId } from 'vue'

const props = withDefaults(
  defineProps<{
    size?: number
    showWordmark?: boolean
  }>(),
  {
    size: 32,
    showWordmark: false,
  },
)

const uid = useId()
const bgGradId = computed(() => `vouch-bg-${uid}`)
const shineGradId = computed(() => `vouch-shine-${uid}`)
</script>

<template>
  <span class="inline-flex items-center gap-2.5 select-none">
    <svg
      :width="props.size"
      :height="props.size"
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      class="shrink-0 drop-shadow-[0_2px_6px_rgba(79,70,229,0.28)]"
      aria-hidden="true"
    >
      <defs>
        <linearGradient :id="bgGradId" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#312E81" />
          <stop offset="52%" stop-color="#4F46E5" />
          <stop offset="100%" stop-color="#0EA5E9" />
        </linearGradient>
        <linearGradient :id="shineGradId" x1="8" y1="5" x2="26" y2="24" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.32" />
          <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.02" />
        </linearGradient>
      </defs>

      <!-- Shield silhouette -->
      <path
        d="M20 3.2L33.4 7.9C34.35 8.23 35 9.13 35 10.14V19.6C35 27.65 29.15 33.85 20.78 36.38C20.27 36.54 19.73 36.54 19.22 36.38C10.85 33.85 5 27.65 5 19.6V10.14C5 9.13 5.65 8.23 6.6 7.9L20 3.2Z"
        :fill="`url(#${bgGradId})`"
      />
      <!-- Crisp inner bevel -->
      <path
        d="M20 4.4L32.6 8.82C33.32 9.07 33.8 9.75 33.8 10.5V19.55C33.8 26.86 28.45 32.57 20.52 35.06C20.18 35.17 19.82 35.17 19.48 35.06C11.55 32.57 6.2 26.86 6.2 19.55V10.5C6.2 9.75 6.68 9.07 7.4 8.82L20 4.4Z"
        :stroke="`url(#${shineGradId})`"
        stroke-width="1.2"
      />
      <!-- Left stroke of V -->
      <path
        d="M12.6 15.2L18.7 25.3"
        stroke="#E0F2FE"
        stroke-opacity="0.72"
        stroke-width="3.6"
        stroke-linecap="round"
      />
      <!-- Rising verified checkmark stroke -->
      <path
        d="M18.7 25.3L28.2 13.4"
        stroke="#FFFFFF"
        stroke-width="3.8"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
    </svg>

    <span v-if="props.showWordmark" class="font-semibold tracking-tight text-slate-900 text-base">
      Vouch
    </span>
  </span>
</template>
