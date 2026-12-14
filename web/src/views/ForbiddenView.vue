<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import VouchLogo from '../components/VouchLogo.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const appName = computed(() => {
  const v = route.query.app
  return typeof v === 'string' && v && v !== 'unknown' ? v : ''
})

async function switchAccount() {
  await auth.logout()
  router.push('/login')
}
</script>

<template>
  <div class="min-h-screen bg-slate-50 flex items-center justify-center px-4">
    <div class="max-w-md w-full bg-white rounded-xl border border-slate-200 shadow-sm p-8 text-center">
      <div class="flex justify-center mb-3">
        <VouchLogo :size="40" />
      </div>
      <div class="inline-flex px-2.5 py-0.5 items-center justify-center rounded-full bg-amber-50 text-amber-700 border border-amber-200 text-xs font-mono font-semibold mb-3">
        403 FORBIDDEN
      </div>
      <h1 class="text-lg font-semibold text-slate-900">暂无访问权限</h1>
      <p class="text-sm text-slate-600 mt-2">
        当前账号
        <span v-if="auth.user" class="font-medium text-slate-900">{{ auth.user.username }}</span>
        无权访问目标应用
        <span v-if="appName" class="font-mono text-slate-900 bg-slate-100 px-1.5 py-0.5 rounded">{{ appName }}</span>
        。如需开通权限，请联系管理员。
      </p>

      <div class="mt-6 flex items-center justify-center gap-3">
        <router-link
          to="/portal"
          class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium transition-colors"
        >
          返回应用门户
        </router-link>
        <button
          v-if="auth.user"
          type="button"
          class="px-4 py-2 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-700 text-sm font-medium transition-colors cursor-pointer"
          @click="switchAccount"
        >
          切换账号
        </button>
      </div>
    </div>
  </div>
</template>
