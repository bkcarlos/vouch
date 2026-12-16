<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import { api, ApiError, type OIDCLogoutInfo, type OIDCLogoutParams } from '../api/client'
import VouchLogo from '../components/VouchLogo.vue'

// OpenID Connect RP-Initiated Logout confirmation screen.
// Shown when /oauth/logout is called without a valid id_token_hint for the current user,
// so a third-party page cannot silently terminate the Vouch session (logout CSRF).

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const info = ref<OIDCLogoutInfo | null>(null)
const loading = ref(true)
const submitting = ref(false)
const errorMsg = ref('')

const params = computed<OIDCLogoutParams>(() => {
  const pick = (k: string) => {
    const v = route.query[k]
    return typeof v === 'string' && v ? v : undefined
  }
  return {
    id_token_hint: pick('id_token_hint'),
    client_id: pick('client_id'),
    post_logout_redirect_uri: pick('post_logout_redirect_uri'),
    state: pick('state'),
  }
})

const redirectOrigin = computed(() => {
  const target = info.value?.redirect_url
  if (!target) return ''
  try {
    return new URL(target).origin
  } catch {
    return ''
  }
})

function queryString(): string {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params.value)) {
    if (v) qs.set(k, v)
  }
  return qs.toString()
}

function go(target: string) {
  if (target.startsWith('http://') || target.startsWith('https://') || !target.startsWith('/')) {
    window.location.href = target
  } else {
    router.replace(target)
  }
}

onMounted(async () => {
  if (!auth.initialized) {
    await auth.fetchMe()
  }
  if (!auth.user) {
    // Already signed out: let the server resolve the (validated) post-logout redirect.
    window.location.href = `/oauth/logout?${queryString()}`
    return
  }
  try {
    const res = await api.oidcLogoutInfo(queryString())
    info.value = res.data
  } catch (e) {
    errorMsg.value = e instanceof ApiError ? e.message : '加载登出信息失败'
  } finally {
    loading.value = false
  }
})

async function confirmLogout() {
  submitting.value = true
  errorMsg.value = ''
  try {
    const res = await api.oidcLogoutConfirm(params.value)
    auth.user = null
    go(res.data.redirect_url || '/login')
  } catch (e) {
    errorMsg.value = e instanceof ApiError ? e.message : '退出登录失败，请稍后重试'
  } finally {
    submitting.value = false
  }
}

function cancel() {
  router.replace('/portal')
}
</script>

<template>
  <div class="min-h-screen bg-slate-50 flex items-center justify-center px-4">
    <div class="max-w-md w-full bg-white rounded-xl border border-slate-200 shadow-sm p-8 text-center">
      <div class="flex justify-center mb-3">
        <VouchLogo :size="40" />
      </div>
      <h1 class="text-lg font-semibold text-slate-900">退出 Vouch 登录？</h1>

      <p v-if="loading" class="text-sm text-slate-500 mt-3">正在加载…</p>
      <template v-else>
        <p class="text-sm text-slate-600 mt-2">
          <template v-if="info?.client_name">
            应用 <span class="font-medium text-slate-900">{{ info.client_name }}</span> 请求退出您的 Vouch 统一登录会话。
          </template>
          <template v-else>有应用请求退出您的 Vouch 统一登录会话。</template>
          退出后，所有通过 Vouch 单点登录的应用都需要重新登录。
        </p>
        <p v-if="auth.user" class="text-xs text-slate-500 mt-2">
          当前账号：<span class="font-medium text-slate-700">{{ auth.user.username }}</span>
        </p>
        <p v-if="redirectOrigin" class="text-xs text-slate-500 mt-1">
          退出后将返回：<span class="font-mono text-slate-700">{{ redirectOrigin }}</span>
        </p>
      </template>

      <div
        v-if="errorMsg"
        class="mt-4 text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3.5 py-2.5"
      >
        {{ errorMsg }}
      </div>

      <div class="mt-6 flex items-center justify-center gap-3">
        <button
          type="button"
          :disabled="submitting || loading"
          class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-sm font-medium transition-colors cursor-pointer"
          @click="confirmLogout"
        >
          {{ submitting ? '正在退出…' : '确认退出' }}
        </button>
        <button
          type="button"
          :disabled="submitting"
          class="px-4 py-2 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-700 text-sm font-medium transition-colors cursor-pointer"
          @click="cancel"
        >
          取消
        </button>
      </div>
    </div>
  </div>
</template>
