<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import { ApiError } from '../api/client'
import VouchLogo from '../components/VouchLogo.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const username = ref('')
const password = ref('')
const submitting = ref(false)
const errorMsg = ref('')

const redirectParam = () => {
  const r = route.query.redirect
  return typeof r === 'string' ? r : ''
}

const isReauth = () => route.query.reauth === '1'

// OIDC login_hint: pre-fill the username field (never trusted for authentication).
const loginHint = route.query.login_hint
if (typeof loginHint === 'string' && loginHint.length <= 255) {
  username.value = loginHint
}

onMounted(async () => {
  if (!auth.initialized) {
    await auth.fetchMe()
  }
  if (auth.user && !isReauth()) {
    const target = redirectParam()
    if (target && target.startsWith('/oauth/authorize')) {
      window.location.href = target
    } else if (target && target.startsWith('/') && !target.startsWith('//')) {
      router.replace(target)
    } else {
      router.replace('/portal')
    }
  }
})

async function onSubmit() {
  errorMsg.value = ''
  if (!username.value.trim() || !password.value) {
    errorMsg.value = '请输入用户名和密码'
    return
  }
  submitting.value = true
  try {
    const redirectUrl = await auth.login(username.value.trim(), password.value, redirectParam())
    if (
      redirectUrl.startsWith('http://') ||
      redirectUrl.startsWith('https://') ||
      redirectUrl.startsWith('/oauth/authorize')
    ) {
      window.location.href = redirectUrl
    } else {
      router.replace(redirectUrl || '/portal')
    }
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '登录失败，请稍后重试'
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div class="min-h-screen bg-slate-50 flex items-center justify-center px-4">
    <div class="w-full max-w-sm">
      <div class="text-center mb-6">
        <div class="inline-flex justify-center mb-3">
          <VouchLogo :size="52" />
        </div>
        <h1 class="text-xl font-semibold text-slate-900 tracking-tight">登录 Vouch</h1>
        <p class="text-sm text-slate-500 mt-1">统一身份认证中心</p>
      </div>

      <form
        class="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-4"
        @submit.prevent="onSubmit"
      >
        <div
          v-if="isReauth()"
          class="text-sm text-indigo-700 bg-indigo-50 border border-indigo-200 rounded-lg px-3.5 py-2.5"
        >
          目标应用要求重新验证您的登录身份，请再次输入账号密码。
        </div>

        <div
          v-if="errorMsg"
          class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3.5 py-2.5"
        >
          {{ errorMsg }}
        </div>

        <div>
          <label for="username" class="block text-sm font-medium text-slate-700 mb-1">用户名</label>
          <input
            id="username"
            v-model="username"
            type="text"
            autocomplete="username"
            required
            placeholder="请输入用户名"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500"
          />
        </div>

        <div>
          <label for="password" class="block text-sm font-medium text-slate-700 mb-1">密码</label>
          <input
            id="password"
            v-model="password"
            type="password"
            autocomplete="current-password"
            required
            placeholder="请输入密码"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500"
          />
        </div>

        <button
          type="submit"
          :disabled="submitting"
          class="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-sm font-medium transition-colors cursor-pointer"
        >
          {{ submitting ? '登录中...' : '登录' }}
        </button>
      </form>

      <p v-if="redirectParam()" class="mt-4 text-center text-xs text-slate-400 break-all">
        登录后将返回：{{ redirectParam() }}
      </p>
    </div>
  </div>
</template>
