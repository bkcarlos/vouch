<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import VouchLogo from '../components/VouchLogo.vue'
import { api, ApiError, type OAuthConsentInfo } from '../api/client'
import { useAuthStore } from '../stores/auth'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const info = ref<OAuthConsentInfo | null>(null)
const selectedRole = ref('')
const loading = ref(true)
const submitting = ref(false)
const errorMsg = ref('')

const qStr = (key: string) => {
  const v = route.query[key]
  return typeof v === 'string' ? v : ''
}

const roleDescriptions: Record<string, string> = {
  auditor: '只读异常分析与审计查询（7 个工具）',
  operator: '异常分析 + 踢出会话 / 禁用普通用户 / 调整业务应用权限（12 个工具）',
  admin: '全部 MCP 管理能力（17 个工具，含创建/删除用户与管理应用）',
}

onMounted(async () => {
  try {
    const qs = new URLSearchParams()
    for (const k of ['client_id', 'redirect_uri', 'response_type', 'code_challenge', 'code_challenge_method', 'scope', 'state', 'resource']) {
      const val = qStr(k)
      if (val) qs.set(k, val)
    }
    const res = await api.oauthConsentInfo(qs.toString())
    info.value = res.data
    selectedRole.value = res.data.suggested_role || res.data.granted_role
  } catch (e) {
    errorMsg.value = e instanceof ApiError ? e.message : '无效的 OAuth 授权请求'
  } finally {
    loading.value = false
  }
})

async function decide(approve: boolean) {
  submitting.value = true
  errorMsg.value = ''
  try {
    const res = await api.oauthConsentDecision({
      approve,
      role: selectedRole.value,
      client_id: qStr('client_id'),
      redirect_uri: qStr('redirect_uri'),
      response_type: qStr('response_type'),
      code_challenge: qStr('code_challenge'),
      code_challenge_method: qStr('code_challenge_method') || 'S256',
      scope: qStr('scope'),
      state: qStr('state'),
      resource: qStr('resource'),
    })
    window.location.href = res.data.redirect_url
  } catch (e) {
    errorMsg.value = e instanceof ApiError ? e.message : '授权操作失败'
    submitting.value = false
  }
}

async function switchAccount() {
  await auth.logout()
  router.replace({ name: 'login', query: { redirect: route.fullPath } })
}
</script>

<template>
  <div class="min-h-screen bg-slate-50 flex items-center justify-center px-4 py-8">
    <div class="w-full max-w-md">
      <div class="text-center mb-6">
        <div class="inline-flex justify-center mb-3">
          <VouchLogo :size="48" />
        </div>
        <h1 class="text-xl font-semibold text-slate-900">授权 MCP 客户端访问</h1>
        <p class="text-sm text-slate-500 mt-1">Vouch 统一身份认证中心</p>
      </div>

      <div class="bg-white rounded-xl border border-slate-200 shadow-sm p-6">
        <div v-if="loading" class="py-10 text-center text-sm text-slate-400">正在校验授权请求...</div>

        <div v-else-if="errorMsg && !info" class="space-y-4 text-center">
          <div class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-3">
            {{ errorMsg }}
          </div>
          <router-link
            to="/portal"
            class="inline-block px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
          >
            返回应用门户
          </router-link>
        </div>

        <div v-else-if="info" class="space-y-5">
          <div v-if="errorMsg" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3.5 py-2.5">
            {{ errorMsg }}
          </div>

          <div class="rounded-lg bg-slate-50 border border-slate-200 p-4 space-y-2 text-sm">
            <div class="flex items-center justify-between">
              <span class="text-slate-500">请求客户端</span>
              <span class="font-semibold text-slate-900">{{ info.client.client_name }}</span>
            </div>
            <div class="flex items-center justify-between">
              <span class="text-slate-500">当前登录账号</span>
              <span class="font-mono text-slate-900">{{ info.user.username }}</span>
            </div>
            <div class="flex items-center justify-between">
              <span class="text-slate-500">本账号 MCP 权限</span>
              <span
                class="px-2 py-0.5 text-xs font-mono rounded-full border"
                :class="info.granted_role
                  ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                  : 'bg-amber-50 text-amber-700 border-amber-200'"
              >
                {{ info.granted_role || '未授权' }}
              </span>
            </div>
          </div>

          <div v-if="!info.granted_role" class="space-y-4">
            <div class="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3.5 py-3">
              当前账号尚未获得 <code class="font-mono">vouch-mcp</code> 调用权限，无法批准此客户端授权。请联系管理员授权，或切换有权限的账号。
            </div>
            <div class="flex gap-2.5">
              <button
                type="button"
                class="flex-1 py-2 px-4 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 text-sm font-medium cursor-pointer"
                @click="decide(false)"
              >
                拒绝并返回
              </button>
              <button
                type="button"
                class="flex-1 py-2 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
                @click="switchAccount"
              >
                切换账号
              </button>
            </div>
          </div>

          <div v-else class="space-y-4">
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-2">选择授予本次连接的角色上限</label>
              <div class="space-y-2">
                <label
                  v-for="r in info.allowed_roles"
                  :key="r"
                  class="flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-colors"
                  :class="selectedRole === r ? 'border-indigo-500 bg-indigo-50/40' : 'border-slate-200 hover:bg-slate-50'"
                >
                  <input v-model="selectedRole" type="radio" :value="r" class="mt-0.5 text-indigo-600" />
                  <div>
                    <div class="text-sm font-mono font-semibold text-slate-900">{{ r }}</div>
                    <div class="text-xs text-slate-500 mt-0.5">{{ roleDescriptions[r] }}</div>
                  </div>
                </label>
              </div>
            </div>

            <p class="text-xs text-slate-400">
              授权后，该客户端的每次操作都将记录在您的审计日志中，您可随时在「账号安全」页面吊销其 Token。
            </p>

            <div class="flex gap-2.5 pt-1">
              <button
                type="button"
                :disabled="submitting"
                class="flex-1 py-2.5 px-4 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 text-sm font-medium cursor-pointer"
                @click="decide(false)"
              >
                拒绝
              </button>
              <button
                type="button"
                :disabled="submitting"
                class="flex-1 py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-sm font-medium cursor-pointer"
                @click="decide(true)"
              >
                {{ submitting ? '授权中...' : '允许授权' }}
              </button>
            </div>

            <div class="text-center pt-1">
              <button type="button" class="text-xs text-slate-400 hover:text-slate-600 cursor-pointer" @click="switchAccount">
                不是 {{ info.user.username }}？切换账号
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
