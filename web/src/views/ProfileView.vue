<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import AppLayout from '../components/AppLayout.vue'
import { api, ApiError, formatTime, type MCPTokenItem, type SessionItem } from '../api/client'
import { useAuthStore } from '../stores/auth'

const router = useRouter()
const auth = useAuthStore()

// Password change
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const pwdLoading = ref(false)
const pwdMsg = ref('')
const pwdErr = ref('')

// Sessions
const sessions = ref<SessionItem[]>([])
const loadingSessions = ref(true)

// MCP Tokens
const mcpRole = ref('')
const mcpTokens = ref<MCPTokenItem[]>([])
const loadingTokens = ref(true)
const tokenName = ref('')
const tokenRole = ref('')
const tokenTTL = ref(168)
const creatingToken = ref(false)
const tokenErr = ref('')
const issuedToken = ref('')
const copied = ref(false)

const availableRoles = computed(() => {
  if (mcpRole.value === 'admin') return ['auditor', 'operator', 'admin']
  if (mcpRole.value === 'operator') return ['auditor', 'operator']
  if (mcpRole.value === 'auditor') return ['auditor']
  return []
})

async function loadSessions() {
  loadingSessions.value = true
  try {
    const res = await api.ownSessions()
    sessions.value = res.data
  } finally {
    loadingSessions.value = false
  }
}

async function loadMCPTokens() {
  loadingTokens.value = true
  try {
    const res = await api.ownMCPTokens()
    mcpRole.value = res.data.mcp_role
    mcpTokens.value = res.data.tokens
    if (!tokenRole.value && res.data.mcp_role) {
      tokenRole.value = res.data.mcp_role
    }
  } finally {
    loadingTokens.value = false
  }
}

onMounted(() => {
  loadSessions()
  loadMCPTokens()
})

async function onChangePassword() {
  pwdMsg.value = ''
  pwdErr.value = ''
  if (newPassword.value.length < 8) {
    pwdErr.value = '新密码长度不能少于 8 位'
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    pwdErr.value = '两次输入的新密码不一致'
    return
  }
  pwdLoading.value = true
  try {
    await api.changePassword({
      current_password: currentPassword.value,
      new_password: newPassword.value,
    })
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    pwdMsg.value = '密码已修改，其他设备会话已自动下线。'
    await loadSessions()
  } catch (e) {
    pwdErr.value = e instanceof ApiError ? e.message : '修改密码失败'
  } finally {
    pwdLoading.value = false
  }
}

async function revokeSession(s: SessionItem) {
  await api.revokeOwnSession(s.id)
  if (s.is_current) {
    auth.user = null
    router.push('/login')
    return
  }
  await loadSessions()
}

async function onCreateToken() {
  tokenErr.value = ''
  issuedToken.value = ''
  copied.value = false
  creatingToken.value = true
  try {
    const res = await api.createOwnMCPToken({
      name: tokenName.value.trim() || 'mcp-client',
      role: tokenRole.value || mcpRole.value,
      ttl_hours: tokenTTL.value,
    })
    issuedToken.value = res.data.token
    tokenName.value = ''
    await loadMCPTokens()
  } catch (e) {
    tokenErr.value = e instanceof ApiError ? e.message : '创建 Token 失败'
  } finally {
    creatingToken.value = false
  }
}

async function copyIssuedToken() {
  if (!issuedToken.value) return
  await navigator.clipboard.writeText(issuedToken.value)
  copied.value = true
  setTimeout(() => {
    copied.value = false
  }, 2000)
}

async function revokeMCPToken(t: MCPTokenItem) {
  if (!window.confirm(`确认吊销 MCP Token "${t.name}" (${t.token_prefix}...)？`)) return
  await api.revokeOwnMCPToken(t.id)
  await loadMCPTokens()
}
</script>

<template>
  <AppLayout>
    <div class="mb-6">
      <h1 class="text-xl font-semibold text-slate-900">账号安全</h1>
      <p class="text-sm text-slate-500 mt-1">管理个人密码、活跃登录会话与 MCP 调用 Token</p>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <div class="bg-white rounded-xl border border-slate-200 p-6">
        <h2 class="text-base font-semibold text-slate-900 mb-4">修改密码</h2>
        <form class="space-y-4" @submit.prevent="onChangePassword">
          <div v-if="pwdMsg" class="text-sm text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
            {{ pwdMsg }}
          </div>
          <div v-if="pwdErr" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
            {{ pwdErr }}
          </div>

          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">当前密码</label>
            <input
              v-model="currentPassword"
              type="password"
              required
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">新密码（至少 8 位）</label>
            <input
              v-model="newPassword"
              type="password"
              required
              minlength="8"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">确认新密码</label>
            <input
              v-model="confirmPassword"
              type="password"
              required
              minlength="8"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <button
            type="submit"
            :disabled="pwdLoading"
            class="w-full py-2 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-sm font-medium cursor-pointer"
          >
            {{ pwdLoading ? '保存中...' : '更新密码' }}
          </button>
        </form>
      </div>

      <div class="lg:col-span-2 space-y-6">
        <!-- MCP Token Management -->
        <div class="bg-white rounded-xl border border-slate-200 p-6">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h2 class="text-base font-semibold text-slate-900">MCP 调用 Token</h2>
              <p class="text-xs text-slate-500 mt-0.5">
                用于 LLM / Agent 接入 <span class="font-mono">/mcp</span>；也可通过 <span class="font-mono">POST /api/auth/mcp-token</span> 免网页换取。
              </p>
            </div>
            <span
              class="px-2.5 py-0.5 text-xs font-medium rounded-full border"
              :class="mcpRole
                ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                : 'bg-slate-100 text-slate-500 border-slate-200'"
            >
              {{ mcpRole ? `当前权限: ${mcpRole}` : '未授予 vouch-mcp 权限' }}
            </span>
          </div>

          <div v-if="tokenErr" class="mb-4 text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
            {{ tokenErr }}
          </div>

          <div v-if="issuedToken" class="mb-4 rounded-lg bg-amber-50 border border-amber-200 p-3.5">
            <p class="text-xs font-medium text-amber-800 mb-1.5">
              Token 已生成（仅展示这一次，请妥善保存）：
            </p>
            <div class="flex items-center gap-2">
              <code class="flex-1 text-xs font-mono bg-white px-2.5 py-1.5 rounded border border-amber-200 break-all select-all">
                {{ issuedToken }}
              </code>
              <button
                type="button"
                class="shrink-0 px-3 py-1.5 text-xs font-medium rounded-md bg-amber-600 hover:bg-amber-700 text-white cursor-pointer"
                @click="copyIssuedToken"
              >
                {{ copied ? '已复制' : '复制' }}
              </button>
            </div>
          </div>

          <form v-if="mcpRole" class="grid grid-cols-1 sm:grid-cols-12 gap-2.5 mb-5" @submit.prevent="onCreateToken">
            <input
              v-model="tokenName"
              placeholder="备注名，如 anomaly-agent"
              class="sm:col-span-5 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
            <select
              v-model="tokenRole"
              class="sm:col-span-3 rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm"
            >
              <option v-for="r in availableRoles" :key="r" :value="r">角色: {{ r }}</option>
            </select>
            <select
              v-model.number="tokenTTL"
              class="sm:col-span-2 rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm"
            >
              <option :value="24">1 天</option>
              <option :value="168">7 天</option>
              <option :value="720">30 天</option>
              <option :value="2160">90 天</option>
            </select>
            <button
              type="submit"
              :disabled="creatingToken"
              class="sm:col-span-2 py-1.5 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-sm font-medium cursor-pointer"
            >
              生成
            </button>
          </form>

          <div v-if="loadingTokens" class="text-sm text-slate-400 py-4 text-center">加载中...</div>
          <div v-else-if="mcpTokens.length === 0" class="text-sm text-slate-400 py-4 text-center">
            {{ mcpRole ? '暂无活跃的 MCP Token' : '如需调用 MCP 能力，请联系管理员在「权限授权」中为您分配 vouch-mcp 权限。' }}
          </div>
          <div v-else class="divide-y divide-slate-100">
            <div
              v-for="t in mcpTokens"
              :key="t.id"
              class="py-3 flex items-center justify-between gap-4"
            >
              <div class="min-w-0">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="text-sm font-medium text-slate-900">{{ t.name }}</span>
                  <span class="font-mono text-xs text-slate-500 bg-slate-100 px-1.5 py-0.5 rounded">{{ t.token_prefix }}...</span>
                  <span class="px-2 py-0.5 text-xs font-mono rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">
                    {{ t.max_role }}
                  </span>
                </div>
                <p class="text-xs text-slate-400 mt-1">
                  最近使用：{{ formatTime(t.last_used_at) }} · 过期：{{ formatTime(t.expires_at) }}
                </p>
              </div>
              <button
                type="button"
                class="shrink-0 px-3 py-1 text-xs font-medium rounded-md border border-slate-200 text-red-600 hover:bg-red-50 cursor-pointer"
                @click="revokeMCPToken(t)"
              >
                吊销
              </button>
            </div>
          </div>
        </div>

        <!-- Active Browser Sessions -->
        <div class="bg-white rounded-xl border border-slate-200 p-6">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-base font-semibold text-slate-900">我的在线会话</h2>
            <button
              type="button"
              class="text-xs text-indigo-600 hover:text-indigo-800 cursor-pointer"
              @click="loadSessions"
            >
              刷新
            </button>
          </div>

          <div v-if="loadingSessions" class="text-sm text-slate-400 py-6 text-center">加载中...</div>
          <div v-else-if="sessions.length === 0" class="text-sm text-slate-400 py-6 text-center">暂无活跃会话</div>
          <div v-else class="divide-y divide-slate-100">
            <div
              v-for="s in sessions"
              :key="s.id"
              class="py-3.5 flex items-start justify-between gap-4"
            >
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <span class="font-mono text-sm text-slate-900">{{ s.ip_address || '未知 IP' }}</span>
                  <span
                    v-if="s.is_current"
                    class="px-2 py-0.5 text-xs font-medium rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200"
                  >
                    当前设备
                  </span>
                </div>
                <p class="text-xs text-slate-500 mt-1 truncate">{{ s.user_agent || '未知客户端' }}</p>
                <p class="text-xs text-slate-400 mt-1">
                  最近活跃：{{ formatTime(s.last_active_at) }} · 过期：{{ formatTime(s.expires_at) }}
                </p>
              </div>
              <button
                type="button"
                class="shrink-0 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 text-red-600 hover:bg-red-50 cursor-pointer"
                @click="revokeSession(s)"
              >
                下线
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  </AppLayout>
</template>
