<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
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

const isOIDC = computed(() => info.value?.client_type === 'oidc')
const isMCPResource = computed(() => info.value?.client_type === 'mcp_resource')
const isAppScoped = computed(() => isOIDC.value || isMCPResource.value)

const roleDescriptions: Record<string, string> = {
  auditor: '只读异常分析、审计与 OIDC 端点查询（9 个工具）',
  operator: '异常分析 + 踢出会话 / 禁用普通用户 / 调整业务应用权限（15 个工具）',
  admin: '全部 MCP 管理能力（26 个工具，含用户/角色/应用管理、OIDC 密钥与签名轮换）',
}

onMounted(async () => {
  try {
    const qs = new URLSearchParams()
    for (const k of [
      'client_id',
      'redirect_uri',
      'response_type',
      'code_challenge',
      'code_challenge_method',
      'scope',
      'state',
      'nonce',
      'prompt',
      'max_age',
      'resource',
    ]) {
      const val = qStr(k)
      if (val) qs.set(k, val)
    }
    const res = await api.oauthConsentInfo(qs.toString())
    info.value = res.data
    selectedRole.value = res.data.suggested_role || res.data.granted_role

    // Auto-approve trusted OIDC apps or external MCP resource servers with skip_consent enabled.
    if (
      (res.data.client_type === 'oidc' || res.data.client_type === 'mcp_resource') &&
      res.data.has_access &&
      res.data.skip_consent
    ) {
      await decide(true)
      return
    }
  } catch (e) {
    errorMsg.value = e instanceof ApiError ? e.message : '无效的 OAuth / OIDC 授权请求'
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
      role: isAppScoped.value ? undefined : selectedRole.value,
      client_id: qStr('client_id'),
      redirect_uri: qStr('redirect_uri'),
      response_type: qStr('response_type'),
      code_challenge: qStr('code_challenge'),
      code_challenge_method: qStr('code_challenge_method'),
      scope: qStr('scope'),
      state: qStr('state'),
      nonce: qStr('nonce'),
      prompt: qStr('prompt'),
      max_age: qStr('max_age'),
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
        <h1 class="text-xl font-semibold text-slate-900">
          {{ isOIDC ? '授权应用使用 Vouch 登录' : isMCPResource ? '授权 MCP 客户端访问服务' : '授权 MCP 客户端访问' }}
        </h1>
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
            <div class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">{{ isOIDC ? '目标应用' : '请求客户端' }}</span>
              <span class="font-semibold text-slate-900 truncate">
                {{ isOIDC ? info.app?.name || info.client.client_name : info.client.client_name }}
                <code v-if="isOIDC && info.app" class="text-xs font-normal font-mono text-slate-500">({{ info.app.code }})</code>
              </span>
            </div>
            <div v-if="isMCPResource && info.app" class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">目标 MCP 服务</span>
              <span class="font-semibold text-slate-900 truncate">
                {{ info.app.name }}
                <code class="text-xs font-normal font-mono text-slate-500">({{ info.app.code }})</code>
              </span>
            </div>
            <div v-if="isMCPResource && info.resource_uri" class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">资源地址</span>
              <span class="font-mono text-xs text-slate-600 truncate" :title="info.resource_uri">{{ info.resource_uri }}</span>
            </div>
            <div class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">当前登录账号</span>
              <span class="font-mono text-slate-900">{{ info.user.username }}</span>
            </div>

            <!-- OIDC / External MCP Resource App Role -->
            <div v-if="isAppScoped && info.app" class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">{{ isMCPResource ? '服务内权限角色' : '应用内权限角色' }}</span>
              <span
                class="px-2 py-0.5 text-xs font-mono rounded-full border"
                :class="info.has_access
                  ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                  : 'bg-amber-50 text-amber-700 border-amber-200'"
              >
                {{ info.has_access ? info.app_role || 'user' : '无访问权限' }}
              </span>
            </div>

            <!-- Built-in MCP Role -->
            <div v-if="!isAppScoped" class="flex items-center justify-between gap-3">
              <span class="text-slate-500 shrink-0">本账号 MCP 权限</span>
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

          <!-- No Permission View (OIDC / External MCP Resource / Built-in MCP) -->
          <div v-if="!info.has_access" class="space-y-4">
            <div class="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3.5 py-3">
              <template v-if="isAppScoped">
                当前账号尚未获得
                <strong class="font-semibold">{{ info.app?.name || info.client.client_name }}</strong>
                的访问权限，无法继续授权。请联系管理员在「权限授权」或「角色管理」中为您开通权限，或切换其他账号。
              </template>
              <template v-else>
                当前账号尚未获得 <code class="font-mono">vouch-mcp</code> 调用权限，无法批准此客户端授权。请联系管理员授权，或切换有权限的账号。
              </template>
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

          <!-- OIDC & External MCP Resource Scope Consent -->
          <div v-else-if="isAppScoped" class="space-y-4">
            <div v-if="info.scopes && info.scopes.length > 0">
              <div class="text-sm font-medium text-slate-700 mb-2">
                {{ isMCPResource ? '该 MCP 客户端请求获取以下身份与权限声明' : '该应用请求获取以下信息与权限' }}
              </div>
              <ul class="divide-y divide-slate-100 rounded-lg border border-slate-200 bg-white">
                <li v-for="sc in info.scopes" :key="sc.name" class="px-3.5 py-2.5 flex items-start gap-2.5">
                  <span class="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-indigo-50 text-indigo-600 text-xs">
                    ✓
                  </span>
                  <div class="min-w-0">
                    <div class="text-sm font-medium text-slate-800 flex items-center gap-1.5">
                      <span>{{ sc.label }}</span>
                      <code class="text-[11px] font-mono text-slate-400">{{ sc.name }}</code>
                    </div>
                    <p class="text-xs text-slate-500 mt-0.5">{{ sc.description }}</p>
                  </div>
                </li>
              </ul>
            </div>

            <p class="text-xs text-slate-400">
              <template v-if="isMCPResource">
                同意授权后，<strong>{{ info.client.client_name }}</strong> 将以 <strong>{{ info.user.display_name || info.user.username }}</strong>（角色 <code class="font-mono">{{ info.app_role || 'user' }}</code>）的身份访问 <strong>{{ info.app?.name }}</strong>。
              </template>
              <template v-else>
                同意授权后，您将作为 <strong>{{ info.user.display_name || info.user.username }}</strong> 登录目标应用。
              </template>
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
                {{ submitting ? '授权中...' : isMCPResource ? '允许授权' : '允许登录' }}
              </button>
            </div>

            <div class="text-center pt-1">
              <button type="button" class="text-xs text-slate-400 hover:text-slate-600 cursor-pointer" @click="switchAccount">
                不是 {{ info.user.username }}？切换账号
              </button>
            </div>
          </div>

          <!-- MCP Role Consent -->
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
