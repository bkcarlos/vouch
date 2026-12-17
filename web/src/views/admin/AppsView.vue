<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import ModalDialog from '../../components/ModalDialog.vue'
import {
  api,
  ApiError,
  type AppItem,
  type AppPayload,
  type OIDCProviderInfo,
} from '../../api/client'

const apps = ref<AppItem[]>([])
const oidcInfo = ref<OIDCProviderInfo | null>(null)
const showOIDCEndpoints = ref(false)
const loading = ref(true)
const error = ref('')
const copiedKey = ref('')

const modalOpen = ref(false)
const editing = ref<AppItem | null>(null)
const formError = ref('')
const saving = ref(false)

const secretModalOpen = ref(false)
const revealedAppName = ref('')
const revealedClientID = ref('')
const revealedSecret = ref('')

const allScopes = [
  { name: 'openid', label: 'openid（必须）' },
  { name: 'profile', label: 'profile（用户名/显示名）' },
  { name: 'email', label: 'email（邮箱）' },
  { name: 'roles', label: 'roles（全局与应用角色）' },
  { name: 'groups', label: 'groups（兼容 Grafana/ArgoCD）' },
  { name: 'offline_access', label: 'offline_access（Refresh Token）' },
]

const defaultForm = () => ({
  code: '',
  name: '',
  description: '',
  access_mode: 'restricted' as 'restricted' | 'authenticated' | 'public',
  default_role: 'user',
  home_url: '',
  icon_url: '',
  show_in_portal: true,
  enabled: true,
  sort_order: 100,

  enable_resource: false,
  resource_uri: '',
  resource_scopes_text: '',
  resource_skip_consent: true,

  enable_oidc: true,
  oidc_client_id: '',
  oidc_auth_method: 'client_secret_basic' as 'client_secret_basic' | 'client_secret_post' | 'none',
  oidc_redirect_uris_text: '',
  oidc_logout_uris_text: '',
  oidc_allowed_scopes: ['openid', 'profile', 'email', 'roles', 'groups', 'offline_access'] as string[],
  oidc_enable_refresh: true,
  oidc_require_pkce: false,
  oidc_skip_consent: true,
  oidc_id_token_ttl: 3600,
  oidc_access_token_ttl: 3600,
  oidc_refresh_token_ttl: 2592000,
})

const form = ref(defaultForm())

async function loadApps() {
  loading.value = true
  error.value = ''
  try {
    const [appsRes, infoRes] = await Promise.all([
      api.adminListApps(),
      api.adminGetOIDCInfo().catch(() => null),
    ])
    apps.value = appsRes.data
    if (infoRes) {
      oidcInfo.value = infoRes.data
    }
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : '加载应用失败'
  } finally {
    loading.value = false
  }
}

onMounted(loadApps)

const keyBusy = ref(false)
const keyError = ref('')

async function rotateSigningKey() {
  if (!window.confirm('确认生成新的签名密钥？新密钥将立即用于签发令牌，旧密钥仍保留在 JWKS 中用于验证已签发的令牌。')) return
  keyBusy.value = true
  keyError.value = ''
  try {
    const res = await api.adminRotateOIDCSigningKey()
    oidcInfo.value = res.data
  } catch (e) {
    keyError.value = e instanceof ApiError ? e.message : '轮换签名密钥失败'
  } finally {
    keyBusy.value = false
  }
}

async function retireSigningKey(kid: string) {
  if (!window.confirm(`确认停用签名密钥 ${kid}？停用后由该密钥签发且尚未过期的令牌将无法再被验证。`)) return
  keyBusy.value = true
  keyError.value = ''
  try {
    const res = await api.adminRetireOIDCSigningKey(kid)
    oidcInfo.value = res.data
  } catch (e) {
    keyError.value = e instanceof ApiError ? e.message : '停用签名密钥失败'
  } finally {
    keyBusy.value = false
  }
}

async function copyText(key: string, val: string) {
  try {
    await navigator.clipboard.writeText(val)
    copiedKey.value = key
    setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1800)
  } catch {
    window.prompt('复制以下内容：', val)
  }
}

function splitLines(text: string): string[] {
  return text
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
}

function splitScopes(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function buildResourceMetadataJSON(app: { code: string; name: string; resource_uri: string; resource_scopes?: string[] }): string {
  const issuer = oidcInfo.value?.issuer || window.location.origin
  const scopes = app.resource_scopes && app.resource_scopes.length > 0
    ? app.resource_scopes
    : ['openid', 'profile', 'email', 'roles']
  return JSON.stringify(
    {
      resource: app.resource_uri.trim().replace(/\/+$/, ''),
      authorization_servers: [issuer],
      bearer_methods_supported: ['header'],
      scopes_supported: scopes,
      resource_name: app.name || app.code,
    },
    null,
    2,
  )
}

function resourceMetadataProxyURL(code: string): string {
  const issuer = oidcInfo.value?.issuer || window.location.origin
  return `${issuer}/oauth/resource-metadata/${encodeURIComponent(code)}`
}

function toggleScope(scope: string) {
  const idx = form.value.oidc_allowed_scopes.indexOf(scope)
  if (idx >= 0) {
    form.value.oidc_allowed_scopes.splice(idx, 1)
  } else {
    form.value.oidc_allowed_scopes.push(scope)
  }
}

function openCreate() {
  editing.value = null
  form.value = defaultForm()
  formError.value = ''
  modalOpen.value = true
}

function openEdit(a: AppItem) {
  editing.value = a
  const oidc = a.oidc
  form.value = {
    code: a.code,
    name: a.name,
    description: a.description,
    access_mode: a.access_mode,
    default_role: a.default_role,
    home_url: a.home_url,
    icon_url: a.icon_url,
    show_in_portal: a.show_in_portal,
    enabled: a.enabled,
    sort_order: a.sort_order,

    enable_resource: Boolean(a.resource_uri),
    resource_uri: a.resource_uri || '',
    resource_scopes_text: (a.resource_scopes || []).join(' '),
    resource_skip_consent: a.resource_skip_consent ?? true,

    enable_oidc: Boolean(oidc),
    oidc_client_id: oidc?.client_id || '',
    oidc_auth_method: oidc?.token_endpoint_auth_method || 'client_secret_basic',
    oidc_redirect_uris_text: (oidc?.redirect_uris || []).join('\n'),
    oidc_logout_uris_text: (oidc?.post_logout_redirect_uris || []).join('\n'),
    oidc_allowed_scopes: oidc?.allowed_scopes?.length
      ? [...oidc.allowed_scopes]
      : ['openid', 'profile', 'email', 'roles', 'groups', 'offline_access'],
    oidc_enable_refresh: oidc ? oidc.grant_types.includes('refresh_token') : true,
    oidc_require_pkce: oidc?.require_pkce ?? false,
    oidc_skip_consent: oidc?.skip_consent ?? true,
    oidc_id_token_ttl: oidc?.id_token_ttl_seconds || 3600,
    oidc_access_token_ttl: oidc?.access_token_ttl_seconds || 3600,
    oidc_refresh_token_ttl: oidc?.refresh_token_ttl_seconds || 2592000,
  }
  formError.value = ''
  modalOpen.value = true
}

function showSecretDialog(appName: string, clientId: string, secret: string) {
  revealedAppName.value = appName
  revealedClientID.value = clientId
  revealedSecret.value = secret
  secretModalOpen.value = true
}

async function submitForm() {
  formError.value = ''
  saving.value = true
  try {
    const grantTypes = ['authorization_code']
    if (form.value.oidc_enable_refresh) {
      grantTypes.push('refresh_token')
    }

    const payload: AppPayload = {
      code: form.value.code.trim(),
      name: form.value.name.trim(),
      description: form.value.description,
      access_mode: form.value.access_mode,
      default_role: form.value.default_role.trim() || 'user',
      home_url: form.value.home_url.trim(),
      icon_url: form.value.icon_url.trim(),
      show_in_portal: form.value.show_in_portal,
      enabled: form.value.enabled,
      sort_order: Number(form.value.sort_order) || 100,
      resource_uri: form.value.enable_resource ? form.value.resource_uri.trim() : '',
      resource_scopes: form.value.enable_resource ? splitScopes(form.value.resource_scopes_text) : [],
      resource_skip_consent: form.value.enable_resource ? form.value.resource_skip_consent : true,
      oidc: form.value.enable_oidc
        ? {
            enabled: true,
            client_id: editing.value?.oidc ? editing.value.oidc.client_id : form.value.oidc_client_id.trim() || undefined,
            redirect_uris: splitLines(form.value.oidc_redirect_uris_text),
            post_logout_redirect_uris: splitLines(form.value.oidc_logout_uris_text),
            allowed_scopes: form.value.oidc_allowed_scopes,
            grant_types: grantTypes,
            token_endpoint_auth_method: form.value.oidc_auth_method,
            require_pkce: form.value.oidc_auth_method === 'none' ? true : form.value.oidc_require_pkce,
            skip_consent: form.value.oidc_skip_consent,
            id_token_ttl_seconds: Number(form.value.oidc_id_token_ttl) || 3600,
            access_token_ttl_seconds: Number(form.value.oidc_access_token_ttl) || 3600,
            refresh_token_ttl_seconds: Number(form.value.oidc_refresh_token_ttl) || 2592000,
          }
        : { enabled: false },
    }

    const res = editing.value
      ? await api.adminUpdateApp(editing.value.id, payload)
      : await api.adminCreateApp(payload)

    modalOpen.value = false
    await loadApps()

    if (res.data.oidc_client_secret && res.data.oidc) {
      showSecretDialog(res.data.name, res.data.oidc.client_id, res.data.oidc_client_secret)
    }
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : '保存失败'
  } finally {
    saving.value = false
  }
}

async function rotateSecret(a: AppItem) {
  if (!a.oidc) return
  if (!window.confirm(`确认轮换应用 "${a.name}" 的 OIDC Client Secret？旧密钥将立即失效，需同步更新目标应用配置。`)) {
    return
  }
  try {
    const res = await api.adminRotateAppOIDCSecret(a.id)
    await loadApps()
    if (res.data.oidc_client_secret && res.data.oidc) {
      showSecretDialog(res.data.name, res.data.oidc.client_id, res.data.oidc_client_secret)
    }
  } catch (e) {
    alert(e instanceof ApiError ? e.message : '轮换密钥失败')
  }
}

async function deleteApp(a: AppItem) {
  if (!window.confirm(`确认删除应用 "${a.name}" (${a.code})？关联的用户授权与 OIDC 配置及令牌将被一并删除。`)) return
  try {
    await api.adminDeleteApp(a.id)
    await loadApps()
  } catch (e) {
    alert(e instanceof ApiError ? e.message : '删除失败')
  }
}

const modeLabel: Record<string, string> = {
  restricted: '按授权访问',
  authenticated: '全员登录可访',
  public: '公开访问',
}

const authMethodShort: Record<string, string> = {
  client_secret_basic: 'Basic Secret',
  client_secret_post: 'POST Secret',
  none: 'Public PKCE',
}
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">应用配置</h1>
        <p class="text-sm text-slate-500 mt-1">
          管理接入 Vouch 的 OIDC 应用、外部 MCP 资源服务器（RFC 9728 / 8707 / 9068）与权限策略
        </p>
      </div>
      <div class="flex items-center gap-2.5">
        <button
          v-if="oidcInfo"
          type="button"
          class="px-3.5 py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 text-sm font-medium cursor-pointer"
          @click="showOIDCEndpoints = !showOIDCEndpoints"
        >
          {{ showOIDCEndpoints ? '收起 OIDC 端点' : 'OIDC 接入端点' }}
        </button>
        <button
          type="button"
          class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
          @click="openCreate"
        >
          + 注册应用
        </button>
      </div>
    </div>

    <!-- Collapsible OIDC Provider Discovery Reference -->
    <div v-if="oidcInfo && showOIDCEndpoints" class="mb-5 bg-white rounded-xl border border-slate-200 p-5">
      <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div class="flex items-center gap-2">
          <h2 class="text-sm font-semibold text-slate-900">OIDC Provider 接入端点</h2>
          <span class="px-2 py-0.5 text-xs font-mono rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
            RS256
          </span>
          <span v-if="oidcInfo.signing_keys.length > 0" class="text-xs text-slate-400 font-mono">
            kid: {{ oidcInfo.signing_keys[0].kid }}
          </span>
        </div>
        <span class="text-xs text-slate-400">OpenID Connect 1.0 Discovery / JWKS / UserInfo / RP-Initiated Logout</span>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
        <div
          v-for="item in [
            { key: 'issuer', label: 'Issuer URL', val: oidcInfo.issuer },
            { key: 'discovery', label: 'Discovery URL', val: oidcInfo.discovery_url },
            { key: 'authz', label: 'Authorization Endpoint', val: oidcInfo.authorization_endpoint },
            { key: 'token', label: 'Token Endpoint', val: oidcInfo.token_endpoint },
            { key: 'userinfo', label: 'UserInfo Endpoint', val: oidcInfo.userinfo_endpoint },
            { key: 'jwks', label: 'JWKS URI', val: oidcInfo.jwks_uri },
            { key: 'register', label: 'Dynamic Client Registration (RFC 7591)', val: oidcInfo.registration_endpoint },
            { key: 'logout', label: 'End Session Endpoint', val: oidcInfo.end_session_endpoint },
            { key: 'revoke', label: 'Revocation Endpoint', val: oidcInfo.revocation_endpoint },
          ]"
          :key="item.key"
          class="flex items-center justify-between gap-2 rounded-lg bg-slate-50 border border-slate-200/80 px-3 py-2"
        >
          <div class="min-w-0">
            <div class="text-[11px] text-slate-500">{{ item.label }}</div>
            <div class="font-mono text-slate-800 truncate">{{ item.val }}</div>
          </div>
          <button
            type="button"
            class="shrink-0 px-2 py-1 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-600 cursor-pointer"
            @click="copyText(item.key, item.val)"
          >
            {{ copiedKey === item.key ? '已复制' : '复制' }}
          </button>
        </div>
      </div>

      <div class="mt-4 border-t border-slate-100 pt-4">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-xs font-semibold text-slate-700">签名密钥（JWKS）</h3>
          <button
            v-if="oidcInfo.key_rotation_supported"
            type="button"
            :disabled="keyBusy"
            class="px-2.5 py-1 rounded border border-slate-300 bg-white hover:bg-slate-50 disabled:opacity-60 text-xs text-slate-700 cursor-pointer"
            @click="rotateSigningKey"
          >
            轮换签名密钥
          </button>
          <span v-else class="text-[11px] text-slate-400">密钥由配置文件固定，需替换配置进行轮换</span>
        </div>
        <div v-if="keyError" class="mb-2 rounded bg-red-50 border border-red-200 px-3 py-1.5 text-xs text-red-700">
          {{ keyError }}
        </div>
        <div class="space-y-1.5">
          <div
            v-for="k in oidcInfo.signing_keys"
            :key="k.kid"
            class="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 border border-slate-200/80 px-3 py-1.5 text-xs"
          >
            <div class="flex flex-wrap items-center gap-2 min-w-0">
              <span class="font-mono text-slate-800 truncate">{{ k.kid }}</span>
              <span class="text-slate-400">{{ k.algorithm }} · {{ k.source }}</span>
              <span v-if="k.primary" class="px-1.5 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">主密钥</span>
              <span v-if="k.encrypted" class="px-1.5 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">已加密</span>
            </div>
            <button
              v-if="!k.primary && k.source === 'database'"
              type="button"
              :disabled="keyBusy"
              class="px-2 py-0.5 rounded border border-red-200 bg-white hover:bg-red-50 disabled:opacity-60 text-red-600 cursor-pointer"
              @click="retireSigningKey(k.kid)"
            >
              停用
            </button>
          </div>
        </div>
      </div>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">
      {{ error }}
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">应用名称 / Code</th>
            <th class="px-4 py-3 font-medium">OIDC / MCP 资源配置</th>
            <th class="px-4 py-3 font-medium">访问策略</th>
            <th class="px-4 py-3 font-medium">状态</th>
            <th class="px-4 py-3 font-medium text-right">操作</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-if="loading">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">加载中...</td>
          </tr>
          <tr v-else-if="apps.length === 0">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">暂无已注册应用，点击右上角新增</td>
          </tr>
          <tr v-for="a in apps" :key="a.id" class="hover:bg-slate-50/60">
            <td class="px-4 py-3 align-top">
              <div class="font-medium text-slate-900">{{ a.name }}</div>
              <div class="text-xs font-mono text-slate-400">{{ a.code }}</div>
            </td>

            <td class="px-4 py-3 align-top space-y-1.5">
              <template v-if="a.oidc">
                <div class="flex flex-wrap items-center gap-1.5">
                  <span class="px-1.5 py-0.5 text-[11px] font-medium rounded bg-indigo-50 text-indigo-700 border border-indigo-200">
                    OIDC
                  </span>
                  <code class="text-xs font-mono text-slate-800">{{ a.oidc.client_id }}</code>
                  <button
                    type="button"
                    class="text-[11px] text-indigo-600 hover:underline cursor-pointer"
                    @click="copyText('cid_' + a.id, a.oidc.client_id)"
                  >
                    {{ copiedKey === 'cid_' + a.id ? '已复制' : '复制' }}
                  </button>
                  <span class="text-[11px] text-slate-400">
                    {{ authMethodShort[a.oidc.token_endpoint_auth_method] || a.oidc.token_endpoint_auth_method }}
                  </span>
                  <span v-if="a.oidc.client_secret_prefix" class="text-[11px] font-mono text-slate-400">
                    ({{ a.oidc.client_secret_prefix }}•••)
                  </span>
                  <span
                    v-if="a.oidc.skip_consent"
                    class="px-1.5 py-0.5 text-[10px] rounded bg-sky-50 text-sky-700 border border-sky-200"
                  >
                    无感 SSO
                  </span>
                </div>
                <div
                  v-if="a.oidc.redirect_uris.length > 0"
                  class="text-[11px] font-mono text-slate-400 truncate max-w-md"
                  :title="a.oidc.redirect_uris.join('\n')"
                >
                  {{ a.oidc.redirect_uris[0] }}
                  <span v-if="a.oidc.redirect_uris.length > 1"> (+{{ a.oidc.redirect_uris.length - 1 }})</span>
                </div>
              </template>
              <template v-if="a.resource_uri">
                <div class="flex flex-wrap items-center gap-1.5">
                  <span class="px-1.5 py-0.5 text-[11px] font-medium rounded bg-teal-50 text-teal-700 border border-teal-200">
                    MCP RS
                  </span>
                  <code class="text-xs font-mono text-slate-700 truncate max-w-xs" :title="a.resource_uri">
                    {{ a.resource_uri }}
                  </code>
                  <span
                    v-if="a.resource_skip_consent"
                    class="px-1.5 py-0.5 text-[10px] rounded bg-sky-50 text-sky-700 border border-sky-200"
                  >
                    无感授权
                  </span>
                  <button
                    type="button"
                    class="text-[11px] text-teal-700 hover:underline cursor-pointer"
                    @click="copyText('prm_' + a.id, buildResourceMetadataJSON(a))"
                  >
                    {{ copiedKey === 'prm_' + a.id ? '已复制 RFC 9728' : '复制 RFC 9728' }}
                  </button>
                </div>
              </template>
              <span v-if="!a.oidc && !a.resource_uri" class="text-xs text-slate-400">未开启 OIDC / MCP 资源（内部权限 / 门户应用）</span>
            </td>

            <td class="px-4 py-3 align-top">
              <span class="px-2 py-0.5 text-xs rounded-full bg-slate-100 text-slate-700">
                {{ modeLabel[a.access_mode] || a.access_mode }}
              </span>
              <div class="text-[11px] text-slate-400 mt-1 font-mono">
                默认角色: {{ a.default_role }}
              </div>
            </td>

            <td class="px-4 py-3 align-top">
              <span
                class="px-2 py-0.5 text-xs font-medium rounded-full"
                :class="a.enabled
                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  : 'bg-slate-100 text-slate-500 border border-slate-200'"
              >
                {{ a.enabled ? '已启用' : '已停用' }}
              </span>
            </td>

            <td class="px-4 py-3 align-top text-right space-x-2 whitespace-nowrap">
              <button class="text-indigo-600 hover:underline text-xs cursor-pointer" @click="openEdit(a)">编辑</button>
              <button
                v-if="a.oidc && a.oidc.token_endpoint_auth_method !== 'none'"
                class="text-amber-600 hover:underline text-xs cursor-pointer"
                @click="rotateSecret(a)"
              >
                轮换密钥
              </button>
              <button class="text-red-600 hover:underline text-xs cursor-pointer" @click="deleteApp(a)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Create / Edit App Modal -->
    <ModalDialog
      :open="modalOpen"
      :title="editing ? `编辑应用：${editing.name}` : '注册应用'"
      size="lg"
      @close="modalOpen = false"
    >
      <form class="space-y-5" @submit.prevent="submitForm">
        <div v-if="formError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3.5 py-2.5">
          {{ formError }}
        </div>

        <!-- Basic Info & Access Policy -->
        <div class="space-y-3.5">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">应用标识 (code) *</label>
              <input
                v-model="form.code"
                required
                placeholder="grafana / openwebui"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">应用名称 *</label>
              <input
                v-model="form.name"
                required
                placeholder="Grafana 监控平台"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">访问策略</label>
              <select v-model="form.access_mode" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm bg-white">
                <option value="restricted">restricted（仅授权用户或角色可登）</option>
                <option value="authenticated">authenticated（任意已登录用户可登）</option>
                <option value="public">public（公开访问）</option>
              </select>
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">默认角色（app_role）</label>
              <input
                v-model="form.default_role"
                placeholder="user"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">门户入口 URL</label>
              <input
                v-model="form.home_url"
                placeholder="https://grafana.yourdomain.com"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-700 mb-1">应用描述</label>
              <input
                v-model="form.description"
                placeholder="可选简介"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-6">
            <label class="flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <input v-model="form.enabled" type="checkbox" class="rounded text-indigo-600" />
              启用应用
            </label>
            <label class="flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <input v-model="form.show_in_portal" type="checkbox" class="rounded text-indigo-600" />
              在应用门户展示
            </label>
          </div>
        </div>

        <!-- OIDC SSO Config -->
        <div class="rounded-xl border border-indigo-200/80 p-4 space-y-3.5 bg-indigo-50/20">
          <label class="flex items-center justify-between cursor-pointer">
            <div>
              <div class="text-sm font-semibold text-slate-900">OIDC 单点登录配置 (OpenID Connect)</div>
              <div class="text-xs text-slate-500">
                签发 RS256 ID Token 与 UserInfo，自动按上方访问策略鉴权并注入 <code class="font-mono">app_role</code> 与 <code class="font-mono">roles</code>
              </div>
            </div>
            <input v-model="form.enable_oidc" type="checkbox" class="h-4 w-4 rounded text-indigo-600" />
          </label>

          <div v-if="form.enable_oidc" class="space-y-3.5 pt-1">
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium text-slate-700 mb-1">
                  Client ID
                  <span class="font-normal text-slate-400">
                    {{ editing?.oidc ? '（已锁定）' : '（留空默认复用应用 code）' }}
                  </span>
                </label>
                <input
                  v-model="form.oidc_client_id"
                  :disabled="Boolean(editing?.oidc)"
                  :placeholder="form.code || '默认复用应用 code'"
                  class="w-full rounded-lg border border-slate-300 bg-white disabled:bg-slate-100 disabled:text-slate-500 px-3 py-2 text-sm font-mono"
                />
              </div>

              <div>
                <label class="block text-xs font-medium text-slate-700 mb-1">Token 端点认证方式</label>
                <select
                  v-model="form.oidc_auth_method"
                  class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="client_secret_basic">client_secret_basic（机密客户端，推荐）</option>
                  <option value="client_secret_post">client_secret_post（机密客户端 POST）</option>
                  <option value="none">none（公开客户端 / SPA，强制 PKCE）</option>
                </select>
              </div>
            </div>

            <div>
              <label class="block text-xs font-medium text-slate-700 mb-1">回调地址 (Redirect URIs) *（每行一个）</label>
              <textarea
                v-model="form.oidc_redirect_uris_text"
                rows="2"
                required
                placeholder="https://grafana.yourdomain.com/login/generic_oauth"
                class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono"
              />
            </div>

            <div>
              <label class="block text-xs font-medium text-slate-700 mb-1">
                登出回调地址 (Post-Logout Redirect URIs)
                <span class="font-normal text-slate-400">（可选，每行一个）</span>
              </label>
              <textarea
                v-model="form.oidc_logout_uris_text"
                rows="2"
                placeholder="https://grafana.yourdomain.com/"
                class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono"
              />
            </div>

            <div>
              <label class="block text-xs font-medium text-slate-700 mb-1.5">允许的 Scopes</label>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                <label
                  v-for="sc in allScopes"
                  :key="sc.name"
                  class="flex items-center gap-2 text-xs text-slate-700 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 cursor-pointer hover:bg-slate-50"
                >
                  <input
                    type="checkbox"
                    :checked="form.oidc_allowed_scopes.includes(sc.name)"
                    class="rounded text-indigo-600"
                    @change="toggleScope(sc.name)"
                  />
                  <span>{{ sc.label }}</span>
                </label>
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-5">
              <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input v-model="form.oidc_skip_consent" type="checkbox" class="rounded text-indigo-600" />
                跳过授权确认页（内部应用无感 SSO）
              </label>
              <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  :checked="form.oidc_auth_method === 'none' || form.oidc_require_pkce"
                  :disabled="form.oidc_auth_method === 'none'"
                  class="rounded text-indigo-600"
                  @change="form.oidc_require_pkce = ($event.target as HTMLInputElement).checked"
                />
                强制 PKCE (S256)
              </label>
              <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input v-model="form.oidc_enable_refresh" type="checkbox" class="rounded text-indigo-600" />
                允许 Refresh Token
              </label>
            </div>

            <div class="grid grid-cols-3 gap-2.5">
              <div>
                <label class="block text-[11px] font-medium text-slate-600 mb-1">ID Token TTL (秒)</label>
                <input
                  v-model.number="form.oidc_id_token_ttl"
                  type="number"
                  min="60"
                  class="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label class="block text-[11px] font-medium text-slate-600 mb-1">Access Token TTL (秒)</label>
                <input
                  v-model.number="form.oidc_access_token_ttl"
                  type="number"
                  min="60"
                  class="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label class="block text-[11px] font-medium text-slate-600 mb-1">Refresh Token TTL (秒)</label>
                <input
                  v-model.number="form.oidc_refresh_token_ttl"
                  type="number"
                  min="300"
                  class="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            </div>
          </div>
        </div>

        <!-- External MCP / OAuth 2.1 Resource Server Config -->
        <div class="rounded-xl border border-teal-200/80 p-4 space-y-3.5 bg-teal-50/20">
          <label class="flex items-center justify-between cursor-pointer">
            <div>
              <div class="text-sm font-semibold text-slate-900">外部 MCP / OAuth 2.1 资源服务器（RFC 9728 / 8707 / 9068）</div>
              <div class="text-xs text-slate-500">
                允许 Antigravity / Claude Code / Cursor 通过 DCR + PKCE 为该资源服务器换取 <code class="font-mono">aud</code> 绑定的 RS256 <code class="font-mono">at+jwt</code> 令牌
              </div>
            </div>
            <input v-model="form.enable_resource" type="checkbox" class="h-4 w-4 rounded text-teal-600" />
          </label>

          <div v-if="form.enable_resource" class="space-y-3 pt-1">
            <div>
              <label class="block text-xs font-medium text-slate-700 mb-1">资源服务器规范 URI (Resource URI) *</label>
              <input
                v-model="form.resource_uri"
                required
                placeholder="https://agent.yourdomain.com/mcp"
                class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-teal-500"
              />
              <p class="text-[11px] text-slate-400 mt-1">
                与目标 MCP 服务 <code class="font-mono">/.well-known/oauth-protected-resource</code> 中的 <code class="font-mono">resource</code> 字段严格一致（仅支持 https:// 或本机 http://localhost）。
              </p>
            </div>

            <div>
              <label class="block text-xs font-medium text-slate-700 mb-1">
                允许的 Scopes
                <span class="font-normal text-slate-400">（可选，空格或逗号分隔；留空默认支持 openid profile email roles groups offline_access）</span>
              </label>
              <input
                v-model="form.resource_scopes_text"
                placeholder="openid profile email roles"
                class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono"
              />
            </div>

            <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
              <input v-model="form.resource_skip_consent" type="checkbox" class="rounded text-teal-600" />
              跳过授权确认页（已登录 Vouch 时 MCP 客户端无感完成 OAuth 授权）
            </label>

            <div v-if="form.resource_uri.trim()" class="rounded-lg bg-white border border-teal-200/80 p-3 space-y-2">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[11px] font-medium text-slate-600">RFC 9728 Protected Resource Metadata 模板</span>
                <button
                  type="button"
                  class="text-[11px] text-teal-700 hover:underline cursor-pointer"
                  @click="
                    copyText(
                      'form_prm',
                      buildResourceMetadataJSON({
                        code: form.code.trim() || 'app',
                        name: form.name.trim() || form.code.trim(),
                        resource_uri: form.resource_uri,
                        resource_scopes: splitScopes(form.resource_scopes_text),
                      }),
                    )
                  "
                >
                  {{ copiedKey === 'form_prm' ? '已复制 JSON' : '复制 JSON' }}
                </button>
              </div>
              <pre class="text-[11px] font-mono text-slate-700 bg-slate-50 rounded p-2 overflow-x-auto">{{
                buildResourceMetadataJSON({
                  code: form.code.trim() || 'app',
                  name: form.name.trim() || form.code.trim(),
                  resource_uri: form.resource_uri,
                  resource_scopes: splitScopes(form.resource_scopes_text),
                })
              }}</pre>
              <div v-if="form.code.trim()" class="text-[11px] text-slate-500">
                也可由目标网关直接反代至：
                <code class="font-mono text-slate-700 break-all">{{ resourceMetadataProxyURL(form.code.trim()) }}</code>
              </div>
            </div>
          </div>
        </div>

        <div class="flex justify-end gap-2 pt-2 border-t border-slate-100">
          <button
            type="button"
            class="px-4 py-2 text-sm rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 cursor-pointer"
            @click="modalOpen = false"
          >
            取消
          </button>
          <button
            type="submit"
            :disabled="saving"
            class="px-4 py-2 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-60 cursor-pointer"
          >
            {{ saving ? '保存中...' : '保存' }}
          </button>
        </div>
      </form>
    </ModalDialog>

    <!-- One-time OIDC Client Secret Modal -->
    <ModalDialog
      :open="secretModalOpen"
      title="请妥善保存 OIDC Client Secret"
      size="md"
      @close="secretModalOpen = false"
    >
      <div class="space-y-4">
        <div class="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3.5 py-2.5">
          <strong>Client Secret 仅展示这一次</strong>，关闭弹窗后无法再次查看明文（如遗失可在应用行点击「轮换密钥」重新生成）。
        </div>

        <div class="space-y-3 text-sm">
          <div>
            <div class="text-xs text-slate-500 mb-1">应用名称</div>
            <div class="font-medium text-slate-900">{{ revealedAppName }}</div>
          </div>

          <div>
            <div class="text-xs text-slate-500 mb-1">Client ID</div>
            <div class="flex items-center gap-2">
              <code class="flex-1 rounded-lg bg-slate-100 px-3 py-2 text-xs font-mono text-slate-900 break-all">
                {{ revealedClientID }}
              </code>
              <button
                type="button"
                class="shrink-0 px-3 py-2 rounded-lg border border-slate-300 hover:bg-slate-50 text-xs font-medium cursor-pointer"
                @click="copyText('modal_cid', revealedClientID)"
              >
                {{ copiedKey === 'modal_cid' ? '已复制' : '复制' }}
              </button>
            </div>
          </div>

          <div>
            <div class="text-xs text-slate-500 mb-1">Client Secret</div>
            <div class="flex items-center gap-2">
              <code class="flex-1 rounded-lg bg-slate-100 px-3 py-2 text-xs font-mono text-slate-900 break-all">
                {{ revealedSecret }}
              </code>
              <button
                type="button"
                class="shrink-0 px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-medium cursor-pointer"
                @click="copyText('modal_secret', revealedSecret)"
              >
                {{ copiedKey === 'modal_secret' ? '已复制' : '复制' }}
              </button>
            </div>
          </div>
        </div>

        <div class="flex justify-end pt-2">
          <button
            type="button"
            class="px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium cursor-pointer"
            @click="secretModalOpen = false"
          >
            我已妥善保存
          </button>
        </div>
      </div>
    </ModalDialog>
  </AppLayout>
</template>
