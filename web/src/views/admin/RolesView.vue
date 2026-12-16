<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import ModalDialog from '../../components/ModalDialog.vue'
import {
  api,
  ApiError,
  formatTime,
  isSuperAdminUser,
  type AppItem,
  type RoleDetail,
  type User,
} from '../../api/client'

const roles = ref<RoleDetail[]>([])
const apps = ref<AppItem[]>([])
const users = ref<User[]>([])
const loading = ref(true)
const error = ref('')

// Create / Edit modal state
const modalOpen = ref(false)
const editingRole = ref<RoleDetail | null>(null)
const form = ref({
  code: '',
  name: '',
  description: '',
})
const selectedAppRoles = ref<Record<string, string>>({})
const selectedUserIds = ref<string[]>([])
const appSearch = ref('')
const onlyRestrictedApps = ref(false)
const formError = ref('')
const saving = ref(false)

async function loadAll() {
  loading.value = true
  error.value = ''
  try {
    const [rRes, aRes, uRes] = await Promise.all([
      api.adminListRoles(),
      api.adminListApps(),
      api.adminListUsers({ page: 1, page_size: 100 }),
    ])
    roles.value = rRes.data
    apps.value = aRes.data
    users.value = uRes.data
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : '加载角色列表失败'
  } finally {
    loading.value = false
  }
}

onMounted(loadAll)

const filteredApps = computed(() => {
  const kw = appSearch.value.trim().toLowerCase()
  return apps.value.filter((a) => {
    if (onlyRestrictedApps.value && a.access_mode !== 'restricted') {
      return false
    }
    if (!kw) return true
    return (
      a.name.toLowerCase().includes(kw) ||
      a.code.toLowerCase().includes(kw) ||
      (a.oidc?.client_id || '').toLowerCase().includes(kw) ||
      (a.home_url || '').toLowerCase().includes(kw)
    )
  })
})

const selectedAppCount = computed(() => Object.keys(selectedAppRoles.value).length)

function isAppSelected(appId: string): boolean {
  return Object.prototype.hasOwnProperty.call(selectedAppRoles.value, appId)
}

function toggleApp(app: AppItem) {
  const next = { ...selectedAppRoles.value }
  if (Object.prototype.hasOwnProperty.call(next, app.id)) {
    delete next[app.id]
  } else {
    next[app.id] = app.default_role || 'user'
  }
  selectedAppRoles.value = next
}

function updateAppRole(appId: string, roleVal: string) {
  selectedAppRoles.value = {
    ...selectedAppRoles.value,
    [appId]: roleVal,
  }
}

function selectAllFilteredApps() {
  const next = { ...selectedAppRoles.value }
  for (const a of filteredApps.value) {
    if (!Object.prototype.hasOwnProperty.call(next, a.id)) {
      next[a.id] = a.default_role || 'user'
    }
  }
  selectedAppRoles.value = next
}

function clearAllSelectedApps() {
  selectedAppRoles.value = {}
}

function toggleUser(userId: string) {
  if (selectedUserIds.value.includes(userId)) {
    selectedUserIds.value = selectedUserIds.value.filter((id) => id !== userId)
  } else {
    selectedUserIds.value = [...selectedUserIds.value, userId]
  }
}

function openCreate() {
  editingRole.value = null
  form.value = { code: '', name: '', description: '' }
  selectedAppRoles.value = {}
  selectedUserIds.value = []
  appSearch.value = ''
  onlyRestrictedApps.value = false
  formError.value = ''
  modalOpen.value = true
}

function openEdit(r: RoleDetail) {
  editingRole.value = r
  form.value = {
    code: r.code,
    name: r.name,
    description: r.description,
  }
  const appMap: Record<string, string> = {}
  for (const g of r.apps) {
    appMap[g.app_id] = g.app_role || 'user'
  }
  selectedAppRoles.value = appMap
  selectedUserIds.value = r.members.map((m) => m.user_id)
  appSearch.value = ''
  onlyRestrictedApps.value = false
  formError.value = ''
  modalOpen.value = true
}

async function submitForm() {
  formError.value = ''
  saving.value = true
  try {
    const isSystem = !!editingRole.value?.is_system
    const payload: {
      code: string
      name: string
      description: string
      apps?: Array<{ app_id: string; app_role: string }>
      user_ids: string[]
    } = {
      code: form.value.code,
      name: form.value.name,
      description: form.value.description,
      user_ids: selectedUserIds.value,
    }
    if (!isSystem) {
      payload.apps = Object.entries(selectedAppRoles.value).map(([app_id, app_role]) => ({
        app_id,
        app_role: app_role.trim() || 'user',
      }))
    }
    if (editingRole.value) {
      await api.adminUpdateRole(editingRole.value.id, payload)
    } else {
      await api.adminCreateRole(payload)
    }
    modalOpen.value = false
    await loadAll()
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : '保存角色失败'
  } finally {
    saving.value = false
  }
}

async function deleteRole(r: RoleDetail) {
  if (
    !window.confirm(
      `确认删除角色 "${r.name}" (${r.code})？关联成员将自动失去通过该角色继承的应用访问权限。`,
    )
  ) {
    return
  }
  try {
    await api.adminDeleteRole(r.id)
    await loadAll()
  } catch (e) {
    alert(e instanceof ApiError ? e.message : '删除失败')
  }
}

const modeLabel: Record<string, string> = {
  restricted: '按授权',
  authenticated: '全员',
  public: '公开',
}
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">角色管理</h1>
        <p class="text-sm text-slate-500 mt-1">
          将一组受保护的公网服务打包为角色（如「家庭成员」「访客」），按角色批量授权；单用户例外可在「权限授权」单独覆盖
        </p>
      </div>
      <button
        type="button"
        class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
        @click="openCreate"
      >
        + 新增角色
      </button>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">
      {{ error }}
    </div>

    <div v-if="loading" class="bg-white rounded-xl border border-slate-200 px-4 py-12 text-center text-sm text-slate-400">
      加载中...
    </div>

    <div
      v-else-if="roles.length === 0"
      class="bg-white rounded-xl border border-dashed border-slate-300 px-6 py-12 text-center"
    >
      <p class="text-sm font-medium text-slate-700">还没有创建任何角色</p>
      <p class="text-xs text-slate-500 mt-1">
        建议把所有公网服务设为 restricted，再按人群创建角色（例如 family / guest），一键批量授权
      </p>
      <button
        type="button"
        class="mt-4 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
        @click="openCreate"
      >
        + 创建第一个角色
      </button>
    </div>

    <div v-else class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div
        v-for="r in roles"
        :key="r.id"
        class="bg-white rounded-xl border p-5 flex flex-col justify-between gap-4"
        :class="r.is_system ? 'border-indigo-200 ring-1 ring-indigo-100' : 'border-slate-200'"
      >
        <div class="space-y-4">
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <div class="flex items-center gap-2 flex-wrap">
                <h2 class="text-base font-semibold text-slate-900">{{ r.name }}</h2>
                <span class="px-2 py-0.5 text-xs font-mono rounded bg-slate-100 text-slate-600">
                  {{ r.code }}
                </span>
                <span
                  v-if="r.is_system"
                  class="px-2 py-0.5 text-[11px] font-medium rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200"
                >
                  系统内置
                </span>
              </div>
              <p v-if="r.description" class="text-xs text-slate-500 mt-1">{{ r.description }}</p>
            </div>
            <div class="flex items-center gap-3 shrink-0">
              <button
                type="button"
                class="text-indigo-600 hover:underline text-xs font-medium cursor-pointer"
                @click="openEdit(r)"
              >
                {{ r.is_system ? '管理成员' : '编辑配置' }}
              </button>
              <button
                v-if="!r.is_system"
                type="button"
                class="text-red-600 hover:underline text-xs font-medium cursor-pointer"
                @click="deleteRole(r)"
              >
                删除
              </button>
            </div>
          </div>

          <div v-if="r.is_system">
            <div class="text-xs font-medium text-slate-500 mb-1.5">权限范围</div>
            <div class="flex flex-wrap gap-1.5">
              <span class="inline-flex items-center px-2.5 py-0.5 text-xs rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200">
                全部已启用应用（含未来新增）
              </span>
              <span class="inline-flex items-center px-2.5 py-0.5 text-xs rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200">
                Vouch 管理后台
              </span>
              <span class="inline-flex items-center px-2.5 py-0.5 text-xs rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200">
                MCP 管理员
              </span>
            </div>
          </div>
          <div v-else>
            <div class="text-xs font-medium text-slate-500 mb-1.5">
              可访问应用（{{ r.app_count }}）
            </div>
            <div v-if="r.apps.length === 0" class="text-xs text-slate-400">暂未绑定应用</div>
            <div v-else class="flex flex-wrap gap-1.5">
              <span
                v-for="a in r.apps"
                :key="a.app_id"
                class="inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200/80"
              >
                <span class="font-medium">{{ a.app_name || a.app_code }}</span>
                <span class="text-indigo-400">·</span>
                <span class="font-mono text-[11px]">{{ a.app_role }}</span>
              </span>
            </div>
          </div>

          <div>
            <div class="text-xs font-medium text-slate-500 mb-1.5">
              成员账号（{{ r.member_count }}）
            </div>
            <div v-if="r.members.length === 0" class="text-xs text-slate-400">暂无成员</div>
            <div v-else class="flex flex-wrap gap-1.5">
              <span
                v-for="m in r.members"
                :key="m.user_id"
                class="inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded-md border"
                :class="
                  m.status === 'active'
                    ? 'bg-slate-50 text-slate-700 border-slate-200'
                    : 'bg-slate-100 text-slate-400 border-slate-200 line-through'
                "
              >
                <span class="font-mono">{{ m.username }}</span>
                <span v-if="m.display_name && m.display_name !== m.username" class="text-slate-400">
                  ({{ m.display_name }})
                </span>
              </span>
            </div>
          </div>
        </div>

        <div class="pt-3 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-400">
          <span>更新于 {{ formatTime(r.updated_at) }}</span>
          <span>个人直授可覆盖此角色配置</span>
        </div>
      </div>
    </div>

    <ModalDialog
      :open="modalOpen"
      :title="editingRole ? `编辑角色：${editingRole.name}` : '新增角色'"
      size="lg"
      @close="modalOpen = false"
    >
      <form class="space-y-5" @submit.prevent="submitForm">
        <div v-if="formError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
          {{ formError }}
        </div>

        <!-- Basic info -->
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">角色标识 (code)</label>
            <input
              v-model="form.code"
              :disabled="!!editingRole?.is_system"
              required
              placeholder="例如：family / guest / ops"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono disabled:bg-slate-100 disabled:text-slate-500"
            />
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">角色名称</label>
            <input
              v-model="form.name"
              required
              placeholder="例如：家庭成员"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">说明（可选）</label>
          <input
            v-model="form.description"
            placeholder="例如：可访问相册、影音、笔记等日常家庭服务"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        <!-- System role notice OR App checklist -->
        <div
          v-if="editingRole?.is_system"
          class="rounded-lg bg-indigo-50/70 border border-indigo-200 px-4 py-3 text-xs text-indigo-800 space-y-1"
        >
          <div class="font-medium">系统内置角色权限说明</div>
          <p class="text-indigo-700/90">
            拥有 <span class="font-mono font-semibold">{{ editingRole.code }}</span> 角色的成员自动获得 Vouch 管理后台、MCP 管理员以及所有已启用应用（含未来新增应用）的访问权限，无需逐个勾选应用；如需对单个应用覆写应用内角色（app_role），可在「权限授权」中单独配置。
          </p>
        </div>

        <div v-else>
          <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
            <label class="text-sm font-medium text-slate-700">
              绑定应用与下游角色
              <span class="ml-1.5 text-xs font-normal text-indigo-600">
                已选 {{ selectedAppCount }} / {{ apps.length }}
              </span>
            </label>
            <div class="flex items-center gap-2 text-xs">
              <button
                type="button"
                class="text-indigo-600 hover:underline cursor-pointer"
                @click="selectAllFilteredApps"
              >
                全选当前
              </button>
              <span class="text-slate-300">|</span>
              <button
                type="button"
                class="text-slate-500 hover:underline cursor-pointer"
                @click="clearAllSelectedApps"
              >
                清空
              </button>
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-2 mb-2">
            <input
              v-model="appSearch"
              type="search"
              placeholder="按应用名 / code / Client ID / 入口 URL 快速筛选..."
              class="flex-1 min-w-[180px] rounded-lg border border-slate-300 px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
            <label class="flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer whitespace-nowrap">
              <input v-model="onlyRestrictedApps" type="checkbox" class="rounded border-slate-300" />
              仅看按授权访问 (restricted)
            </label>
          </div>

          <div class="border border-slate-200 rounded-lg max-h-60 overflow-y-auto divide-y divide-slate-100">
            <div
              v-if="filteredApps.length === 0"
              class="px-3 py-6 text-center text-xs text-slate-400"
            >
              没有匹配的应用
            </div>
            <div
              v-for="a in filteredApps"
              :key="a.id"
              class="px-3 py-2 flex items-center justify-between gap-3 hover:bg-slate-50/70"
            >
              <label class="flex items-start gap-2.5 min-w-0 flex-1 cursor-pointer">
                <input
                  type="checkbox"
                  :checked="isAppSelected(a.id)"
                  class="mt-0.5 rounded border-slate-300 text-indigo-600"
                  @change="toggleApp(a)"
                />
                <div class="min-w-0">
                  <div class="flex items-center gap-1.5 flex-wrap">
                    <span class="text-sm font-medium text-slate-900">{{ a.name }}</span>
                    <span class="text-xs font-mono text-slate-400">{{ a.code }}</span>
                    <span
                      class="px-1.5 py-0.5 text-[10px] rounded bg-slate-100 text-slate-600"
                    >
                      {{ modeLabel[a.access_mode] || a.access_mode }}
                    </span>
                    <span
                      v-if="!a.enabled"
                      class="px-1.5 py-0.5 text-[10px] rounded bg-amber-50 text-amber-700"
                    >
                      已停用
                    </span>
                  </div>
                  <div class="text-[11px] font-mono text-slate-400 truncate">
                    {{ a.oidc ? `OIDC: ${a.oidc.client_id}` : (a.home_url || '内部权限应用') }}
                  </div>
                </div>
              </label>

              <div v-if="isAppSelected(a.id)" class="shrink-0 flex items-center gap-1.5">
                <span class="text-[11px] text-slate-400">角色</span>
                <input
                  :value="selectedAppRoles[a.id]"
                  :list="a.code === 'vouch-mcp' ? 'mcp-role-presets' : 'app-role-presets'"
                  placeholder="user"
                  class="w-24 rounded border border-slate-300 px-2 py-1 text-xs font-mono bg-white"
                  @input="updateAppRole(a.id, ($event.target as HTMLInputElement).value)"
                />
              </div>
            </div>
          </div>
        </div>

        <!-- Member checklist -->
        <div>
          <label class="block text-sm font-medium text-slate-700 mb-2">
            成员账号
            <span class="ml-1.5 text-xs font-normal text-indigo-600">
              已选 {{ selectedUserIds.length }} 位
            </span>
            <span v-if="editingRole?.is_system" class="ml-2 text-xs font-normal text-slate-400">
              （至少保留 1 位正常状态的超级管理员）
            </span>
          </label>
          <div class="border border-slate-200 rounded-lg p-3 max-h-40 overflow-y-auto">
            <div v-if="users.length === 0" class="text-xs text-slate-400 text-center py-2">暂无用户</div>
            <div v-else class="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <label
                v-for="u in users"
                :key="u.id"
                class="flex items-center gap-2 text-sm text-slate-700 cursor-pointer rounded px-2 py-1 hover:bg-slate-50"
              >
                <input
                  type="checkbox"
                  :checked="selectedUserIds.includes(u.id)"
                  class="rounded border-slate-300 text-indigo-600"
                  @change="toggleUser(u.id)"
                />
                <span class="font-mono text-xs font-medium text-slate-900">{{ u.username }}</span>
                <span v-if="u.display_name && u.display_name !== u.username" class="text-xs text-slate-400 truncate">
                  {{ u.display_name }}
                </span>
                <span
                  v-if="isSuperAdminUser(u)"
                  class="px-1.5 py-0.5 text-[10px] rounded bg-indigo-50 text-indigo-700 border border-indigo-200 shrink-0"
                >
                  超管
                </span>
              </label>
            </div>
          </div>
        </div>

        <datalist id="app-role-presets">
          <option value="user" />
          <option value="viewer" />
          <option value="editor" />
          <option value="admin" />
        </datalist>
        <datalist id="mcp-role-presets">
          <option value="auditor" />
          <option value="operator" />
          <option value="admin" />
        </datalist>

        <div class="flex justify-end gap-2 pt-2">
          <button
            type="button"
            class="px-4 py-2 text-sm rounded-lg border border-slate-300 cursor-pointer"
            @click="modalOpen = false"
          >
            取消
          </button>
          <button
            type="submit"
            :disabled="saving"
            class="px-4 py-2 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 cursor-pointer"
          >
            {{ saving ? '保存中...' : '保存角色' }}
          </button>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>
