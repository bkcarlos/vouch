<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import ModalDialog from '../../components/ModalDialog.vue'
import { api, ApiError, formatTime, type AppItem, type GrantDetail, type User } from '../../api/client'

const grants = ref<GrantDetail[]>([])
const users = ref<User[]>([])
const apps = ref<AppItem[]>([])
const filterAppId = ref('')
const filterUserId = ref('')
const loading = ref(true)

const modalOpen = ref(false)
const form = ref({ user_id: '', app_id: '', role: 'user' })
const formError = ref('')
const saving = ref(false)

const selectedApp = computed(() => apps.value.find((a) => a.id === form.value.app_id))

async function loadAll() {
  loading.value = true
  try {
    const [gRes, uRes, aRes] = await Promise.all([
      api.adminListGrants({ user_id: filterUserId.value, app_id: filterAppId.value }),
      api.adminListUsers({ page: 1, page_size: 100 }),
      api.adminListApps(),
    ])
    grants.value = gRes.data
    users.value = uRes.data
    apps.value = aRes.data
  } finally {
    loading.value = false
  }
}

async function reloadGrants() {
  loading.value = true
  try {
    const res = await api.adminListGrants({ user_id: filterUserId.value, app_id: filterAppId.value })
    grants.value = res.data
  } finally {
    loading.value = false
  }
}

onMounted(loadAll)

function openGrantModal() {
  form.value = {
    user_id: users.value[0]?.id || '',
    app_id: apps.value[0]?.id || '',
    role: 'user',
  }
  formError.value = ''
  modalOpen.value = true
}

async function submitGrant() {
  formError.value = ''
  saving.value = true
  try {
    await api.adminUpsertGrant(form.value)
    modalOpen.value = false
    await reloadGrants()
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : '授权失败'
  } finally {
    saving.value = false
  }
}

async function revokeGrant(g: GrantDetail) {
  if (!window.confirm(`确认撤销 ${g.username} 对 ${g.app_name} 的访问权限？`)) return
  await api.adminDeleteGrant(g.id)
  await reloadGrants()
}
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">权限授权</h1>
        <p class="text-sm text-slate-500 mt-1">
          管理单用户的应用直授权限与应用内角色（OIDC app_role）；优先级高于「角色管理」，适合例外覆盖或临时授权
        </p>
      </div>
      <button
        type="button"
        class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
        @click="openGrantModal"
      >
        + 分配权限
      </button>
    </div>

    <div class="mb-4 flex flex-wrap gap-3">
      <select
        v-model="filterAppId"
        class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
        @change="reloadGrants"
      >
        <option value="">全部应用</option>
        <option v-for="a in apps" :key="a.id" :value="a.id">{{ a.name }} ({{ a.code }})</option>
      </select>

      <select
        v-model="filterUserId"
        class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
        @change="reloadGrants"
      >
        <option value="">全部用户</option>
        <option v-for="u in users" :key="u.id" :value="u.id">{{ u.username }} ({{ u.display_name || u.username }})</option>
      </select>
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">用户</th>
            <th class="px-4 py-3 font-medium">目标应用</th>
            <th class="px-4 py-3 font-medium">应用内角色</th>
            <th class="px-4 py-3 font-medium">更新时间</th>
            <th class="px-4 py-3 font-medium text-right">操作</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-if="loading">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">加载中...</td>
          </tr>
          <tr v-else-if="grants.length === 0">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">暂无授权记录</td>
          </tr>
          <tr v-for="g in grants" :key="g.id" class="hover:bg-slate-50/60">
            <td class="px-4 py-3">
              <span class="font-mono font-medium text-slate-900">{{ g.username }}</span>
              <span class="text-xs text-slate-400 ml-1.5">{{ g.display_name }}</span>
            </td>
            <td class="px-4 py-3">
              <span class="font-medium text-slate-900">{{ g.app_name }}</span>
              <span class="text-xs font-mono text-slate-400 ml-1.5">{{ g.app_code }}</span>
            </td>
            <td class="px-4 py-3">
              <span class="px-2 py-0.5 text-xs font-mono rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">
                {{ g.role }}
              </span>
            </td>
            <td class="px-4 py-3 text-xs text-slate-500">{{ formatTime(g.updated_at) }}</td>
            <td class="px-4 py-3 text-right">
              <button class="text-red-600 hover:underline text-xs cursor-pointer" @click="revokeGrant(g)">撤销</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <ModalDialog :open="modalOpen" title="分配或更新应用权限" @close="modalOpen = false">
      <form class="space-y-4" @submit.prevent="submitGrant">
        <div v-if="formError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
          {{ formError }}
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">选择用户</label>
          <select v-model="form.user_id" required class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
            <option v-for="u in users" :key="u.id" :value="u.id">{{ u.username }} — {{ u.display_name }}</option>
          </select>
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">选择应用</label>
          <select v-model="form.app_id" required class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
            <option v-for="a in apps" :key="a.id" :value="a.id">{{ a.name }} ({{ a.code }})</option>
          </select>
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">应用角色（注入 OIDC app_role）</label>
          <input
            v-model="form.role"
            required
            :list="selectedApp?.code === 'vouch-mcp' ? 'grant-mcp-roles' : 'grant-app-roles'"
            placeholder="例如：admin / editor / user / viewer"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono"
          />
          <datalist id="grant-app-roles">
            <option value="user" />
            <option value="viewer" />
            <option value="editor" />
            <option value="admin" />
          </datalist>
          <datalist id="grant-mcp-roles">
            <option value="auditor" />
            <option value="operator" />
            <option value="admin" />
          </datalist>
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="px-4 py-2 text-sm rounded-lg border border-slate-300 cursor-pointer" @click="modalOpen = false">
            取消
          </button>
          <button type="submit" :disabled="saving" class="px-4 py-2 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 cursor-pointer">
            {{ saving ? '保存中...' : '确认授权' }}
          </button>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>
