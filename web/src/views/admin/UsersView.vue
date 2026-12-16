<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import ModalDialog from '../../components/ModalDialog.vue'
import { api, ApiError, formatTime, type RoleDetail, type User } from '../../api/client'

const users = ref<User[]>([])
const allRoles = ref<RoleDetail[]>([])
const total = ref(0)
const page = ref(1)
const query = ref('')
const statusFilter = ref('')
const loading = ref(true)
const error = ref('')

// Create / Edit modal
const modalOpen = ref(false)
const editingUser = ref<User | null>(null)
const form = ref({
  username: '',
  display_name: '',
  email: '',
  password: '',
  status: 'active',
  role_ids: [] as string[],
})
const formError = ref('')
const saving = ref(false)

// Reset password modal
const resetModalOpen = ref(false)
const resetTarget = ref<User | null>(null)
const resetPasswordVal = ref('')
const resetError = ref('')

async function loadUsers() {
  loading.value = true
  error.value = ''
  try {
    const [res, rRes] = await Promise.all([
      api.adminListUsers({
        q: query.value,
        status: statusFilter.value,
        page: page.value,
        page_size: 20,
      }),
      api.adminListRoles(),
    ])
    users.value = res.data
    total.value = res.pagination.total
    allRoles.value = rRes.data
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : '加载用户列表失败'
  } finally {
    loading.value = false
  }
}

onMounted(loadUsers)

function toggleFormRole(roleId: string) {
  if (form.value.role_ids.includes(roleId)) {
    form.value.role_ids = form.value.role_ids.filter((id) => id !== roleId)
  } else {
    form.value.role_ids = [...form.value.role_ids, roleId]
  }
}

function openCreate() {
  editingUser.value = null
  form.value = {
    username: '',
    display_name: '',
    email: '',
    password: '',
    status: 'active',
    role_ids: [],
  }
  formError.value = ''
  modalOpen.value = true
}

function openEdit(u: User) {
  editingUser.value = u
  form.value = {
    username: u.username,
    display_name: u.display_name,
    email: u.email,
    password: '',
    status: u.status,
    role_ids: (u.roles || []).map((r) => r.id),
  }
  formError.value = ''
  modalOpen.value = true
}

async function submitForm() {
  formError.value = ''
  saving.value = true
  try {
    if (editingUser.value) {
      await api.adminUpdateUser(editingUser.value.id, {
        display_name: form.value.display_name,
        email: form.value.email,
        status: form.value.status,
        role_ids: form.value.role_ids,
      })
    } else {
      await api.adminCreateUser({
        username: form.value.username,
        display_name: form.value.display_name,
        email: form.value.email,
        password: form.value.password,
        role_ids: form.value.role_ids,
      })
    }
    modalOpen.value = false
    await loadUsers()
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : '保存失败'
  } finally {
    saving.value = false
  }
}

function openResetPassword(u: User) {
  resetTarget.value = u
  resetPasswordVal.value = ''
  resetError.value = ''
  resetModalOpen.value = true
}

async function submitResetPassword() {
  if (!resetTarget.value) return
  resetError.value = ''
  try {
    await api.adminResetPassword(resetTarget.value.id, resetPasswordVal.value)
    resetModalOpen.value = false
  } catch (e) {
    resetError.value = e instanceof ApiError ? e.message : '重置失败'
  }
}

async function deleteUser(u: User) {
  if (!window.confirm(`确认删除用户 "${u.username}"？该用户的会话与授权将被一并删除。`)) return
  try {
    await api.adminDeleteUser(u.id)
    await loadUsers()
  } catch (e) {
    alert(e instanceof ApiError ? e.message : '删除失败')
  }
}
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">用户管理</h1>
        <p class="text-sm text-slate-500 mt-1">共 {{ total }} 个账号</p>
      </div>
      <button
        type="button"
        class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
        @click="openCreate"
      >
        + 新增用户
      </button>
    </div>

    <div class="mb-4 flex flex-wrap gap-3">
      <input
        v-model="query"
        type="search"
        placeholder="搜索用户名 / 姓名 / 邮箱"
        class="w-64 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
        @keyup.enter="page = 1; loadUsers()"
      />
      <select
        v-model="statusFilter"
        class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
        @change="page = 1; loadUsers()"
      >
        <option value="">全部状态</option>
        <option value="active">正常</option>
        <option value="disabled">已禁用</option>
      </select>
      <button
        type="button"
        class="px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-sm text-slate-700 cursor-pointer"
        @click="page = 1; loadUsers()"
      >
        查询
      </button>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">
      {{ error }}
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">用户名</th>
            <th class="px-4 py-3 font-medium">显示名 / 邮箱</th>
            <th class="px-4 py-3 font-medium">状态</th>
            <th class="px-4 py-3 font-medium">角色</th>
            <th class="px-4 py-3 font-medium">最近登录</th>
            <th class="px-4 py-3 font-medium text-right">操作</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-if="loading">
            <td colspan="6" class="px-4 py-8 text-center text-slate-400">加载中...</td>
          </tr>
          <tr v-else-if="users.length === 0">
            <td colspan="6" class="px-4 py-8 text-center text-slate-400">暂无用户</td>
          </tr>
          <tr v-for="u in users" :key="u.id" class="hover:bg-slate-50/60">
            <td class="px-4 py-3 font-mono font-medium text-slate-900">{{ u.username }}</td>
            <td class="px-4 py-3">
              <div class="text-slate-900">{{ u.display_name || '—' }}</div>
              <div class="text-xs text-slate-400">{{ u.email || '—' }}</div>
            </td>
            <td class="px-4 py-3">
              <span
                class="px-2 py-0.5 text-xs font-medium rounded-full"
                :class="u.status === 'active'
                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  : 'bg-slate-100 text-slate-500 border border-slate-200'"
              >
                {{ u.status === 'active' ? '正常' : '已禁用' }}
              </span>
            </td>
            <td class="px-4 py-3">
              <div class="flex flex-wrap items-center gap-1">
                <span
                  v-for="r in u.roles || []"
                  :key="r.id"
                  class="px-2 py-0.5 text-xs font-medium rounded-full border"
                  :class="
                    r.is_system
                      ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                      : 'bg-slate-100 text-slate-700 border-slate-200'
                  "
                >
                  {{ r.name }}
                </span>
                <span v-if="!u.roles || u.roles.length === 0" class="text-xs text-slate-500">
                  普通用户
                </span>
              </div>
            </td>
            <td class="px-4 py-3 text-xs text-slate-500">{{ formatTime(u.last_login_at) }}</td>
            <td class="px-4 py-3 text-right space-x-2 whitespace-nowrap">
              <button class="text-indigo-600 hover:underline text-xs cursor-pointer" @click="openEdit(u)">编辑</button>
              <button class="text-slate-600 hover:underline text-xs cursor-pointer" @click="openResetPassword(u)">重置密码</button>
              <button class="text-red-600 hover:underline text-xs cursor-pointer" @click="deleteUser(u)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <ModalDialog :open="modalOpen" :title="editingUser ? '编辑用户' : '新增用户'" @close="modalOpen = false">
      <form class="space-y-4" @submit.prevent="submitForm">
        <div v-if="formError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
          {{ formError }}
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">用户名（ASCII，用于 OIDC preferred_username）</label>
          <input
            v-model="form.username"
            :disabled="!!editingUser"
            required
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-100"
          />
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">显示名</label>
          <input v-model="form.display_name" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">邮箱</label>
          <input v-model="form.email" type="email" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
        </div>

        <div v-if="!editingUser">
          <label class="block text-sm font-medium text-slate-700 mb-1">初始密码（至少 8 位）</label>
          <input v-model="form.password" type="password" required minlength="8" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
        </div>

        <div v-if="editingUser">
          <label class="block text-sm font-medium text-slate-700 mb-1">账号状态</label>
          <select v-model="form.status" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
            <option value="active">正常</option>
            <option value="disabled">已禁用（立即踢出全部会话）</option>
          </select>
        </div>

        <div v-if="allRoles.length > 0">
          <label class="block text-sm font-medium text-slate-700 mb-1.5">所属角色</label>
          <div class="flex flex-wrap gap-2 rounded-lg border border-slate-200 p-2.5 bg-slate-50/50">
            <label
              v-for="r in allRoles"
              :key="r.id"
              class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-xs cursor-pointer transition-colors"
              :class="
                form.role_ids.includes(r.id)
                  ? 'bg-indigo-50 border-indigo-300 text-indigo-700 font-medium'
                  : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
              "
            >
              <input
                type="checkbox"
                :checked="form.role_ids.includes(r.id)"
                class="rounded border-slate-300 text-indigo-600"
                @change="toggleFormRole(r.id)"
              />
              <span>{{ r.name }}</span>
              <span v-if="r.is_system" class="text-[10px] opacity-75">系统内置</span>
              <span v-else class="text-[11px] opacity-70">({{ r.app_count }})</span>
            </label>
          </div>
        </div>

        <div class="flex justify-end gap-2 pt-2">
          <button type="button" class="px-4 py-2 text-sm rounded-lg border border-slate-300 cursor-pointer" @click="modalOpen = false">
            取消
          </button>
          <button type="submit" :disabled="saving" class="px-4 py-2 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 cursor-pointer">
            {{ saving ? '保存中...' : '保存' }}
          </button>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog :open="resetModalOpen" :title="`重置密码：${resetTarget?.username || ''}`" @close="resetModalOpen = false">
      <form class="space-y-4" @submit.prevent="submitResetPassword">
        <div v-if="resetError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
          {{ resetError }}
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">新密码（至少 8 位）</label>
          <input
            v-model="resetPasswordVal"
            type="password"
            required
            minlength="8"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
          <p class="text-xs text-slate-400 mt-1">重置后该用户所有在线会话将被立即强制下线。</p>
        </div>
        <div class="flex justify-end gap-2">
          <button type="button" class="px-4 py-2 text-sm rounded-lg border border-slate-300 cursor-pointer" @click="resetModalOpen = false">
            取消
          </button>
          <button type="submit" class="px-4 py-2 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 cursor-pointer">
            确认重置
          </button>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>
