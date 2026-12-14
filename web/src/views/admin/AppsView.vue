<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import ModalDialog from '../../components/ModalDialog.vue'
import { api, ApiError, type AppItem } from '../../api/client'

const apps = ref<AppItem[]>([])
const loading = ref(true)
const error = ref('')

const modalOpen = ref(false)
const editing = ref<AppItem | null>(null)
const formError = ref('')
const saving = ref(false)

const defaultForm = () => ({
  code: '',
  name: '',
  description: '',
  match_host: '',
  match_path_prefix: '/',
  access_mode: 'restricted' as 'restricted' | 'authenticated' | 'public',
  default_role: 'user',
  home_url: '',
  icon_url: '',
  show_in_portal: true,
  enabled: true,
  sort_order: 100,
})

const form = ref(defaultForm())

async function loadApps() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.adminListApps()
    apps.value = res.data
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : '加载应用失败'
  } finally {
    loading.value = false
  }
}

onMounted(loadApps)

function openCreate() {
  editing.value = null
  form.value = defaultForm()
  formError.value = ''
  modalOpen.value = true
}

function openEdit(a: AppItem) {
  editing.value = a
  form.value = {
    code: a.code,
    name: a.name,
    description: a.description,
    match_host: a.match_host,
    match_path_prefix: a.match_path_prefix,
    access_mode: a.access_mode,
    default_role: a.default_role,
    home_url: a.home_url,
    icon_url: a.icon_url,
    show_in_portal: a.show_in_portal,
    enabled: a.enabled,
    sort_order: a.sort_order,
  }
  formError.value = ''
  modalOpen.value = true
}

async function submitForm() {
  formError.value = ''
  saving.value = true
  try {
    if (editing.value) {
      await api.adminUpdateApp(editing.value.id, form.value)
    } else {
      await api.adminCreateApp(form.value)
    }
    modalOpen.value = false
    await loadApps()
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : '保存失败'
  } finally {
    saving.value = false
  }
}

async function deleteApp(a: AppItem) {
  if (!window.confirm(`确认删除应用 "${a.name}" (${a.code})？关联的用户授权将被一并删除。`)) return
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
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">应用配置</h1>
        <p class="text-sm text-slate-500 mt-1">注册由 Caddy / Nginx Forward Auth 保护的业务系统与匹配规则</p>
      </div>
      <button
        type="button"
        class="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium cursor-pointer"
        @click="openCreate"
      >
        + 注册应用
      </button>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">
      {{ error }}
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">应用名称 / Code</th>
            <th class="px-4 py-3 font-medium">匹配规则 (Host + Path)</th>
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
            <td class="px-4 py-3">
              <div class="font-medium text-slate-900">{{ a.name }}</div>
              <div class="text-xs font-mono text-slate-400">{{ a.code }}</div>
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-700">
              {{ a.match_host }}{{ a.match_path_prefix }}
            </td>
            <td class="px-4 py-3">
              <span class="px-2 py-0.5 text-xs rounded-full bg-slate-100 text-slate-700">
                {{ modeLabel[a.access_mode] || a.access_mode }}
              </span>
            </td>
            <td class="px-4 py-3">
              <span
                class="px-2 py-0.5 text-xs font-medium rounded-full"
                :class="a.enabled
                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  : 'bg-slate-100 text-slate-500 border border-slate-200'"
              >
                {{ a.enabled ? '已启用' : '已停用' }}
              </span>
            </td>
            <td class="px-4 py-3 text-right space-x-2 whitespace-nowrap">
              <button class="text-indigo-600 hover:underline text-xs cursor-pointer" @click="openEdit(a)">编辑</button>
              <button class="text-red-600 hover:underline text-xs cursor-pointer" @click="deleteApp(a)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <ModalDialog :open="modalOpen" :title="editing ? '编辑应用' : '注册受保护应用'" @close="modalOpen = false">
      <form class="space-y-4" @submit.prevent="submitForm">
        <div v-if="formError" class="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
          {{ formError }}
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">应用标识 (code)</label>
            <input v-model="form.code" required placeholder="app1" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">应用名称</label>
            <input v-model="form.name" required placeholder="数据看板" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
          </div>
        </div>

        <div class="grid grid-cols-3 gap-3">
          <div class="col-span-2">
            <label class="block text-sm font-medium text-slate-700 mb-1">匹配域名 (match_host)</label>
            <input v-model="form.match_host" required placeholder="app1.yourdomain.com" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">路径前缀</label>
            <input v-model="form.match_path_prefix" required placeholder="/" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">访问策略</label>
            <select v-model="form.access_mode" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
              <option value="restricted">restricted（仅授权用户）</option>
              <option value="authenticated">authenticated（任意已登录用户）</option>
              <option value="public">public（允许匿名访问）</option>
            </select>
          </div>
          <div>
            <label class="block text-sm font-medium text-slate-700 mb-1">默认角色 (X-User-Role)</label>
            <input v-model="form.default_role" placeholder="user" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
          </div>
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">门户入口 URL</label>
          <input v-model="form.home_url" placeholder="https://app1.yourdomain.com" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
        </div>

        <div>
          <label class="block text-sm font-medium text-slate-700 mb-1">应用描述</label>
          <textarea v-model="form.description" rows="2" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
        </div>

        <div class="flex items-center gap-6">
          <label class="flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
            <input v-model="form.enabled" type="checkbox" class="rounded border-slate-300" />
            启用应用
          </label>
          <label class="flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
            <input v-model="form.show_in_portal" type="checkbox" class="rounded border-slate-300" />
            在应用门户展示
          </label>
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
  </AppLayout>
</template>
