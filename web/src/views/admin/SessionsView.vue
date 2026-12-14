<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import { api, formatTime, type SessionItem } from '../../api/client'

const sessions = ref<SessionItem[]>([])
const total = ref(0)
const loading = ref(true)

async function load() {
  loading.value = true
  try {
    const res = await api.adminListSessions({ page: 1, page_size: 50 })
    sessions.value = res.data
    total.value = res.pagination.total
  } finally {
    loading.value = false
  }
}

onMounted(load)

async function kick(s: SessionItem) {
  if (!window.confirm(`确认强制下线用户 ${s.username} 的该会话？`)) return
  await api.adminRevokeSession(s.id)
  await load()
}
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">在线会话</h1>
        <p class="text-sm text-slate-500 mt-1">当前活跃会话共 {{ total }} 条</p>
      </div>
      <button
        type="button"
        class="px-3.5 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-sm text-slate-700 cursor-pointer"
        @click="load"
      >
        刷新
      </button>
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">用户</th>
            <th class="px-4 py-3 font-medium">来源 IP</th>
            <th class="px-4 py-3 font-medium">客户端 User-Agent</th>
            <th class="px-4 py-3 font-medium">最近活跃 / 过期时间</th>
            <th class="px-4 py-3 font-medium text-right">操作</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-if="loading">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">加载中...</td>
          </tr>
          <tr v-else-if="sessions.length === 0">
            <td colspan="5" class="px-4 py-8 text-center text-slate-400">暂无在线会话</td>
          </tr>
          <tr v-for="s in sessions" :key="s.id" class="hover:bg-slate-50/60">
            <td class="px-4 py-3">
              <div class="font-mono font-medium text-slate-900">{{ s.username }}</div>
              <div class="text-xs text-slate-400">{{ s.display_name }}</div>
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-700">{{ s.ip_address || '—' }}</td>
            <td class="px-4 py-3 text-xs text-slate-500 max-w-xs truncate">{{ s.user_agent || '—' }}</td>
            <td class="px-4 py-3 text-xs text-slate-500">
              <div>活跃：{{ formatTime(s.last_active_at) }}</div>
              <div class="text-slate-400">过期：{{ formatTime(s.expires_at) }}</div>
            </td>
            <td class="px-4 py-3 text-right">
              <button class="text-red-600 hover:underline text-xs cursor-pointer" @click="kick(s)">强制下线</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </AppLayout>
</template>
