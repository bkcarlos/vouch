<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../../components/AppLayout.vue'
import { api, formatTime, type AuditLogItem } from '../../api/client'

const logs = ref<AuditLogItem[]>([])
const total = ref(0)
const page = ref(1)
const actionFilter = ref('')
const loading = ref(true)

async function load() {
  loading.value = true
  try {
    const res = await api.adminListAuditLogs({
      action: actionFilter.value,
      page: page.value,
      page_size: 30,
    })
    logs.value = res.data
    total.value = res.pagination.total
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">审计日志</h1>
        <p class="text-sm text-slate-500 mt-1">记录登录认证与管理端敏感操作，共 {{ total }} 条</p>
      </div>
      <div class="flex gap-2">
        <input
          v-model="actionFilter"
          type="search"
          placeholder="按动作筛选，如 auth.login"
          class="w-56 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
          @keyup.enter="page = 1; load()"
        />
        <button
          type="button"
          class="px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-sm cursor-pointer"
          @click="page = 1; load()"
        >
          查询
        </button>
      </div>
    </div>

    <div class="bg-white rounded-xl border border-slate-200 overflow-x-auto">
      <table class="w-full text-sm text-left">
        <thead class="bg-slate-50 text-slate-600 border-b border-slate-200">
          <tr>
            <th class="px-4 py-3 font-medium">时间</th>
            <th class="px-4 py-3 font-medium">操作人</th>
            <th class="px-4 py-3 font-medium">动作</th>
            <th class="px-4 py-3 font-medium">目标</th>
            <th class="px-4 py-3 font-medium">来源 IP</th>
            <th class="px-4 py-3 font-medium">详情</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-if="loading">
            <td colspan="6" class="px-4 py-8 text-center text-slate-400">加载中...</td>
          </tr>
          <tr v-else-if="logs.length === 0">
            <td colspan="6" class="px-4 py-8 text-center text-slate-400">暂无审计日志</td>
          </tr>
          <tr v-for="l in logs" :key="l.id" class="hover:bg-slate-50/60">
            <td class="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">{{ formatTime(l.created_at) }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-900">{{ l.actor_username || '—' }}</td>
            <td class="px-4 py-3">
              <span class="px-2 py-0.5 text-xs font-mono rounded bg-slate-100 text-slate-700">{{ l.action }}</span>
            </td>
            <td class="px-4 py-3 text-xs text-slate-600 font-mono">
              {{ l.target_type }}<span v-if="l.target_id">:{{ l.target_id.slice(0, 8) }}</span>
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-500">{{ l.ip_address || '—' }}</td>
            <td class="px-4 py-3 text-xs font-mono text-slate-500 max-w-xs truncate">
              {{ Object.keys(l.metadata || {}).length ? JSON.stringify(l.metadata) : '—' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </AppLayout>
</template>
