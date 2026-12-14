<script setup lang="ts">
import { onMounted, ref } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import { api, type PortalApp } from '../api/client'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const apps = ref<PortalApp[]>([])
const loading = ref(true)
const error = ref('')

onMounted(async () => {
  try {
    const res = await api.portalApps()
    apps.value = res.data
  } catch (e: unknown) {
    error.value = e instanceof Error ? e.message : '加载应用列表失败'
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <AppLayout>
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h1 class="text-xl font-semibold text-slate-900">应用门户</h1>
        <p class="text-sm text-slate-500 mt-1">
          欢迎回来，{{ auth.user?.display_name || auth.user?.username }}。点击下方卡片直达已授权的业务系统。
        </p>
      </div>
      <router-link
        v-if="auth.isSuperAdmin"
        to="/admin/apps"
        class="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium transition-colors"
      >
        管理应用
      </router-link>
    </div>

    <div v-if="error" class="rounded-lg bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700">
      {{ error }}
    </div>

    <div v-else-if="loading" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
      <div v-for="n in 3" :key="n" class="h-32 rounded-xl bg-white border border-slate-200 animate-pulse" />
    </div>

    <div
      v-else-if="apps.length === 0"
      class="bg-white rounded-xl border border-slate-200 p-10 text-center"
    >
      <p class="text-slate-600 text-sm">当前暂无已授权的门户应用。</p>
      <p v-if="auth.isSuperAdmin" class="text-xs text-slate-400 mt-2">
        你可以在「应用配置」中注册受保护的业务系统并设置入口地址。
      </p>
    </div>

    <div v-else class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
      <a
        v-for="app in apps"
        :key="app.id"
        :href="app.home_url || '#'"
        :target="app.home_url ? '_blank' : undefined"
        rel="noopener noreferrer"
        class="group bg-white rounded-xl border border-slate-200 p-5 hover:border-indigo-300 hover:shadow-md transition-all flex flex-col justify-between"
      >
        <div>
          <div class="flex items-start justify-between gap-2">
            <div class="flex items-center gap-3">
              <div class="h-10 w-10 rounded-lg bg-indigo-50 text-indigo-700 font-semibold flex items-center justify-center shrink-0">
                {{ app.name.slice(0, 1).toUpperCase() }}
              </div>
              <div>
                <h2 class="font-semibold text-slate-900 group-hover:text-indigo-700 transition-colors">
                  {{ app.name }}
                </h2>
                <span class="text-xs font-mono text-slate-400">{{ app.code }}</span>
              </div>
            </div>
            <span class="px-2 py-0.5 text-xs font-medium rounded-full bg-slate-100 text-slate-600">
              {{ app.role }}
            </span>
          </div>
          <p class="text-sm text-slate-600 mt-3 line-clamp-2">
            {{ app.description || '暂无应用描述' }}
          </p>
        </div>

        <div class="mt-4 pt-3 border-t border-slate-100 flex items-center justify-between text-xs text-slate-400">
          <span class="truncate">{{ app.home_url || '未设置入口 URL' }}</span>
          <span class="text-indigo-600 font-medium shrink-0 ml-2">进入 &rarr;</span>
        </div>
      </a>
    </div>
  </AppLayout>
</template>
