<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import VouchLogo from './VouchLogo.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const userLinks = [
  { to: '/portal', label: '应用门户' },
  { to: '/profile', label: '账号安全' },
]

const adminLinks = [
  { to: '/admin/users', label: '用户管理' },
  { to: '/admin/roles', label: '角色管理' },
  { to: '/admin/apps', label: '应用配置' },
  { to: '/admin/grants', label: '权限授权' },
  { to: '/admin/sessions', label: '在线会话' },
  { to: '/admin/audit', label: '审计日志' },
]

async function handleLogout() {
  await auth.logout()
  router.push('/login')
}
</script>

<template>
  <div class="min-h-screen bg-slate-50 flex flex-col">
    <header class="bg-white border-b border-slate-200 sticky top-0 z-20">
      <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-4">
        <div class="flex items-center gap-6 overflow-x-auto">
          <router-link to="/portal" class="flex items-center shrink-0">
            <VouchLogo :size="30" show-wordmark />
          </router-link>

          <nav class="flex items-center gap-1 text-sm">
            <router-link
              v-for="item in userLinks"
              :key="item.to"
              :to="item.to"
              class="px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors"
              :class="route.path === item.to
                ? 'bg-indigo-50 text-indigo-700'
                : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'"
            >
              {{ item.label }}
            </router-link>

            <template v-if="auth.isSuperAdmin">
              <span class="mx-1.5 h-4 w-px bg-slate-200" />
              <router-link
                v-for="item in adminLinks"
                :key="item.to"
                :to="item.to"
                class="px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors"
                :class="route.path === item.to
                  ? 'bg-indigo-50 text-indigo-700'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'"
              >
                {{ item.label }}
              </router-link>
            </template>
          </nav>
        </div>

        <div class="flex items-center gap-3 shrink-0">
          <div class="hidden sm:flex items-center gap-2 text-sm text-slate-600">
            <span class="font-medium text-slate-900">{{ auth.user?.display_name || auth.user?.username }}</span>
            <span
              v-if="auth.isSuperAdmin"
              class="px-1.5 py-0.5 text-xs font-medium rounded bg-indigo-50 text-indigo-700 border border-indigo-200"
            >
              超管
            </span>
          </div>
          <button
            type="button"
            class="px-3 py-1.5 text-sm font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-md transition-colors cursor-pointer"
            @click="handleLogout"
          >
            退出
          </button>
        </div>
      </div>
    </header>

    <main class="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
      <slot />
    </main>
  </div>
</template>
