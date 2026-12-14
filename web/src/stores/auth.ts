import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api, isSuperAdminUser, type User } from '../api/client'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const initialized = ref(false)
  const isSuperAdmin = computed(() => isSuperAdminUser(user.value))

  async function fetchMe(force = false) {
    if (initialized.value && !force) return user.value
    try {
      const res = await api.me()
      user.value = res.data
    } catch {
      user.value = null
    } finally {
      initialized.value = true
    }
    return user.value
  }

  async function login(username: string, password: string, redirect?: string) {
    const res = await api.login({ username, password, redirect })
    user.value = res.data.user
    initialized.value = true
    return res.data.redirect_url
  }

  async function logout() {
    try {
      await api.logout()
    } finally {
      user.value = null
      initialized.value = true
    }
  }

  return { user, initialized, isSuperAdmin, fetchMe, login, logout }
})
