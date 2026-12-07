import { ref } from 'vue'
import { defineStore } from 'pinia'

export type Notification = { id: string; message: string; level: 'info' | 'warning' | 'error' }

export const useNotificationStore = defineStore('notifications', () => {
  const items = ref<Notification[]>([])
  const push = (notification: Notification) => items.value.push(notification)
  const dismiss = (id: string) => { items.value = items.value.filter((item) => item.id !== id) }
  return { items, push, dismiss }
})
