import { getActivePinia } from 'pinia'
import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const routes: RouteRecordRaw[] = [
  {
    path: '/',
    name: 'overview',
    component: () => import('../pages/OverviewPage.vue'),
    meta: { requiresAuth: true },
  },
  ...['devices', 'network', 'digital-twin', 'events', 'alerts', 'incidents', 'cyberdna', 'risk', 'mitre', 'investigation', 'analytics', 'settings'].map((module) => ({ path: `/${module}`, name: module, component: () => import('../pages/PlannedPage.vue'), props: { module }, meta: { requiresAuth: true, planned: true } })),
  {
    path: '/sign-in',
    name: 'sign-in',
    component: () => import('../pages/SignInPage.vue'),
    meta: { public: true },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('../pages/NotFoundPage.vue'),
    meta: { public: true },
  },
]

export const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach((to) => {
  const pinia = getActivePinia()
  if (!pinia) return
  const auth = useAuthStore(pinia)
  if (to.meta.requiresAuth && !auth.isAuthenticated) return { name: 'sign-in', query: { redirect: to.fullPath } }
})
// This guard improves navigation only. Backend authorization remains authoritative.
