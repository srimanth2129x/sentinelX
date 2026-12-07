import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import vue from '@vitejs/plugin-vue'
import path from 'path'

export default defineConfig({
  plugins: [react(), vue()],
  resolve: {
    alias: {
      '@': path.resolve(process.cwd(), './src'),
    },
  },
  server: {
    host: true,
    port: 5173,
    allowedHosts: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:5000',
        changeOrigin: true,
        timeout: 60000,
      }
    }
  },
  build: {
    rollupOptions: {
      input: {
        legacy: path.resolve(process.cwd(), 'index.html'),
        vue: path.resolve(process.cwd(), 'vue.html'),
      },
    },
  }
})
