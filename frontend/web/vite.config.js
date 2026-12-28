import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 构建产物直接输出到 frontend/dist,供 frontend.go 的 go:embed 内嵌进同一二进制。
export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    outDir: fileURLToPath(new URL('../dist', import.meta.url)),
    emptyOutDir: true,
  },
  server: {
    proxy: {
      // 本地开发时把 API/静态代理到运行中的 openresty-waf 实例(默认 https://127.0.0.1)
      '/api': { target: 'https://127.0.0.1', changeOrigin: true, secure: false },
    },
  },
})
