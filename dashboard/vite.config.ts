import { defineConfig } from "vitest/config";

const api = process.env.PHANTOM_API_URL ?? "http://127.0.0.1:8000";

export default defineConfig({
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/api": { target: api, changeOrigin: true } },
  },
  preview: {
    port: 4173,
    proxy: { "/api": { target: api, changeOrigin: true } },
  },
  build: {
    target: "es2022",
    sourcemap: true,
    chunkSizeWarningLimit: 900,
  },
  test: {
    environment: "happy-dom",
  },
});
