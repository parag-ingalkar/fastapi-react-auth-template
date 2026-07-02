import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// Vite dev server proxies /auth and /api to the FastAPI backend so the
// browser sees a single origin during development and cookies "just work".
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const backend = env.VITE_BACKEND_URL || "http://localhost:8000";
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/auth": { target: backend, changeOrigin: true },
        "/api": { target: backend, changeOrigin: true },
        "/health": { target: backend, changeOrigin: true },
      },
    },
  };
});
