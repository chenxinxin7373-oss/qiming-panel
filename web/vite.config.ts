import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Build output goes to web/dist/ and is embedded into the Go binary
// (see cmd/master/main.go: //go:embed ../../web/dist).
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:12889',
      '/sub': 'http://127.0.0.1:12889',
    },
  },
})
