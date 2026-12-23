import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'node:path'

// The production build goes into the ASP.NET Core application's wwwroot: one origin, no CORS.
// `npm run dev` serves the UI on :5299 and forwards /api to the local server on :5288 (start it first).
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@': path.resolve(__dirname, 'src') } },
  build: { assetsInlineLimit: 0, outDir: path.resolve(__dirname, '../src/DCL.Api/wwwroot'), emptyOutDir: true, sourcemap: false }, // assetsInlineLimit 0: the CSP allows fonts only from 'self', never data: URLs
  server: {
    port: 5299, strictPort: true, host: '127.0.0.1',
    proxy: { '/api': { target: 'http://127.0.0.1:5288', configure: (proxy) => proxy.on('proxyReq', (req) => req.removeHeader('origin')) } },
  },
})
