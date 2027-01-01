import { readFileSync } from 'node:fs'
import path from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const pkg = JSON.parse(readFileSync(path.resolve(__dirname, './package.json'), 'utf-8')) as {
  version: string
}
const libRs = readFileSync(path.resolve(__dirname, './src-tauri/src/lib.rs'), 'utf-8')
const xrayPinnedMatch = libRs.match(/pub const XRAY_PINNED_VERSION:\s*&str\s*=\s*"([^"]+)"/)
if (!xrayPinnedMatch?.[1]) {
  throw new Error('Could not parse XRAY_PINNED_VERSION from app/src-tauri/src/lib.rs')
}
const xrayPinned = xrayPinnedMatch[1]
const host = process.env.TAURI_DEV_HOST

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
    __XRAY_PINNED__: JSON.stringify(xrayPinned),
  },
  clearScreen: false,
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: 'ws',
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ['**/src-tauri/**'],
    },
  },
})
