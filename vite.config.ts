import { defineConfig } from "vite";
import react from "@vitejs/plugin-react-swc";
import path from "path";

// VITE_BASE lets the same build work at "/" (Vercel, local) and at
// "/<repo-name>/" (GitHub Pages). Example: VITE_BASE=/scamshield-ai/ npm run build
export default defineConfig(() => ({
  base: process.env.VITE_BASE || "/",
  server: {
    host: "::",
    port: 8080,
    hmr: {
      overlay: false,
    },
  },
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
    dedupe: ["react", "react-dom", "react/jsx-runtime", "react/jsx-dev-runtime", "@tanstack/react-query", "@tanstack/query-core"],
  },
}));
