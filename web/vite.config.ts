// Only for developing the page outside Docker (npm run dev, http://localhost:5173).
// /api is forwarded to the API on localhost:8000 - publish that port first (INSTALL.md,
// For developers). The Docker build does not use the proxy; nginx does that job.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://localhost:8000" } },
});
