import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

export default defineConfig({
  plugins: [solid()],
  server: {
    port: 5173,
    // Forward API calls to the Axum backend during `npm run dev`
    proxy: {
      "/api": "http://localhost:3000",
    },
  },
  build: {
    target: "esnext",
  },
});
