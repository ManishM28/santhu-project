import tailwind from "@tailwindcss/vite";
export default {
  plugins: [tailwind()],
  server: { host: "127.0.0.1", port: 15173, strictPort: true, proxy: { "/api": "http://127.0.0.1:18082" } },
};

