import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

// Dev server proxies /api and /enroll to the local gateway so the SPA
// can make same-origin requests without hand-rolling CORS. In production
// both must be on one origin too, because the sign-in cookie is not sent to
// another one.

// Scripts, styles and requests only from our own origin, so that injected code
// does not run and requests cannot carry the session token elsewhere. Build only: the dev server
// needs inline scripts.
const contentSecurityPolicy: Plugin = {
  name: 'content-security-policy',
  apply: 'build',
  transformIndexHtml: () => [
    {
      tag: 'meta',
      attrs: {
        'http-equiv': 'Content-Security-Policy',
        content:
          "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
          "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'",
      },
      injectTo: 'head-prepend',
    },
  ],
};

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiTarget = env.VITE_API_TARGET ?? 'http://localhost:8443';

  return {
    plugins: [react(), contentSecurityPolicy],
    server: {
      port: 5173,
      proxy: {
        '/api': { target: apiTarget, changeOrigin: true, secure: false },
        '/enroll': { target: apiTarget, changeOrigin: true, secure: false },
      },
    },
    build: { outDir: 'dist', sourcemap: true },
  };
});
