# PrintForge Admin Web

React + Vite + TypeScript SPA for the `PrintForge` admin dashboard.

## Develop

Requires Node.js 20.19+ or 22.12+ (the minimum for Vite 8).

```bash
npm install
VITE_API_TARGET=http://localhost:8443 npm run dev
```

The dev server listens on `:5173` and proxies `/api` + `/enroll` to the
gateway at `VITE_API_TARGET` (defaults to `http://localhost:8443`).
The gateway serves HTTPS unless it is started with `PF_GW_INSECURE_HTTP=true`,
which is for local development only.

## Sign-in

`/login` shows the consent banner. Accepting it sends the user to the identity
provider, which returns to `/login/callback`. That page posts the one-time code
to the gateway and gets a session token of at most one hour.

- The token is kept in `sessionStorage`, separately for each tab. A browser that
  restores closed tabs can bring it back until it expires.
- Signing out ends the session in every tab of the browser. It does not sign the user out at
  the identity provider, and the gateway accepts a copied token until it
  expires.
- The gateway needs a provider (`PF_AUTH_OIDC_*`), and its redirect URI must be
  `<this app>/login/callback`.

For development, `./scripts/dev-setup.sh` starts Keycloak with test users and
prints the settings for the gateway. Safari refuses the sign-in cookie over
plain HTTP; use Chrome, Edge or Firefox.

## Test

```bash
npm test   # Node.js 22.18+ or 24
```

## Build

```bash
npm run build
```

Output in `dist/`. The gateway serves it at `/` when `PF_GW_WEB_DIR` names that
directory. The container image contains the build and the Helm chart turns this
on (`apiGateway.web.enabled`).

Another web server works too, on the **same origin** as the gateway, for example
with an ingress that sends `/api` and `/enroll` to the gateway and everything
else there. Sign-in does not work across origins, because its cookie is only
sent to the origin of the page. Such a server has to answer unknown paths with
`index.html`.

The build contains a Content-Security-Policy. Another web server should also send
`Content-Security-Policy: frame-ancestors 'none'`, which a page cannot set for
itself, and must not log the query string of `/login/callback`.

## Pages

| Route | Backing endpoint |
|---|---|
| `/` | `GET /api/v1/admin/dashboard/kpis` |
| `/fleet` | `GET /api/v1/admin/fleet/overview` + `/fleet/printers` |
| `/jobs` | `GET /api/v1/admin/jobs` |
| `/users` | `GET /api/v1/admin/users` |
| `/users/:edipi` | `GET /api/v1/admin/users/{edipi}/quota` |
| `/alerts` | `GET /api/v1/admin/alerts` + `POST .../acknowledge` |
| `/reports` | `POST /api/v1/admin/reports/generate` |
| `/reports/:id` | `GET /api/v1/admin/reports/{id}` |
