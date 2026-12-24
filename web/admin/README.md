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
- The gateway needs a provider (`PF_AUTH_OIDC_*`), and its redirect URI must be
  `<this app>/login/callback`.

### Signing out

"Sign out" first ends the session in every tab of the browser. The tab with the
button then asks the gateway for the provider's sign-out page
(`GET /enroll/logout`) and goes there. A session that expires or is refused does
not do this.

The same tab also tells the gateway who signed out
(`POST /api/v1/session/sign-out`), which writes the audit event `SignedOut`. The
page does not wait for it or try again, so a sign-out while the gateway cannot
be reached is not recorded.

- The user may have to confirm. Keycloak asks "Do you want to log out?", and its
  session stays open until the user agrees. Until then, the next sign-in in that
  browser needs no password.
- On a computer joined to Entra ID, Entra ID may sign the user in again without
  asking for credentials.
- The sign-in page warns when the provider cannot be reached through the gateway
  or offers no sign-out, and when the user comes back with the browser's Back
  button.
- The gateway does not revoke the session token. A copied token works until it
  expires.
- Tested with Keycloak 24 and headless Chrome. Not tested: Entra ID, Firefox and
  Safari.

To bring users back to this app afterwards:

1. Register `<this app>/login` at the provider. In Keycloak, use "Valid post
   logout redirect URIs". In Entra ID, add it as another redirect URI under the
   platform "Web".
2. Then set `PF_AUTH_OIDC_POST_LOGOUT_REDIRECT_URI` to the same address.

Keep this order: Keycloak refuses the sign-out over an unregistered address, and
its session stays open. Without the setting, users end on the provider's page.

### Development

For development, `./scripts/dev-setup.sh` starts Keycloak with test users and
prints the settings for the gateway. Safari refuses the sign-in cookie over
plain HTTP; use Chrome, Edge or Firefox.

A Keycloak that was set up before `http://localhost:5173/login` was in the realm
file refuses this address after a sign-out. In the client `printforge-api`, under
"Valid post logout redirect URIs", enter both `http://localhost:5173/login` and
`http://localhost:8443/login`.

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
