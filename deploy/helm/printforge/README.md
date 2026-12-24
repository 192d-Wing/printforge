# PrintForge Helm chart

Installs the API gateway, which also serves the web application. The chart does
**not** install PostgreSQL, NATS or RustFS, although `values.yaml` has settings
for them. The driver service and the cache node are off by default because they
are not finished.

## Before the first install

1. **Database.** PostgreSQL 16 with TLS, reachable under `postgresql.host`
   (default `<release>-postgresql`). As the owner of the database:

   ```sql
   CREATE ROLE printforge_app NOLOGIN;
   CREATE ROLE printforge_gateway LOGIN IN ROLE printforge_app;
   \password printforge_gateway
   ```

   Then run the files in `migrations/` in order. The gateway does not do this and
   does not start without them. For a database outside the namespace, set
   `postgresql.egressCidrs`.

2. **Secrets** in the namespace of the release:

   | Setting | Keys | Content |
   |---|---|---|
   | `postgresql.auth.existingSecret` | `postgresql-password` | Password of `printforge_gateway` |
   | `postgresql.tls.caSecret` | `ca.crt` | CA of the database, if it is not a public one |
   | `tls.existingSecret` | `tls.crt`, `tls.key` | Gateway certificate, P-384 or RSA of at least 3072 bits. Not needed with `tls.certManager` |
   | `apiGateway.jwtPublicKeySecret` | `jwt-public-key` | Verifies session tokens |
   | `apiGateway.login.signingKeySecret` | `jwt-private-key` | Signs session tokens |

   The two session keys belong together:

   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
     -pkeyopt ec_param_enc:named_curve -out jwt-private-key
   openssl pkey -in jwt-private-key -pubout -out jwt-public-key
   ```

3. **Identity provider.** Register `https://<address>/login/callback` as the
   redirect URI and fill in `apiGateway.login.oidc`. The provider has to put the
   EDIPI in a claim that users cannot edit.

   "Sign out" also sends users to the provider to sign out there. To bring them
   back afterwards, register `https://<address>/login` as well, and only then set
   `apiGateway.login.oidc.postLogoutRedirectUri` to it. Keycloak has the field
   "Valid post logout redirect URIs" for it; in Entra ID, add it as another
   redirect URI under the platform "Web". Keycloak refuses the sign-out over an
   address that is not registered, and the user stays signed in there.

   Signing out at the provider has limits that matter on shared computers.
   Keycloak asks "Do you want to log out?", and its session stays open until the
   user confirms. On a computer joined to Entra ID, Entra ID may sign the user in
   again without asking for credentials.

## Ingress

Send every path of one host to the gateway. The web application and the API must
share an address, or sign-in fails. `apiGateway.trustedProxies` must name the
addresses of the ingress controller, so that rate limits and audit records use
the address of the client.

The gateway accepts TLS 1.3 only, so the ingress controller has to connect with
HTTPS and trust the gateway's certificate. With Traefik:

```yaml
apiVersion: traefik.io/v1alpha1
kind: ServersTransport
metadata:
  name: gateway
  namespace: printforge
spec:
  serverName: <release>-printforge-api-gateway.printforge.svc
  rootCAs:
    - secret: gateway-ca  # key "ca.crt"
```

```yaml
apiGateway:
  service:
    annotations:
      traefik.ingress.kubernetes.io/service.serverstransport: printforge-gateway@kubernetescrd
```

Turn off access logs for this host at the ingress controller, or leave the path
and the query string out of them. The addresses of user pages contain an EDIPI,
and `/login/callback` receives the sign-in code.

`serverName` must be a name in the certificate. The certificates that this chart
requests from cert-manager contain it.
