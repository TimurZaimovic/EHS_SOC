# Running the portal in production

The portal ships as one container image (`frontend/Dockerfile`): nginx serving the built
app, with `/api/` forwarded to the EHS API. Settings are read when the container starts,
so the same image runs in development, the pilot and production.

## Settings

| Variable | Required | Example | Meaning |
|---|---|---|---|
| `EHS_OIDC_AUTHORITY` | yes | `https://sso.example.org/realms/ehs` | Keycloak realm URL as the **browser** reaches it. Must be `https` (plain `http` only for `localhost`). Must equal the API's `EHS_OIDC_ISSUER` |
| `EHS_OIDC_CLIENT_ID` | no | `ehs-portal` | Keycloak client id |
| `EHS_API_UPSTREAM` | no | `http://api:8000` | Where nginx forwards `/api/` |
| `EHS_DNS_RESOLVER` | no | `127.0.0.11` | DNS server for the API host, looked up again every 10 s (default: first IPv4 `nameserver` in `/etc/resolv.conf`) |

The container refuses to start if `EHS_OIDC_AUTHORITY` is missing, uses plain http for a
non-local host, or contains unexpected characters.

## Build and run

```bash
docker build -t ehs-portal frontend
docker run -d -p 8088:8080 \
  -e EHS_OIDC_AUTHORITY=https://sso.example.org/realms/ehs \
  -e EHS_API_UPSTREAM=http://api:8000 \
  ehs-portal
bash frontend/deploy/smoke-test.sh http://localhost:8088 https://sso.example.org
```

In the dev stack it is the `portal` service: http://localhost:8088.

## In Keycloak

Add the portal's public address to the `ehs-portal` client: Valid redirect URIs
(`https://portal.example.org/*`), Valid post logout redirect URIs (same) and Web origins
(`https://portal.example.org`).

## TLS

The container listens on plain HTTP port 8080 and must sit behind something that
terminates TLS (the site's reverse proxy or load balancer). Don't publish port 8080
directly to users. The HSTS header takes effect once the portal is served over HTTPS.

## What the container enforces

- **Content-Security-Policy:** scripts, styles and fonts only from the portal itself;
  network calls only to the portal and Keycloak; no framing; no plugins.
- `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` (camera, microphone, location, payment, USB off),
  `Cross-Origin-Opener-Policy: same-origin`, HSTS.
- nginx version hidden; runs as a non-root user.
- `index.html` and `/config.json` are never cached; hashed files under `/assets/` are cached
  for a year.
- `/healthz` for load balancer checks.

## Checked

`deploy/smoke-test.sh` runs in CI against the built image. It was also run locally against
the same nginx configuration, and a browser was driven through a full sign-in (code + PKCE)
against a stand-in identity server and the real API: no CSP violations, events loaded, no
tokens in browser storage, silent sign-in again after a reload.
