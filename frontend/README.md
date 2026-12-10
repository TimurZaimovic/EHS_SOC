# EHS portal (React)

The web portal for EHS Security Center: overview, events, assets, KITSUNE status and
controls, and the audit log. React 19 + TypeScript, built with Vite.

## Try it without a backend

```bash
cd frontend
npm install
npm run demo        # http://localhost:5173, sample data, no sign-in
```

Demo mode only exists on the dev server. Production builds don't contain it (CI checks).

## Run against the dev stack

1. Start PostgreSQL, Keycloak and the API: see the repository README (`deploy/docker-compose.dev.yml`).
2. In Keycloak (http://localhost:8080, realm `ehs`) create a user. The first sign-in records the
   user; a platform admin then gives it a tenant membership through the API.
3. Start the portal:

   ```bash
   cd frontend
   npm install
   npm run dev         # http://localhost:5173
   ```

   The dev server forwards `/api` to `http://localhost:8000`, so the browser only talks to one
   origin. Set `EHS_API_ORIGIN` to point it elsewhere.

For the dev server, settings are in `.env.example` (Keycloak URL, client id, API path). In the
container they come from environment variables instead (see deploy/README.md). Either way they
reach the browser, so they must never contain secrets.

## How it works

| Topic | Behaviour |
|---|---|
| Sign-in | Keycloak, authorization code + PKCE, public client `ehs-portal`. See ADR-0005 |
| Tokens | In memory only. A reload does a silent round trip to Keycloak |
| Tenants | Taken from `/api/v1/me`. The selected tenant is sent as `X-EHS-Tenant`; the API checks the membership |
| Permissions | `/me` returns each membership's permissions. The UI hides what a role can't use, but every endpoint still enforces its own check |
| Tenant switch | Clears all cached tenant data and returns to the overview |
| KITSUNE | Shown in violet so AI output is never mistaken for sensor data. Pausing needs a reason, which is written to the audit log |
| Clinical content | The portal only receives normalised security metadata |

## Checks

```bash
npm run typecheck
npm test
npm run build
```

## Production

`Dockerfile` builds an nginx image that serves the portal, forwards `/api/` and sets a strict
Content-Security-Policy. Settings (Keycloak address, API upstream) are read at start-up. See
[deploy/README.md](deploy/README.md).

## Not done yet

- Enrollment token management, sites admin, platform (tenant) admin pages.
- KITSUNE findings review (needs the KITSUNE worker, Sprint 2 item 3).
- Server-side paging for events beyond the latest 500.
