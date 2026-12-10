# ADR-0005: Portal sign-in and token handling

- Status: Proposed
- Date: 2026-12-09

## Decision

- The React portal signs in with Keycloak using the authorization code flow with PKCE (S256),
  as the public client `ehs-portal` (`oidc-client-ts`). No client secret exists in the browser.
- Access and refresh tokens are held **in memory only**, not in localStorage or sessionStorage.
  A page reload redirects to Keycloak, which returns at once while the Keycloak session is alive.
  Only the short-lived PKCE state of an in-flight redirect is stored (sessionStorage).
- Tokens are renewed with the refresh token before they expire (access token lifetime 300 s).
  A failed renewal sends the user back to sign-in.
- The API is reached on the same origin (`/api/v1`, proxied in development, reverse proxy in
  production). No CORS configuration is added to the API and requests carry no cookies.
- After sign-in the return path is accepted only if it is a same-origin path (no open redirect).
- The selected tenant is sent as `X-EHS-Tenant`. It only selects among the user's memberships;
  the API remains the authority (ADR-0003).

## Alternatives considered

- **Backend-for-frontend with an httpOnly session cookie.** Keeps tokens out of JavaScript
  entirely, but adds a stateful component and CSRF handling. Revisit for the hosted SaaS
  deployment if a security review asks for it; the API contract does not change.
- **Tokens in sessionStorage.** Survives reloads without a round trip, but any injected script
  can read them. Rejected.

## Consequences

- A reload costs one redirect to Keycloak.
- XSS is the main remaining token-theft path. The production container sets a strict
  Content-Security-Policy (scripts only from the portal, network calls only to the portal and
  Keycloak); see `frontend/deploy/README.md`.
