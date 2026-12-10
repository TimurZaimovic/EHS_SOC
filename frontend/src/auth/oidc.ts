/**
 * Keycloak sign-in (OIDC authorization code + PKCE, public client "ehs-portal").
 *
 * Tokens are kept in memory only, never in localStorage/sessionStorage, so script
 * running in the page later cannot lift them from storage. After a reload the portal
 * redirects to Keycloak again; the Keycloak session makes that a silent round trip.
 * Only the short-lived PKCE state for an in-flight redirect is kept in sessionStorage.
 */
import { InMemoryWebStorage, UserManager, WebStorageStateStore, type User } from "oidc-client-ts";

export const CALLBACK_PATH = "/auth/callback";

let manager: UserManager | null = null;

export function getUserManager(): UserManager {
  if (manager) return manager;
  const origin = window.location.origin;
  manager = new UserManager({
    authority: import.meta.env.VITE_OIDC_AUTHORITY ?? "http://localhost:8080/realms/ehs",
    client_id: import.meta.env.VITE_OIDC_CLIENT_ID ?? "ehs-portal",
    redirect_uri: `${origin}${CALLBACK_PATH}`,
    post_logout_redirect_uri: `${origin}/`,
    response_type: "code",
    scope: "openid profile email",
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
    automaticSilentRenew: true,
    monitorSession: false,
  });
  return manager;
}

interface RedirectState {
  returnTo: string;
}

export function signIn(): Promise<void> {
  const { pathname, search, hash } = window.location;
  const returnTo = pathname === CALLBACK_PATH ? "/" : `${pathname}${search}${hash}`;
  return getUserManager().signinRedirect({ state: { returnTo } satisfies RedirectState });
}

/** Completes the redirect back from Keycloak and returns where the user was going. */
export async function completeSignIn(): Promise<{ user: User; returnTo: string }> {
  const user = await getUserManager().signinRedirectCallback();
  const state = user.state as RedirectState | undefined;
  return { user, returnTo: safeReturnTo(state?.returnTo) };
}

/** Only same-origin paths: never follow an absolute or protocol-relative URL from the state. */
export function safeReturnTo(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/";
  return value;
}

export async function signOut(): Promise<void> {
  const um = getUserManager();
  const user = await um.getUser();
  await um.removeUser();
  await um.signoutRedirect({ id_token_hint: user?.id_token });
}

export async function getAccessToken(): Promise<string | null> {
  const user = await getUserManager().getUser();
  if (!user || user.expired) return null;
  return user.access_token;
}
