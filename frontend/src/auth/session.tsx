import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";

import { CALLBACK_PATH, completeSignIn, getUserManager, signIn, signOut } from "./oidc";

export interface Session {
  name: string;
  demo: boolean;
  signOut: () => Promise<void>;
}

const Ctx = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
}

export function DemoSession({ name, children }: { name: string; children: ReactNode }) {
  const value: Session = { name, demo: true, signOut: async () => window.location.assign("/") };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

type Phase = { kind: "working" } | { kind: "ready"; name: string } | { kind: "error"; message: string };

/**
 * Makes sure there is a signed-in user before rendering the app: completes the
 * Keycloak redirect, or starts one. Children render only with a valid session.
 */
export function OidcSession({ children }: { children: ReactNode }) {
  const [phase, setPhase] = useState<Phase>({ kind: "working" });
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return; // StrictMode runs effects twice in development
    started.current = true;
    const um = getUserManager();

    // A failed silent renewal means the Keycloak session is gone: sign in again.
    um.events.addSilentRenewError(() => void signIn());
    um.events.addUserSignedOut(() => void signIn());

    (async () => {
      try {
        if (window.location.pathname === CALLBACK_PATH) {
          const { user, returnTo } = await completeSignIn();
          window.history.replaceState(null, "", returnTo);
          setPhase({ kind: "ready", name: user.profile.name ?? user.profile.preferred_username ?? "" });
          return;
        }
        const user = await um.getUser();
        if (user && !user.expired) {
          setPhase({ kind: "ready", name: user.profile.name ?? "" });
          return;
        }
        await signIn();
      } catch (e) {
        setPhase({ kind: "error", message: e instanceof Error ? e.message : String(e) });
      }
    })();
  }, []);

  if (phase.kind === "working") {
    return (
      <div className="splash">
        <p className="muted" role="status">
          Signing you in…
        </p>
      </div>
    );
  }
  if (phase.kind === "error") {
    return (
      <div className="splash">
        <div className="panel state-box" role="alert">
          <h2>Sign-in didn't complete</h2>
          <p>{phase.message}</p>
          <p className="muted">
            Check that Keycloak is reachable at {import.meta.env.VITE_OIDC_AUTHORITY ?? "http://localhost:8080/realms/ehs"}.
          </p>
          <p style={{ marginTop: "1rem" }}>
            <button type="button" className="btn" onClick={() => void signIn()}>
              Try again
            </button>
          </p>
        </div>
      </div>
    );
  }
  const value: Session = { name: phase.name, demo: false, signOut };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
