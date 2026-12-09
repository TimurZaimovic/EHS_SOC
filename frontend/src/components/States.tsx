import type { ReactNode } from "react";

import { ApiError } from "../api/client";

export function Loading({ what }: { what: string }) {
  return (
    <p className="muted" role="status">
      Loading {what}…
    </p>
  );
}

/** Explains a failed request in terms the user can act on. */
export function ErrorState({ error, what }: { error: unknown; what: string }) {
  let title = `Couldn't load ${what}`;
  let body: ReactNode = "The EHS API didn't answer. Check that it is running, then reload the page.";
  if (error instanceof ApiError) {
    if (error.isMfaRequired) {
      title = "Two-factor sign-in required";
      body = "Your role needs two-factor authentication. Sign out, then sign in again and set up your authenticator app when asked.";
    } else if (error.status === 403) {
      title = "You don't have access to this";
      body = "Your role in this tenant doesn't include this view. Ask your tenant administrator if you need it.";
    } else if (error.status === 404) {
      title = "Not found";
      body = `This ${what} doesn't exist, or it belongs to a tenant you can't see.`;
    } else if (error.status === 401) {
      title = "Signed out";
      body = "Your session ended. Redirecting you to sign in…";
    } else {
      body = `The API answered with an error (${error.status}): ${error.detail}`;
    }
  }
  return (
    <div className="panel state-box" role="alert">
      <h2>{title}</h2>
      <p>{body}</p>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state-box">
      <h2>{title}</h2>
      {children && <p className="muted">{children}</p>}
    </div>
  );
}

export function NoPermission({ what }: { what: string }) {
  return (
    <div className="panel state-box">
      <h2>You don't have access to {what}</h2>
      <p className="muted">Your role in this tenant doesn't include it. Ask your tenant administrator if you need it.</p>
    </div>
  );
}
