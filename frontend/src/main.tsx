import "@fontsource/atkinson-hyperlegible/400.css";
import "@fontsource/atkinson-hyperlegible/700.css";
import "@fontsource/ibm-plex-mono/400.css";
import "./styles.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App, makeQueryClient } from "./App";
import { createHttpTransport, setTransport } from "./api/client";
import { getAccessToken, signIn } from "./auth/oidc";
import { DemoSession, OidcSession } from "./auth/session";

const root = createRoot(document.getElementById("root")!);
const queryClient = makeQueryClient();

async function start() {
  // Demo mode exists only on the dev server; production builds drop this branch.
  if (import.meta.env.DEV && import.meta.env.MODE === "demo") {
    const { demoTransport, demoUser } = await import("./api/demo");
    setTransport(demoTransport);
    root.render(
      <StrictMode>
        <DemoSession name={demoUser.name}>
          <App queryClient={queryClient} />
        </DemoSession>
      </StrictMode>,
    );
    return;
  }

  setTransport(
    createHttpTransport({
      baseUrl: import.meta.env.VITE_API_BASE ?? "/api/v1",
      getAccessToken,
      onUnauthorized: () => void signIn(),
    }),
  );
  root.render(
    <StrictMode>
      <OidcSession>
        <App queryClient={queryClient} />
      </OidcSession>
    </StrictMode>,
  );
}

void start();
