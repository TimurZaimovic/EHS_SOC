import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";

import { AppRoutes, makeQueryClient } from "../App";
import { ApiError, setTransport, type Transport } from "../api/client";
import { demoTransport } from "../api/demo";
import type { Me, Permission } from "../api/types";
import { DemoSession } from "../auth/session";
import { TenantProvider } from "../tenant/TenantContext";

function renderPortal(me: Me, path = "/") {
  const qc = makeQueryClient();
  qc.setDefaultOptions({ queries: { retry: false } });
  const wrap = (children: ReactNode) => (
    <QueryClientProvider client={qc}>
      <DemoSession name="Test">
        <MemoryRouter initialEntries={[path]}>
          <TenantProvider me={me}>{children}</TenantProvider>
        </MemoryRouter>
      </DemoSession>
    </QueryClientProvider>
  );
  return render(wrap(<AppRoutes />));
}

async function demoMe(): Promise<Me> {
  return (await demoTransport("/me", {})) as Me;
}

beforeEach(() => {
  sessionStorage.clear();
  setTransport(demoTransport);
});

describe("portal", () => {
  it("shows the 24-hour severity counts for the selected tenant", async () => {
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTALPHA00000000");
    renderPortal(me);

    expect(await screen.findByRole("heading", { name: "Hospital Alpha" })).toBeInTheDocument();
    const strip = (await screen.findByRole("heading", { name: /security events in the last 24 hours/ })).closest("section")!;
    expect(within(strip).getByRole("link", { name: /1\s*Critical/ })).toHaveAttribute("href", "/events?severity=critical&range=24h");
    expect(await screen.findByText("Known ransomware file hash detected")).toBeInTheDocument();
  });

  it("hides views the role can't use", async () => {
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTBETA000000000"); // analyst: no audit
    renderPortal(me);
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: "Events" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Audit log" })).not.toBeInTheDocument();
  });

  it("refuses the audit page for a role without audit access, even by URL", async () => {
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTBETA000000000");
    renderPortal(me, "/audit");
    expect(await screen.findByRole("heading", { name: /don't have access to the audit log/ })).toBeInTheDocument();
  });

  it("sends the selected tenant with every request and switches cleanly", async () => {
    const seen: (string | null | undefined)[] = [];
    const spy: Transport = (path, opts) => {
      seen.push(opts.tenantId);
      return demoTransport(path, opts);
    };
    setTransport(spy);
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTALPHA00000000");
    renderPortal(me);
    await screen.findByRole("heading", { name: "Hospital Alpha" });
    expect(new Set(seen)).toEqual(new Set(["01JDEMOTENANTALPHA00000000"]));

    seen.length = 0;
    await userEvent.selectOptions(screen.getByLabelText("Tenant"), "01JDEMOTENANTBETA000000000");
    expect(await screen.findByRole("heading", { name: "Clinic Beta" })).toBeInTheDocument();
    expect(screen.queryByText("Known ransomware file hash detected")).not.toBeInTheDocument();
    expect(new Set(seen)).toEqual(new Set(["01JDEMOTENANTBETA000000000"]));
  });

  it("explains the MFA requirement instead of showing a generic error", async () => {
    setTransport(async (path, opts) => {
      if (path.startsWith("/events")) throw new ApiError(403, "MFA required for this role");
      return demoTransport(path, opts);
    });
    const me = await demoMe();
    renderPortal(me, "/events");
    expect(await screen.findByRole("heading", { name: "Two-factor sign-in required" })).toBeInTheDocument();
  });

  it("requires a reason to pause KITSUNE and records the pause", async () => {
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTALPHA00000000");
    renderPortal(me, "/kitsune");

    const button = await screen.findByRole("button", { name: "Pause KITSUNE" });
    expect(button).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Reason/), "Provider maintenance");
    await userEvent.click(button);

    expect(await screen.findByText("Paused because: Provider maintenance")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Resume KITSUNE" })).toBeInTheDocument();
    // Detection keeps running: the note is always shown.
    expect(screen.getByText(/do not depend on KITSUNE/)).toBeInTheDocument();
  });

  it("does not offer KITSUNE controls without kitsune:control", async () => {
    const me = await demoMe();
    const viewerOnly: Me = {
      ...me,
      memberships: [{ ...me.memberships[1]!, permissions: ["kitsune:read", "events:read"] as Permission[] }],
    };
    renderPortal(viewerOnly, "/kitsune");
    expect(await screen.findByRole("heading", { name: "Analysis windows" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Pause KITSUNE|Edit schedule/ })).not.toBeInTheDocument();
  });
});

describe("KITSUNE findings", () => {
  it("shows the finding on its event with evidence links, and records a review", async () => {
    const me = await demoMe();
    sessionStorage.setItem("ehs.selectedTenant", "01JDEMOTENANTALPHA00000000");
    renderPortal(me, "/events/01JDEMOEVENT00000000000003");

    const card = await screen.findByRole("article", { name: "KITSUNE finding" });
    expect(within(card).getByText(/ET SCAN Possible Nmap scan on ehs-soc-02/)).toBeInTheDocument();
    expect(within(card).getByRole("heading", { name: "What the data shows" })).toBeInTheDocument();
    expect(within(card).getByRole("heading", { name: "Possible explanations" })).toBeInTheDocument();
    expect(within(card).getAllByText("this event").length).toBeGreaterThan(0);

    await userEvent.click(within(card).getByRole("button", { name: "Review this finding" }));
    await userEvent.type(within(card).getByLabelText(/Note/), "Planned scan by IT");
    await userEvent.click(within(card).getByRole("button", { name: "Reject" }));
    expect(await within(card).findByText("Rejected")).toBeInTheDocument();
  });

  it("doesn't offer review without kitsune:review", async () => {
    const me = await demoMe();
    const readOnly: Me = {
      ...me,
      memberships: [{ ...me.memberships[1]!, permissions: ["kitsune:read", "events:read"] as Permission[] }],
    };
    renderPortal(readOnly, "/events/01JDEMOEVENT00000000000003");
    const card = await screen.findByRole("article", { name: "KITSUNE finding" });
    expect(within(card).queryByRole("button", { name: /Review/ })).not.toBeInTheDocument();
  });
});
