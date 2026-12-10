# ADR-0007: Time-limited support access

- Status: Proposed
- Date: 2026-12-10

## Context

Acceptance criterion 10: remote EHS access must be approved, time-limited and revocable.
Customer Managed tenants in particular must not have EHS staff reading their events by default.

## Decision

- An `ehs_support_engineer` membership only shows sites and assets. To see events,
  KITSUNE findings or enrolment, the engineer requests an **access grant** in that tenant:
  scope (`view`, or `enrollment` which adds enrolling agents), duration (15 min to 24 h),
  reason (required) and an optional ticket reference.
- An admin **of that tenant** approves or rejects it. Nobody can approve their own request
  (checked in the API and by a database constraint). Requests not acted on within 24 h can
  no longer be approved.
- Access starts at approval and ends at `starts_at + duration`. Expiry is checked on every
  request; nothing has to run for access to end on time. The tenant admin can end it early,
  and the engineer can give it up or withdraw a request.
- The grant adds its scope's permissions on top of the engineer's role, in that tenant only.
  MFA is still required (support engineer is a privileged role).
- Every step is audited (`access_grant.request/approve/reject/revoke/cancel`), and so is
  every API request made under a grant (`access_grant.used`, with method and path), in the
  tenant's own audit log.
- One open request or active grant per engineer per tenant at a time.

## Consequences

- Nobody is notified when a request arrives: the portal shows a count next to "Support
  access" for tenant admins. Email or chat notification is a later addition.
- Grants live in the tenant's RLS scope. `/me` reads the caller's own active grants through
  a SECURITY DEFINER function bound to the caller's user id.
