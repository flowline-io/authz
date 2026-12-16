# Agent Note: Return from Admin to Security Center

Status: implemented

## Problem

The portal top bar has an explicit Admin Console button, but the admin sidebar did not offer a way back. The only link to `/portal/security` was the username in the main bar, with no label, so the console read as a dead end.

## Decision

Admin always offers two labeled returns to `/portal/security`, both reading **Security Center**:

- A sidebar footer link, pinned to the bottom of the sticky sidebar (`layout.Nav`).
- A secondary button in the main bar, beside the username and Log out, matching the portal’s Admin Console button. The username itself is plain text.

The link is not part of `adminPerm.nav()`; every admin session can open their own security center. On viewports at or below 800px the sidebar is not sticky and the link sits after the nav items.

## Alternatives considered

- Leave the username as the only link and rename it — lost because the screenshot people use for navigation is the sidebar, and a name is not a destination.
- Sidebar link only — lost because the portal’s way into Admin is a top-bar button, and the way back should use the same control.

## Consequences

- The admin sidebar is sticky and `100vh` on wide viewports so the footer stays on screen while the main column scrolls. Narrow layouts keep a normal document flow.
- Two controls share one destination. Removing either one drops a path the other surface still implies.

## Verification

`TestAdminNavReturnsToSecurityCenter` renders the admin layout and expects two `href="/portal/security"` links whose text is `Security Center` (sidebar footer and main-bar button).
