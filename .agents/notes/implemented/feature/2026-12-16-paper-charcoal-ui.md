# Agent Note: Paper + Charcoal UI

Status: implemented

## Problem

Portal Security Center and Admin Console shared a generic light-gray / blue-pill / white-card look (system sans, `#2563eb` primaries, rounded-full badges). The surface read as an unrefined default dashboard and undermined trust for a security product.

## Decision

Portal and Admin share one **paper + charcoal** visual system in `public/css/tailwind.css` (hand-written, no Node build):

- Cool paper background and panel surfaces; deep charcoal primary actions; slate-green focus; squared badges; left-accent alerts.
- IBM Plex Sans / Mono via Google Fonts CDN from `layout.head`.
- Layout chrome (portal bar, auth brand block, admin sidebar active state) updated in `internal/views/layout/base.templ`.
- Security Center sections use panel heads and friendly User-Agent summaries; logo mark matches charcoal/paper.

## Alternatives considered

- Portal-only restyle — lost because Admin would keep the old blue/card language and the product would feel split.
- Ink + teal “instrument” palette — lost in favor of a calmer document/workbench direction (paper + charcoal) chosen for this pass.
- Introduce a Tailwind/Node pipeline — lost against the standing no-Node-build rule; keep a single offline CSS file.

## Consequences

- All pages that use shared primitives (`.card`, `.btn`, `.badge`, tables, alerts, sidebar) pick up the new look without per-page rewrites.
- Offline or CSP-restricted environments need fonts allowed (or will fall back to system sans).
- Session Client column shows a short label; full UA remains on the `title` attribute.

## Verification

Open `/portal/security` and `/admin/` after login: charcoal buttons, paper panels, IBM Plex typography, squared badges, and session Client as `Browser · OS` (hover for full UA). `templ generate` keeps `*_templ.go` in sync with `.templ` sources.
