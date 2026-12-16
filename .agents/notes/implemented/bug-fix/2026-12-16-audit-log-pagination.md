# Agent Note: Audit log list pagination

Status: implemented

## Problem

`/admin/audit` loaded a single `Limit(200)` slice of the audit log. Older rows existed in the database and never appeared, and the page gave no sign that the list was truncated.

## Decision

The audit list is offset-paged at `viewmodel.AuditPageSize` (50) rows, newest first.

- `Admin.Audit` counts the filtered set, clamps `page` onto `[1, Pages]`, then applies `Offset`/`Limit`. Filters (`actor`, `project`, `level`, `action`) apply to both the count and the page. Submitting the filter form drops `page`, so a new filter starts at page 1.
- `viewmodel.AuditFilter` owns the page math and `PageURL`, which keeps the current filters and omits `page` on page 1.
- The audit card shows `1–50 of N`. Previous / Next appear when there is more than one page; the inactive side is `aria-disabled`.

Project-scope filtering for non-global admins is unchanged and applies before the count.

## Alternatives considered

- Keyset pagination on `(created_at, id)` — lost because the console filters are arbitrary equality predicates and operators expect a page number, which offset provides directly.
- Leave the 200-row cap and add “load more” — lost because a reviewer cannot tell how many rows match or return to a specific slice.
- Infinite scroll — lost because audit review needs a stable page and a visible total.

## Consequences

- Every filtered row is reachable. A large offset still scans skipped rows; that cost is acceptable for an operator console.
- Page size is fixed at 50. Changing it changes `PageURL` only if a `size` query is introduced later; none exists now.
- The first page URL stays `/admin/audit` plus filters, with no `page` parameter.

## Verification

`TestAuditFilterPaging` and `TestAuditFilterPageURL` in `internal/server/audit_page_test.go` cover clamping, the empty result, the range label, and filter-preserving page links. `/admin/audit` renders the range and, once more than 50 rows match, Previous / Next.
