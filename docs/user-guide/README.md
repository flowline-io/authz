# Administrator and User Guide

## Signing in

- **Password**: enter username or email and password. "Remember me" extends the session.
- **External login**: if external providers are configured, the login page shows a button for each one ("Or continue with ..."). You are redirected to the provider and back; your external account must match an existing authz user by verified email.
- **Passkey (passwordless)**: click "Sign in with a Passkey" and approve on your device. No password is needed. Passkeys enrolled with resident-key support work best for this.
- **Two-factor**: staff with TOTP or a Passkey are asked for the second factor. Use the Passkey button, a TOTP code, or a recovery code.
- **Security center** (`/portal/security`): change password, bind TOTP, enroll and remove Passkeys, review active sessions and sign out single devices or all other sessions.

## Admin console roles

`/admin/*` requires staff with completed 2FA and one of these roles:

- `super_admins`: full control.
- `security_auditors`: read-only access.
- `project_<id>_admins`: manage project `<id>` authorization (bindings, subscriptions, token rotation, webhook replay) and see only that project.
- `project_<id>_devs`: view project `<id>` and use the playground.

## Integration proxy

1. **Create a Provider**: Admin console, Provider Templates. `base_url` must be an origin only. Use **Edit** to change an existing template (ID is immutable).
2. **Create an App / Connection**: on the Apps page you can start OAuth authorization; on the Connections page you can force refresh.
3. **Rotate a static key**: Connections, "Rotate credentials". Enter the new API key or Basic credentials; empty fields keep their current value. Stored secrets are never displayed.
4. **Account pools**: create a pool with members written as `slug`, `slug:weight` or `slug:weight:priority` (for example `openai-key-01:3, openai-key-02:1`). "Edit" on a pool changes strategy, enabled state and member weights.
5. **Project authorization**: create a project (the `X-Project-Token` and webhook signing secret are shown only once), add bindings (project, target type/slug, methods, QPS) and webhook subscriptions (project, connection, forward URL) from the page forms; related IDs are chosen from dropdowns.

## Identity and access

- **Users**: create users (initial password shown once if generated), edit email, display name, scope, status, group membership and optionally reset the password, force logout, disable/enable, delete. You cannot delete yourself or change your own scope or status.
- **Groups**: create, edit (slug, display name, project scope) and delete groups. `super_admins` and `security_auditors` cannot be renamed or deleted.
- **Access rules**: matched by ascending priority, first match wins; default deny. "Edit" changes domains, resources, methods, networks, subjects, policy and flags. Drag rows to reorder and click "Save dragged order", or use Move up / Move down. The policy simulator tests a URL, method, IP and user.
- **OIDC clients**: create clients (secret shown once) and rotate signing keys.

## Audit and webhooks

- Audit log: filter by actor, project, auth level and type. Project-scoped roles only see their projects.
- Webhook events: replay dead or failed deliveries.
- Dashboard: connection health, refresh failures, per-project request and 429 counts for the current hour, and recent authentication risk-control blocks.
