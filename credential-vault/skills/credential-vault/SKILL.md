---
name: credential-vault
description: Use whenever a task needs website login, passwords, API keys, bearer tokens, basic auth, or authenticated HTTP requests. Never ask the user to paste secrets in chat; use Credential Vault tools instead.
---

# Credential Vault Workflow

When a task requires signing in to a website or calling an authenticated API, follow this workflow instead of asking the user to paste passwords, tokens, or API keys into chat.

## Rules

1. **Never ask for raw secrets in chat.** Never ask the user to send passwords, API keys, or bearer tokens in a message or Bot chat.
2. **Search existing credentials first.** Call `credential_vault__list_credentials` (filtering by `host`, `kind`, or `query`) to see if a matching credential already exists.
3. **Request missing credentials through the vault.** If no matching credential exists:
   - Call `credential_vault__request_credential` with `kind` (`login` or `api`), a clear `title`, comma-separated `allowed_hosts`, optional `username`, `auth_scheme` (`bearer`, `header`, `basic`, or `query`), and a concise `reason`.
   - When it returns `status: "input_required"` with a `request_id`, render the inline vault card directly in your reply using a `credential-vault` fenced block containing ONLY `type` and `request_id`:
     ````markdown
     ```credential-vault
     {"type":"intake","request_id":"<request_id>"}
     ```
     ````
   - Always include a concise, dual-platform hint right below the block so both desktop and mobile users know immediately where to enter the secret:
     - Desktop / Web: enter and encrypt the secret directly in the card above (or via the reminder bar below the input box).
     - Mobile app (iOS / Android): tap **`•••`** in the top-right corner of this session → **Credential Vault (安全凭证存储库)**, then tap the pending item at the top to fill and save.
     - Note that saving will automatically resume the session (declining cancels quietly without waking the session; if auto-continue is turned off in settings, simply reply to continue).
   - Once the session receives the resume message (which includes `credential_id`) or the user confirms they saved it, continue immediately with that `credential_id` (or call `credential_vault__request_credential` with `request_id` if you only have `request_id`). If the status is `declined` or `expired`, stop and inform the user.
4. **Inject without reading secrets.**
   - For website logins in Kettu's browser: navigate to the login page, optionally inspect refs with `browser_snapshot`, then call `credential_vault__browser_fill_login` with `credential_id` (and optional `username_ref`, `password_ref`, `submit`).
   - For authenticated API calls: call `credential_vault__http_request` with `credential_id`, `url`, `method`, optional `headers_json`, and `body`.
5. **Handle approval cleanly.**
   - If `browser_fill_login` or `http_request` returns `status: "approval_required"` with a `request_id`, pause and render the inline approval card directly in your reply:
     ````markdown
     ```credential-vault
     {"type":"approval","request_id":"<request_id>"}
     ```
     ````
   - Include a brief dual-platform hint: Desktop/Web users can click **Allow once / Always allow / Deny** directly in the card (or reminder bar); Mobile app users can tap **`•••`** in the top-right corner → **Credential Vault (安全凭证存储库)** and tap the pending approval at the top. Approving automatically resumes the session (denying cancels quietly without waking the session).
   - Once the session receives the resume message with `approval_id` (or the user confirms approval), retry the exact same tool call with `approval_id: request_id`.
   - Never ask the user to type "approve" in chat as a substitute—approvals only work through the vault UI.
6. **Respect vault errors.** If any tool returns `needs_setup` or `key_mismatch`, direct the user to configure or restore their master key in the Credential Vault plugin settings instead of retrying in a loop.
