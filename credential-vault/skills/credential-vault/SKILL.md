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
   - Tell the user they can click the reminder bar below the input box (or the notice button) to open **Credential Vault** right beside the chat, review the allowed hosts, and enter the secret there.
   - After the user confirms they saved it, call `credential_vault__request_credential` with `request_id` to obtain the new `credential_id`. If the status is `declined` or `expired`, stop and inform the user.
4. **Inject without reading secrets.**
   - For website logins in Kettu's browser: navigate to the login page, optionally inspect refs with `browser_snapshot`, then call `credential_vault__browser_fill_login` with `credential_id` (and optional `username_ref`, `password_ref`, `submit`).
   - For authenticated API calls: call `credential_vault__http_request` with `credential_id`, `url`, `method`, optional `headers_json`, and `body`.
5. **Handle approval cleanly.**
   - If `browser_fill_login` or `http_request` returns `status: "approval_required"` with a `request_id`, pause and ask the user to approve the request via the reminder bar below the input box (or the **Credential Vault** side panel).
   - Once the user says they approved it, retry the exact same tool call with `approval_id: request_id`.
   - Never ask the user to type "approve" in chat as a substitute—approvals only work through the vault UI.
6. **Respect vault errors.** If any tool returns `needs_setup` or `key_mismatch`, direct the user to configure or restore their master key in the Credential Vault plugin settings instead of retrying in a loop.
