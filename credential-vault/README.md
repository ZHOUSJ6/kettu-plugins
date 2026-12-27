Credential Vault

Set a long random master key on the plugin page and keep a backup. Open Credential Vault from the sidebar or side pane to store website logins and API keys with explicit allowed hosts. You can also search credentials in global Search or click the lock button in Kettu's browser toolbar to fill matching logins.

Agents and Bots can search sanitized credential summaries, request new credentials through the vault UI, fill login forms, or send authenticated HTTP requests without ever reading raw secrets. When a credential is missing, the agent submits an intake request that lights up a bar under the composer and opens the side pane pre-filled with suggested hosts; you review or edit the hosts and enter the secret locally, never in chat.

Approval defaults to Ask every time. Review the credential, action, and target host in the side pane or vault page, then choose Allow once, Always allow, or Deny. Text approval in chat has no effect. Approved tickets are bound to the credential, action, and host and can only be used once.

The master key is stored in your OS keychain by Kettu. Each secret is encrypted locally with ChaCha20 and authenticated with HMAC-SHA256 using per-entry random salts and nonces bound to the credential ID. Metadata such as titles, usernames, allowed hosts, auth schemes, policies, and the latest 100 activity records are stored in plaintext; do not put secrets in those fields.

Permissions and boundaries

tools provides credential lookup, intake requests, browser fill, and authenticated HTTP requests. browser.control checks the active page host and fills login inputs silently. network:* sends authenticated requests (Bearer, custom header, Basic, or query parameter) only to allowlisted public hosts without following redirects, and redacts raw, URL-encoded, and Base64 copies of the secret from responses. Allow only trusted domains and use wildcards or auto-allow carefully.
