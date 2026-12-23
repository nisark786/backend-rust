# Session operations

Apply migrations through 0005 with the provisioning process in DATABASE.md. Use a dedicated runtime connection as tracestack_app. Older access tokens lack a session ID and require a refresh. A pre-upgrade refresh family stops at its original expiry.

## Configuration

Use the same hostname and scheme for the web and API during local development. For example, use http://localhost:3000 and http://localhost:8080. Set FRONTEND_ORIGIN to the exact browser origin without a trailing slash. All authentication POSTs require a matching Origin, including non-browser tests. No wildcard subdomains are accepted. Use APP_ENV=production or staging for HTTPS and Secure cookies. Supply a random JWT_SECRET of at least 32 bytes through the deployment secret manager. Cookies are host-only and HttpOnly with SameSite=Strict. Keep both services same-site.

| Environment variable | Seconds by default |
| --- | ---: |
| ACCESS_TOKEN_TTL | 900 |
| REFRESH_INACTIVITY_TTL | 604800 |
| SESSION_ABSOLUTE_TTL | 2592000 |
| SELECTION_CHALLENGE_TTL | 300 |

Access must expire first, then inactivity, then the absolute deadline. Equal lifetimes are allowed. The database enforces the deadline across rotations and business switches. A cookie can outlast its server-side row.

## Request handling

For tenant requests send X-Business-Id from the active view. A mismatched context is rejected. Use AuthContext and check permits with the actual resource location before accessing tenant data. Apply the same business ID in the transaction's RLS context. The UI permission list is informational. Recheck permission inside the transaction for writes that must serialize with a permission change.

A 401 on a read permits one recovery attempt. Serialize cookie mutations. Reusing a previously revoked refresh token revokes the family. A 403 requires an access decision. Never retry a submitted write automatically. For error diagnosis use the request_id in the error body and X-Request-Id in the response. Keep tokens, passwords and cookie headers out of logs.

The in-process limits share 20 credential operations per minute per peer and 120 other auth writes per minute per peer. Four password jobs run concurrently per process. The peer is the TCP address. Behind a proxy, configure trusted client identification and shared limits at the edge before scaling. Account for shared addresses and proxy traffic in capacity tests. The process does not trust forwarded IP headers.

## Verification

Run cargo fmt --all -- --check, cargo test --locked --workspace, cargo clippy --locked --workspace --all-targets --all-features -- -D warnings and bash db/check-foundation.sh. The database script provisions temporary clean and upgraded databases in Docker. The paired frontend workflow runs Chrome with an isolated PostgreSQL service and a pinned backend revision.
