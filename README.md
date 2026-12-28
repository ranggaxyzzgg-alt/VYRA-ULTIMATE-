# VYRA ULTIMATE — Cloudflare Worker

Starter production-oriented deployment bundle for Cloudflare Workers + D1 + R2 + Durable Objects.

## What works in this bundle
- Worker API health endpoint.
- Registration/login with PBKDF2 password hashing and HttpOnly/Secure/SameSite session cookie.
- User-owned short links, redirect and click counter.
- Private per-user R2 file upload/list/download/delete (10 MB upload cap).
- Dashboard activity counters.
- Global Durable Object WebSocket chat.
- Admin API checks role on the server.
- Direct MP4/MP3 URL preview/download is browser-side and depends on the source host's headers and permissions.
- Basic tools: password generator, Base64, JSON formatter, word counter, URL encoder, QR code via external QR service.

## Important limitations — read before production
This is not a fully audited production service. The chat is a shared room and its first implementation does not yet enforce message authentication inside the Durable Object, presence, moderation, or abuse controls. The admin API currently reads summary/users only; user/file/link/chat moderation and settings UI are not implemented. QR generation uses an external third-party service. IP lookup, image conversion, metadata viewer, HTML/CSS/JS minifiers and robust URL-status checks are not included. No downloader bypasses platform restrictions. Add rate limiting, Turnstile, CSRF protection, MFA for admins, audit logging, malware scanning, content quotas, CSP review, and abuse reporting before public launch.

## Deploy
1. Create a Cloudflare account.
2. Install Node.js and run `npm install`.
3. Run `npx wrangler login`.
4. Create D1: `npx wrangler d1 create vyra-db`.
5. Copy the returned `database_id` into `wrangler.toml` replacing `PASTE_D1_DATABASE_ID_HERE`.
6. Create R2: `npx wrangler r2 bucket create vyra-files`.
7. Apply schema: `npx wrangler d1 migrations apply vyra-db --remote`.
8. Deploy: `npx wrangler deploy`.
9. Test `https://YOUR-WORKER.workers.dev/api/health`.

## Promote your first admin
After registering the first account, use D1 Console:
```sql
UPDATE users SET role='admin' WHERE username='YOUR_USERNAME';
```

## Notes
- Cloudflare Worker deploy requires Wrangler or a connected Git deployment. The dashboard's "Upload your static files" flow is not a Worker deployment and does not provision D1/R2/DO bindings.
- `wrangler.toml` intentionally contains a placeholder D1 ID. The account-specific D1 ID cannot be prefilled by this project.
- Do not publish secrets, passwords, or API tokens in source control.
