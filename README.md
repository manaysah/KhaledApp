# Our Little Tide (KhaledApp)

Private family memory space on **Cloudflare Workers** (`khaledapp`) with static assets in `public/`, email allowlist, TOTP (authenticator) second factor, and **Cloudflare R2** photo storage (no Immich / paid domain required).

## Layout (Workers Builds)

```
public/          # static HTML/CSS/assets (assets.directory)
src/worker.js    # auth gate + /api/*
migrations/      # D1 schema
wrangler.toml    # name=khaledapp, [assets], empty [previews], D1, KV, R2
```

Workers Builds PR checks run `wrangler preview` and require both `[assets]` and an empty `[previews]` block.

## Auth flow

1. Visitor opens the site → redirected to `/login.html` unless a full session exists.
2. **Email allowlist** — only emails in D1 `allowlist` may sign in. Site admin `mhmd.manaysah@gmail.com` is always seeded.
3. **Family (free, no paid domain):** Admin creates a **one-time invite link** on `/admin.html` (WhatsApp/SMS). Recipient opens the link → enrolls TOTP. Later visits: enter email → authenticator code only (no outbound email).
4. **Admin:** email OTP via [Resend](https://resend.com) (`onboarding@resend.dev` works to the Resend account inbox without a custom domain).
5. Full session cookie (`olt_sid`) is issued only after TOTP succeeds. The Worker gates `/` and `/admin.html` until then.
6. **Admin UI** — allow/revoke emails; **Allow + create invite** / **Invite link** returns a shareable URL (`/login.html?invite=…`, 7-day TTL, single-use). Upload/delete family photos (R2).
7. **Access alerts** — optional email to `ACCESS_NOTIFY_EMAIL` when allowlisted sign-in starts/completes (admin inbox).
8. **Photos** — admin uploads via `/admin.html` → R2 (`PHOTOS` binding). Signed-in family lists/views via `/api/photos` (session-gated; objects never public).

### Admin steps (upload photos)

1. Sign in as admin → open `/admin.html`.
2. Under **Family photos**, choose a file (JPEG/PNG/WebP/GIF/HEIC, max 12&nbsp;MB), optional title → **Upload**.
3. Photos appear in the admin grid (delete anytime) and on the home **Family gallery** for everyone signed in.

### One-time: enable R2 (free)

If `wrangler r2 bucket create` fails with code `10042`, open [Cloudflare Dashboard → R2](https://dash.cloudflare.com/?to=/:account/r2), accept the free R2 plan once, then:

```bash
npx wrangler r2 bucket create khaledapp-photos
npm run db:migrate:remote
npm run deploy
```

`wrangler.toml` already binds `PHOTOS` → `khaledapp-photos`.

### Admin steps (invite a family member)

1. Sign in as admin → open `/admin.html`.
2. Enter their email → **Allow + create invite** (or **Invite link** on an existing row).
3. **Copy link** and send it (WhatsApp, etc.).
4. They open the link once, scan the authenticator QR, confirm.
5. Later they sign in at `/login.html` with email + authenticator code only.

## Bindings & secrets (do not commit secret values)

| Binding / secret | Type | Purpose |
| --- | --- | --- |
| `ASSETS` | Assets (`./public`) | Static site |
| `DB` | D1 (`khaledapp-auth`) | Allowlist + user TOTP metadata |
| `AUTH_KV` | KV | OTP codes, sessions, rate limits |
| `PHOTOS` | R2 (`khaledapp-photos`) | Family photo objects |
| `SESSION_SECRET` | Secret | Fallback crypto material |
| `TOTP_ENCRYPTION_KEY` | Secret | Encrypt TOTP secrets at rest |
| `RESEND_API_KEY` | Secret | Send login codes |
| `EMAIL_FROM` | Var (`wrangler.toml` `[vars]`) | Resend from-address (must be verified) |
| `ACCESS_NOTIFY_EMAIL` | Var (optional) | Inbox for allowlist access alerts; defaults to admin |
| `AUTH_DEV_MODE` | Var | `true` only for local/preview testing |

`EMAIL_FROM` must live in `wrangler.toml` `[vars]` (not only the dashboard). Workers Builds redeploys replace plain vars from the config file and will drop dashboard-only values.

For testing, `Our Little Tide <onboarding@resend.dev>` can send only to the Resend account inbox. For family members, verify `ourlittletide.com` at [resend.com/domains](https://resend.com/domains), then set `EMAIL_FROM = "Our Little Tide <login@ourlittletide.com>"`.

```bash
npm install
npm run db:migrate:remote

npx wrangler secret put SESSION_SECRET
npx wrangler secret put TOTP_ENCRYPTION_KEY
npx wrangler secret put RESEND_API_KEY
# EMAIL_FROM is set in wrangler.toml [vars]
```

### Local

```bash
cp .dev.vars.example .dev.vars   # AUTH_DEV_MODE=true
npm run db:migrate:local
npm run dev
```

## Deploy

```bash
npm run deploy:dry   # validate Worker + assets upload
npm run deploy
```

## Logo

Site logo/favicon live under `public/assets/` (merged from main). Auth pages reuse the same mark.
