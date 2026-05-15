# CyberBot Nexus Setup Guide

This setup is now for the Cloudflare-compatible version **without Discord integration**.

The full live site still includes:

- tickets
- support replies
- staff roles
- client signup
- optional email verification codes
- screenshot/proof uploads
- closed-ticket cleanup

## 1. Files Used For The Live Site

- [worker.js](/E:/CyberBot%20Nexus%20Website/worker.js)
- [wrangler.toml](/E:/CyberBot%20Nexus%20Website/wrangler.toml)
- [public/index.html](/E:/CyberBot%20Nexus%20Website/public/index.html)
- [public/app.js](/E:/CyberBot%20Nexus%20Website/public/app.js)
- [public/styles.css](/E:/CyberBot%20Nexus%20Website/public/styles.css)
- [public/privacy.html](/E:/CyberBot%20Nexus%20Website/public/privacy.html)
- [public/terms.html](/E:/CyberBot%20Nexus%20Website/public/terms.html)
- [public/staff.html](/E:/CyberBot%20Nexus%20Website/public/staff.html)

## 2. Install Wrangler

Open PowerShell in `E:\CyberBot Nexus Website` and run:

```powershell
npm install
npm install -D wrangler
```

Then log in:

```powershell
npx wrangler login
```

## 3. Create Cloudflare Storage

You need:

- 1 KV namespace for users, tickets, sessions, attendance
- 1 R2 bucket for screenshot/proof uploads

Create them:

```powershell
npx wrangler kv namespace create APP_DB
npx wrangler r2 bucket create cyberbot-nexus-uploads
```

Then put the real values into [wrangler.toml](/E:/CyberBot%20Nexus%20Website/wrangler.toml).

## 4. Set Secrets

Required:

```powershell
npx wrangler secret put SESSION_SECRET
```

Optional for email verification codes:

```powershell
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put EMAIL_FROM
```

Optional local/testing mode for verification codes:

```powershell
npx wrangler secret put EMAIL_DEV_MODE
```

If `EMAIL_DEV_MODE` is `true`, the code is logged instead of being emailed.

## 5. Edit wrangler.toml

Open [wrangler.toml](/E:/CyberBot%20Nexus%20Website/wrangler.toml) and update:

- `APP_URL`
- `CASHAPP_URL`
- KV id
- R2 bucket name

Example:

```toml
[vars]
APP_URL = "https://your-domain.com"
CASHAPP_URL = "https://cash.app/$DallesK1n"
```

## 6. Run Locally

```powershell
npm run cf:dev
```

## 7. Deploy

```powershell
npm run cf:deploy
```

## 8. First Setup After Deploy

1. Open your live site
2. Go to the portal
3. Create the first founder account
4. Founder can then create:
   - `co-founder`
   - `admin`
   - `manager`
   - `support`
   - `security`
   - `client`

## 9. Role Permissions

- Founder: full access
- Co-Founder: leadership access with nearly full control
- Admin: ticket management
- Manager: attendance/team actions
- Support: reply and support inbox access
- Security: review access for staff-only pages and tickets without ticket-handling controls
- Client: can open tickets, reply, and upload proof

## 10. Notes

- This version no longer requires Discord OAuth
- Clients create accounts directly through the website
- Email verification is optional
- Closed tickets stay on their own page and are deleted automatically after 30 days
- The static root [index.html](/E:/CyberBot%20Nexus%20Website/index.html) is still only a marketing upload version, not the live ticket backend
