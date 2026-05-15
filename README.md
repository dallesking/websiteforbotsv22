# CyberBot Nexus Website

CyberBot Nexus now includes a Cloudflare-compatible live ticket backend that works **without Discord integration**.

## Main Versions

- Static upload version:
  - [index.html](/E:/CyberBot%20Nexus%20Website/index.html)
  - [privacy.html](/E:/CyberBot%20Nexus%20Website/privacy.html)
  - [terms.html](/E:/CyberBot%20Nexus%20Website/terms.html)
  - [staff.html](/E:/CyberBot%20Nexus%20Website/staff.html)
- Full live portal version:
  - [worker.js](/E:/CyberBot%20Nexus%20Website/worker.js)
  - [wrangler.toml](/E:/CyberBot%20Nexus%20Website/wrangler.toml)
  - [public/index.html](/E:/CyberBot%20Nexus%20Website/public/index.html)
  - [public/app.js](/E:/CyberBot%20Nexus%20Website/public/app.js)
  - [public/styles.css](/E:/CyberBot%20Nexus%20Website/public/styles.css)

## Live Portal Features

- founder setup and login
- co-founder role
- admin role
- manager role
- support role
- security role
- client self-signup
- optional email verification codes
- ticket creation and replies
- screenshot / proof-of-purchase uploads
- live ticket refresh
- closed-ticket page with 30-day cleanup
- staff access restrictions

## Cloudflare Deployment

Use:

- [SETUP.md](/E:/CyberBot%20Nexus%20Website/SETUP.md)

## Local Node Version

The older local Node backend still exists in:

- [server.js](/E:/CyberBot%20Nexus%20Website/server.js)

but the Cloudflare-ready backend is:

- [worker.js](/E:/CyberBot%20Nexus%20Website/worker.js)
