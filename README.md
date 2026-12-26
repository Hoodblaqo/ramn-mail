# RAMN MAIL

A free, internal email-style messaging service for RAMN users.

## Current behavior
- Users create an account with a username and password.
- Each account gets an internal address like `username@ramn.mail`.
- Users can send, receive, read, and delete messages between RAMN MAIL accounts.
- Messages are stored in Cloudflare D1; the API runs on Cloudflare Workers; the frontend is hosted on GitHub Pages.

## Important limitation
`@ramn.mail` is an internal address, not a public internet email domain. It cannot send to or receive from Gmail, Outlook, or other external mail providers. That requires a real domain with mail DNS records and SMTP/IMAP infrastructure.

## Deployment
- Frontend: GitHub Pages at `https://hoodblaqo.github.io/ramn-mail/`
- API: Cloudflare Worker `ramn-mail-api`
- Database: Cloudflare D1 `ramn-mail-db` (EU jurisdiction)
- Worker binding: D1 database binding named `DB`

## Security notes
Passwords are salted and hashed with PBKDF2-SHA-256 (150,000 iterations). API sessions are random bearer tokens stored as SHA-256 hashes and expire after 30 days. This is a starter service, not a hardened public mail provider; use a unique password and do not reuse important account passwords.
